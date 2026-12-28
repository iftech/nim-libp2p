# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import std/[strutils, sequtils]
import chronos, results, chronicles, stew/byteutils
import stream/connection, protocols/protocol, utils/opt

logScope:
  topics = "libp2p multistream"

const
  MsgSize = 1024
  Codec = "/multistream/1.0.0"

  Na = "na\n"
  Ls = "ls\n"

type
  ## Selects whether a proposed protocol id is accepted.
  Matcher* = proc(proto: ProtoCodec): bool {.gcsafe, raises: [].}

  MultiStreamError* = object of LPError

  MultiStreamFailure* {.pure.} = enum
    MalformedMessage = "MultistreamSelect failed, malformed message"
    HandshakeFailed = "MultistreamSelect handshake failed"
    InvalidFirstMessage = "MultistreamSelect handling failed, invalid first message"

  MultiStreamResult*[T] = Result[T, MultiStreamFailure]

  HandlerHolder* = ref object
    protos*: seq[ProtoCodec]
    protocol*: LPProtocol
    match*: Matcher

  MultistreamSelect* = ref object of RootObj
    handlers*: seq[HandlerHolder]
    codec*: ProtoCodec

proc new*(T: typedesc[MultistreamSelect]): T =
  T(codec: ProtoCodec(Codec))

func decodeMessage(data: openArray[byte]): MultiStreamResult[string] =
  if data.len == 0 or data[^1] != byte('\n'):
    return err(MultiStreamFailure.MalformedMessage)

  ok(string.fromBytes(data.toOpenArray(0, data.high - 1)))

template readMessage(stream: Stream): MultiStreamResult[string] =
  decodeMessage(await stream.readLp(MsgSize))

const DefaultOptimisticCloseTimeout* = 10.seconds
  ## Default acknowledgement wait before resetting an unconfirmed stream.

type OptimisticStream = ref object of Connection
  stream: Stream
  confirmed: bool
  confirmFut: Future[void].Raising([CancelledError, LPStreamError])
  releaseFut: Future[void].Raising([])
  closeTimeout: Duration

method getWrapped(s: OptimisticStream): Connection =
  s.stream

method atEof(s: OptimisticStream): bool =
  s.stream.atEof

method closed(s: OptimisticStream): bool =
  s.isClosed or s.stream.closed

method join(s: OptimisticStream) {.async: (raises: [CancelledError]).} =
  await s.stream.join()
  if s.isClosed:
    await s.closeEvent.wait()
  else:
    await s.close()

proc confirm(s: OptimisticStream) {.async: (raises: [CancelledError, LPStreamError]).} =
  let header = s.stream.readMessage().valueOr:
    raise
      newException(LPStreamError, "Optimistic multistream handshake failed: " & $error)
  if header != Codec:
    raise newException(
      LPStreamError, "Optimistic multistream handshake failed: unexpected codec"
    )
  let response = s.stream.readMessage().valueOr:
    raise newException(
      LPStreamError, "Optimistic multistream protocol negotiation failed: " & $error
    )
  if response != $s.protocol:
    raise newException(LPStreamError, "Optimistic multistream protocol rejected")
  s.confirmed = true

proc release(s: OptimisticStream) {.async: (raises: []).} =
  if s.closeEvent.isSet():
    return
  await procCall Connection(s).closeImpl()

proc releaseWhenWrappedCloses(s: OptimisticStream) {.async: (raises: []).} =
  try:
    await s.stream.join()
  except CancelledError:
    discard
  await noCancel(s.release())

method closeImpl(s: OptimisticStream) {.async: (raises: []).} =
  if not s.confirmed and not s.stream.closed:
    # Let the responder finish negotiation before signalling that reads ended.
    # Otherwise it may discard already-written application data.
    if s.confirmFut.isNil:
      s.confirmFut = s.confirm()
    # `race` does not cancel `confirmFut`, which a reader may also await.
    let timer = sleepAsync(s.closeTimeout)
    try:
      discard await race(s.confirmFut, timer)
    except CancelledError:
      discard
    timer.cancelSoon()
    if not s.confirmFut.finished:
      # Timed out or cancelled: reset instead of half-closing an unconfirmed stream.
      await noCancel s.reset()
      return
  await s.stream.close()
  # Stay open while the wrapped stream is half-closed, so reset() still reaches it.
  s.releaseFut = s.releaseWhenWrappedCloses()

method remoteResetCode(s: OptimisticStream): Opt[uint32] =
  s.stream.remoteResetCode()

method resetImpl(s: OptimisticStream) {.async: (raises: []).} =
  if s.localResetCode.isSome:
    await s.stream.reset(s.localResetCode.get())
  else:
    await s.stream.reset()
  if not s.releaseFut.isNil():
    s.releaseFut.cancelSoon()
  await s.release()

method closeWrite(s: OptimisticStream) {.async: (raises: []).} =
  await s.stream.closeWrite()

method write(
    s: OptimisticStream, msg: sink seq[byte]
) {.async: (raises: [CancelledError, LPStreamError]).} =
  if s.closed:
    raise newLPStreamClosedError()
  await s.stream.write(move(msg))

method readOnce(
    s: OptimisticStream, pbytes: pointer, nbytes: int
): Future[int] {.async: (raises: [CancelledError, LPStreamError]).} =
  # close() is a half-close, so reads continue until the remote side ends.
  if s.wasResetLocally():
    raise newLPStreamClosedError()
  if not s.confirmed:
    try:
      if s.confirmFut.isNil:
        s.confirmFut = s.confirm()
      await s.confirmFut
    except CancelledError as exc:
      await noCancel s.reset()
      raise exc
    except LPStreamError as exc:
      await s.reset()
      raise exc
  await s.stream.readOnce(pbytes, nbytes)

proc selectOptimistic*(
    _: MultistreamSelect | type MultistreamSelect,
    stream: Stream,
    proto: ProtoCodec,
    closeTimeout = DefaultOptimisticCloseTimeout,
): Future[Stream] {.async: (raises: [CancelledError, LPStreamError]).} =
  ## Propose one nonempty protocol without waiting for acknowledgement.
  ## Both streams expose the proposed protocol before acknowledgement.
  ## Use only the returned stream thereafter. Writes may precede acceptance;
  ## the first read validates negotiation and resets the stream on rejection,
  ## malformed responses, EOF, or cancellation. There is no protocol fallback.
  ## An unacknowledged close waits up to `closeTimeout`, then resets.
  ## Cancellation also resets the stream.
  ## As with the underlying stream, concurrent reads are not supported.
  doAssert proto.len > 0, "Optimistic selection requires a protocol"
  try:
    await stream.writeLp(Codec & "\n")
    await stream.writeLp($proto & "\n")
  except CancelledError as exc:
    await noCancel stream.reset()
    raise exc
  except LPStreamError as exc:
    await stream.reset()
    raise exc
  stream.protocol = proto
  let selected = OptimisticStream(
    muxerStreamId: stream.muxerStreamId,
    stream: stream,
    protocol: proto,
    peerId: stream.peerId,
    dir: stream.dir,
    transportDir: stream.transportDir,
    observedAddr: stream.observedAddr,
    localAddr: stream.localAddr,
    objName: "OptimisticStream",
    closeTimeout: closeTimeout,
  )
  when defined(libp2p_agents_metrics):
    selected.shortAgent = stream.shortAgent
  selected.initStream()
  return selected

proc trySelect*(
    _: MultistreamSelect | type MultistreamSelect,
    stream: Stream,
    proto: seq[ProtoCodec],
): Future[MultiStreamResult[ProtoCodec]] {.
    async: (raises: [CancelledError, LPStreamError])
.} =
  ## Returns `UnsetProtoCodec` when the remote supports none of `proto`.
  trace "Multistream handshake started", stream, protocol = Codec
  await stream.writeLp(Codec & "\n")
  if proto.len() > 0:
    trace "Protocol negotiation started", stream, protocol = proto[0]
    await stream.writeLp($proto[0] & "\n")

  let header = ?stream.readMessage()
  if header != Codec:
    trace "Multistream handshake failed", stream, protocol = header
    return err(MultiStreamFailure.HandshakeFailed)

  trace "Multistream handshake completed", stream
  if proto.len() == 0:
    return ok(ProtoCodec(Codec))

  let response = ProtoCodec(?stream.readMessage())
  trace "Protocol negotiation response received", stream, protocol = response
  if response == proto[0]:
    trace "Protocol negotiation completed", stream, protocol = proto[0]
    stream.protocol = proto[0]
    return ok(proto[0])

  if proto.len() > 1:
    trace "Protocol alternatives available", stream, protocols = proto[1 .. ^1]
  for p in proto.toOpenArray(1, proto.high):
    trace "Protocol negotiation retrying", stream, protocol = p
    await stream.writeLp($p & "\n")
    let alternative = ProtoCodec(?stream.readMessage())
    if alternative == p:
      trace "Protocol negotiation completed", stream, protocol = p
      stream.protocol = p
      return ok(p)

  ok(UnsetProtoCodec)

proc select*(
    _: MultistreamSelect | type MultistreamSelect,
    stream: Stream,
    proto: seq[ProtoCodec],
): Future[ProtoCodec] {.
    async: (raises: [CancelledError, LPStreamError, MultiStreamError])
.} =
  (await MultistreamSelect.trySelect(stream, proto)).valueOrRaise(MultiStreamError)

proc select*(
    _: MultistreamSelect | type MultistreamSelect,
    stream: Stream,
    protos: seq[ProtoCodec],
    preferredProto: Opt[ProtoCodec],
): Future[tuple[protocol: ProtoCodec, stream: Stream]] {.
    async: (raises: [CancelledError, LPStreamError, MultiStreamError])
.} =
  ## Select optimistically when `preferredProto` is present, otherwise use
  ## blocking negotiation. The preferred protocol must belong to `protos`.
  preferredProto.ifValue(proto):
    doAssert proto in protos,
      "Preferred protocol must be one of the requested protocols"
    return (proto, await MultistreamSelect.selectOptimistic(stream, proto))
  (await MultistreamSelect.select(stream, protos), stream)

proc select*(
    _: MultistreamSelect | type MultistreamSelect, stream: Stream, proto: ProtoCodec
): Future[bool] {.async: (raises: [CancelledError, LPStreamError, MultiStreamError]).} =
  if proto.isSet:
    (await MultistreamSelect.select(stream, @[proto])) == proto
  else:
    (await MultistreamSelect.select(stream, @[])) == ProtoCodec(Codec)

proc select*(
    m: MultistreamSelect, stream: Stream
): Future[bool] {.
    async: (raises: [CancelledError, LPStreamError, MultiStreamError], raw: true)
.} =
  m.select(stream, UnsetProtoCodec)

proc list*(
    m: MultistreamSelect, stream: Stream
): Future[seq[ProtoCodec]] {.
    async: (raises: [CancelledError, LPStreamError, MultiStreamError])
.} =
  ## list remote protos requests on connection
  if not await m.select(stream):
    return

  await stream.writeLp(Ls) # send ls

  var list = newSeq[ProtoCodec]()
  let ms = string.fromBytes(await stream.readLp(MsgSize))
  for s in ms.split("\n"):
    if s.len() > 0:
      list.add(ProtoCodec(s))

  list

proc tryHandleImpl(
    _: type MultistreamSelect,
    stream: Stream,
    protos: seq[ProtoCodec],
    accept: Matcher,
    active: bool,
): Future[MultiStreamResult[ProtoCodec]] {.
    async: (raises: [CancelledError, LPStreamError])
.} =
  trace "Multistream negotiation started", stream, handshaked = active
  var handshaked = active
  while not stream.atEof:
    let ms = ?stream.readMessage()

    if not handshaked and ms != Codec:
      trace "Multistream handshake rejected",
        stream, receivedProtocol = ms, reason = "unexpected first message"
      return err(MultiStreamFailure.InvalidFirstMessage)

    trace "Protocol negotiation request received", stream, protocol = ms
    case ms
    of "ls":
      trace "Protocol list requested", stream
      # TODO #3584: LS may require a length prefix for each protocol.
      await stream.writeLp(protos.mapIt($it).join("\n") & "\n")
    of Codec:
      if not handshaked:
        await stream.writeLp(Codec & "\n")
        handshaked = true
      else:
        trace "Duplicate multistream handshake rejected", stream
        await stream.writeLp(Na)
    elif len(ms) > 0 and accept(ProtoCodec(ms)):
      trace "Protocol handler selected", stream, protocol = ms
      await stream.writeLp(ms & "\n")
      stream.protocol = ProtoCodec(ms)
      return ok(ProtoCodec(ms))
    else:
      trace "Protocol negotiation rejected",
        stream, protocol = ms, reason = "no available handler"
      await stream.writeLp(Na)

  ok(UnsetProtoCodec)

proc tryHandle*(
    _: type MultistreamSelect,
    stream: Stream,
    protos: seq[ProtoCodec],
    matchers = newSeq[Matcher](),
    active: bool = false,
): Future[MultiStreamResult[ProtoCodec]] {.
    async: (raises: [CancelledError, LPStreamError], raw: true)
.} =
  ## Returns `UnsetProtoCodec` when the stream reaches EOF before a proposal matches.
  proc matches(proto: ProtoCodec): bool {.gcsafe, raises: [].} =
    proto in protos or matchers.anyIt(it(proto))

  MultistreamSelect.tryHandleImpl(stream, protos, matches, active)

proc handle*(
    _: type MultistreamSelect,
    stream: Stream,
    protos: seq[ProtoCodec],
    matchers = newSeq[Matcher](),
    active: bool = false,
): Future[ProtoCodec] {.
    async: (raises: [CancelledError, LPStreamError, MultiStreamError])
.} =
  (await MultistreamSelect.tryHandle(stream, protos, matchers, active)).valueOrRaise(
    MultiStreamError
  )

proc lookupProtocol*(m: MultistreamSelect, proto: ProtoCodec): Opt[LPProtocol] =
  ## Find the LPProtocol registered for the given protocol string, if any.
  ## Returns `Opt.none` when no handler matches.
  for h in m.handlers:
    if (h.match != nil and h.match(proto)) or h.protos.contains(proto):
      return Opt.some(h.protocol)
  return Opt.none(LPProtocol)

proc lookupProtocol*(
    m: MultistreamSelect, proto: string
): Opt[LPProtocol] {.deprecated: "use ProtoCodec for protocol IDs".} =
  m.lookupProtocol(ProtoCodec(proto))

proc handle*(
    m: MultistreamSelect, stream: Stream, active: bool = false
) {.async: (raises: [CancelledError]).} =
  ## Negotiates and awaits the selected protocol handler, then closes `stream`,
  ## including on cancellation. The handler owns any protocol-specific shutdown;
  ## this cleanup does not wait for peer EOF on half-closed streams.
  trace "Multistream handler started", stream, handshaked = active
  defer:
    trace "Multistream handler stopped", stream
    await noCancel stream.close()

  var admitted: LPProtocol
  proc admit(proto: ProtoCodec): bool {.gcsafe, raises: [].} =
    m.lookupProtocol(proto).ifValue(p):
      if p.reserveIncoming(stream.peerId):
        admitted = p
        return true
      debug "Inbound stream budget exceeded, rejecting incoming stream",
        stream, protocol = proto, peerId = stream.peerId
    false

  defer:
    if admitted != nil:
      admitted.releaseIncoming(stream.peerId)

  let negotiated =
    try:
      let protos = m.handlers.mapIt(it.protos).concat()
      await MultistreamSelect.tryHandleImpl(stream, protos, admit, active)
    except LPStreamError as e:
      trace "Multistream negotiation failed", err = e.msg, stream
      return
  let ms = negotiated.valueOr:
    trace "Multistream negotiation failed", err = error, stream
    return

  if admitted != nil:
    let h = admitted.handler
    await h(stream, ms)

proc addHandler*(m: MultistreamSelect, protocol: LPProtocol, matcher: Matcher = nil) =
  trace "Protocol handlers registered", protocols = protocol.codecs
  m.handlers.add(
    HandlerHolder(protos: protocol.codecs, protocol: protocol, match: matcher)
  )

proc removeHandler*(m: MultistreamSelect, protocol: LPProtocol): bool =
  ## Removes the handler registered for `protocol`.
  for i, handler in m.handlers:
    if handler.protocol == protocol:
      m.handlers.del(i)
      return true
  false

proc addHandler*[E](
    m: MultistreamSelect,
    codec: ProtoCodec,
    handler:
      LPProtoHandler |
      proc(stream: Stream, proto: ProtoCodec): InternalRaisesFuture[void, E],
    matcher: Matcher = nil,
) =
  ## helper to allow registering pure handlers
  let protocol = new LPProtocol
  protocol.codec = codec
  protocol.handler = handler

  m.addHandler(protocol, matcher)

proc start*(m: MultistreamSelect) {.async: (raises: [CancelledError]).} =
  let futs = m.handlers.mapIt(it.protocol.start())
  try:
    await allFutures(futs)
    for fut in futs:
      await fut
  except CancelledError as exc:
    var pending: seq[Future[void].Raising([])]
    doAssert m.handlers.len == futs.len, "Handlers modified while starting"
    for i, fut in futs:
      if not fut.finished:
        pending.add fut.cancelAndWait()
      elif fut.completed:
        pending.add m.handlers[i].protocol.stop()
      else:
        static:
          doAssert typeof(fut).E is (CancelledError,)
    await noCancel allFutures(pending)
    raise exc

proc stop*(m: MultistreamSelect) {.async: (raises: []).} =
  let futs = m.handlers.mapIt(it.protocol.stop())
  await noCancel allFutures(futs)
  for fut in futs:
    await fut
