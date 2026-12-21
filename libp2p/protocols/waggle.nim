# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Experimental Waggle dissemination with application-defined object semantics.

{.push raises: [], gcsafe.}

import ../protocodec
import std/[sequtils, tables, sets, hashes]
import chronos, chronicles
import ./protocol, ./waggle/[messages, shard, state, transport]
import ../switch, ../crypto/rng, ../muxers/muxer, ../multistream
import ../stream/connection
import ../peerid
from ../utils/future import trackFut
import ../results as lpresults

export lpresults
export transport except newPieceSender, retire, readPieces

export protocol, messages, shard, connection, chronicles
export state.WaggleTopicStateLimitCause, state.WaggleMissingPeerMetadataCause

logScope:
  topics = "libp2p waggle"

const
  WaggleCodec* = ProtoCodec("/waggle/1.0") ## Protocol id of Waggle.
  WaggleInvalidQueueLimit* = "Invalid Waggle topic queue limit"
  MaxWaggleTopicSize* = 1024
  MaxSubscriptionSize = MaxWaggleTopicSize + 3 # tag and varint length
  WaggleUnsubscribe* = 0x8ef53bcf'u32
  WaggleNotInterested* = 0x8ef53bd0'u32
  ResourceLimitExceeded = 0x1001'u32
  ProtocolViolation = 0x1003'u32
  WaggleStoppedCause* = "Waggle has stopped"
    ## `subscribe` or an inbound stream after `stop`.
  WaggleStreamLimitCause* = "Waggle stream limit reached"
    ## Inbound stream refused by `maxStreams` or `maxStreamsPerPeer`.
  WaggleTopicTooLongCause* = "Waggle topic exceeds maximum length"
    ## Topic id longer than `maxTopicSize`.
  WaggleDuplicateStreamCause* = "Duplicate Waggle topic stream"
    ## Second inbound stream for one topic, peer and connection.
  WaggleFanoutConfigCause* =
    "Waggle publish/forward fanouts must be positive and gossip nonnegative"
    ## `validate` of a `TopicConfig` fanout.
  WaggleSizeLimitConfigCause* = "Invalid Waggle message or topic size limit"
    ## `validate` of `maxMessageSize` or `maxTopicSize`.
  WaggleStreamLimitConfigCause* = "Invalid Waggle stream limit"
    ## `validate` of `maxStreams` or `maxStreamsPerPeer`.
  WaggleObjectLimitConfigCause* = "Invalid Waggle object or topic limit"
    ## `validate` of `maxCachedObjects` or `maxTopics`.
  WaggleQueueLimitConfigCause* = "Invalid Waggle queue limit"
    ## `validate` of `maxQueued` or `maxQueuedBytes`.
  WaggleLifetimeConfigCause* = "Waggle object lifetime must be positive"
    ## `validate` of `objectLifetime`.
  WaggleTopicConfigLimitCause* = "Waggle topic configuration limit reached"
    ## `setTopicConfig` past `maxTopics`.
  WaggleNoShardCause* = "Waggle is stopped or the shard is nil"
    ## `publish` after `stop` or with a nil shard.
  WaggleNoSubscribersCause* = "No peers subscribed to the topic"
    ## `publish` to a topic with no subscriber.
  WaggleNotSentCause* = "Message not sent on any connection"
    ## `publish` that queued nothing.
  WaggleTopicNotAllowedCause* = "Topic is not allowed"
    ## `subscribe` to a topic outside the whitelist.
  WaggleHandlerMismatchCause* =
    "Waggle topic already subscribed with a different handler"
    ## `subscribe` again with another handler.
  WaggleSubscriptionLimitCause* = "Waggle topic subscription limit reached"
    ## `subscribe` past `maxTopics`.
  WaggleNoMuxerCause* = "Waggle requires a live running muxer"
    ## `addConnection` without a running muxer.
  WaggleConnectionLimitCause* = "Waggle connection limit reached"
    ## `addConnection` past `maxStreams` connections.

type
  ValidatedTopic = distinct TopicId

  SubscriptionAttempt* = object
    ## Immediate admission only; receivers may still be negotiating.
    added*: bool
    blockedConnections*: seq[ConnectionId]

  TopicConfig* = object
    publishFanout*: int
    forwardFanout*: int
    gossipFanout*: int
    maxQueued*: int ## Per subscription. Zero uses only the connection limit.
    maxQueuedBytes*: int ## Per subscription. Zero uses only the connection limit.

  WaggleConfig* = object
    maxMessageSize*: int = 65536
    maxTopicSize*: int = MaxWaggleTopicSize
    maxStreams*: int = 128
    maxStreamsPerPeer*: int = 16
    maxCachedObjects*: int = 100
    maxTopics*: int = 64
    maxQueued*: int = 5000
    maxQueuedBytes*: int = 4 * 1024 * 1024
    objectLifetime*: Duration = DefaultObjectLifetime
    defaultTopicConfig*: TopicConfig =
      TopicConfig(publishFanout: 50, forwardFanout: 50, gossipFanout: 50)
    topicWhitelist*: Opt[HashSet[TopicId]]

  WaggleEventKind* {.pure.} = enum
    Received
    Subscribed
    Unsubscribed
    InvalidData
    FullQueue
    StreamFailed
    OutgoingRejected ## Local size validation failed; peerId is the intended recipient.
    ReceiveStreamOpened
    ReceiveStreamClosed

  WaggleCloseReason* {.pure.} = enum
    Unknown
    Unsubscribed
    NotInterested
    Replaced
    ConnectionClosed
    ProtocolViolation
    Reset
    StreamFailed
    EndOfStream

  WaggleEvent* = object
    closeReason*: WaggleCloseReason
    resetCode*: Opt[uint32] ## Remote reset code, if supplied by the transport.
    kind*: WaggleEventKind
    sender*: PieceSender ## Available only on Subscribed.
    peerId*: PeerId
    connectionId*: ConnectionId
    topicId*: TopicId
    message*: ObjectPieces
    reason*: string

  WaggleEventHandler* = proc(event: WaggleEvent) {.gcsafe, raises: [].}

  ReceiverFailure = tuple[kind: WaggleEventKind, reason: string]

  WaggleConnection = ref object
    id: ConnectionId
    muxer: Muxer
    queued: int
    queuedBytes: int
    opening: int
    readers: Table[TopicId, Future[Opt[ReceiverFailure]]]
    notifyingFailures: HashSet[TopicId]

  TopicSession = ref object
    stream: Stream
    topicId: TopicId
    receiving: bool
    ready: bool
    replaced: bool
    sender: PieceSender
    queued: int
    queuedBytes: int
    link: WaggleConnection
    queue: AsyncQueue[ObjectPieces]
    writer: Future[void]

  Waggle* = ref object of LPProtocol
    streams: seq[TopicSession]
    maxMessageSize: int
    maxTopicSize: int
    maxStreams: int
    maxStreamsPerPeer: int
    stopping: bool
    links: seq[WaggleConnection]
    registeredMuxers: HashSet[Muxer]
    nextConnectionId: ConnectionId
    topics: Table[TopicId, PiecesHandler] # nil selects managed reconciliation
    topicConfigs: Table[TopicId, TopicConfig]
    defaultTopicConfig: TopicConfig
    topicWhitelist: Opt[HashSet[TopicId]]
    maxTopics: int
    maxQueued: int
    maxQueuedBytes: int
    maxCachedObjects: int
    objectLifetime: Duration
    state: WaggleState
    random: Rng
    onEvent: WaggleEventHandler
    tasks: seq[Future[void]]
    manager: ConnManager
    connHandler: ConnEventHandler

proc hash(muxer: Muxer): Hash =
  hash(cast[pointer](muxer))

proc notify(
    p: Waggle,
    kind: WaggleEventKind,
    link: WaggleConnection,
    topicId: TopicId,
    msg = ObjectPieces(),
    reason = "",
    sender: PieceSender = nil,
    closeReason = WaggleCloseReason.Unknown,
    resetCode = Opt.none(uint32),
) =
  if p.onEvent == nil or link == nil:
    return
  let failure =
    kind in {
      WaggleEventKind.StreamFailed, WaggleEventKind.InvalidData,
      WaggleEventKind.FullQueue, WaggleEventKind.OutgoingRejected,
    }
  if failure:
    # An immediate retry at capacity must not recursively notify the same failure.
    if topicId in link.notifyingFailures:
      return
    link.notifyingFailures.incl(topicId)
  defer:
    if failure:
      link.notifyingFailures.excl(topicId)
  p.onEvent(
    WaggleEvent(
      kind: kind,
      closeReason: closeReason,
      resetCode: resetCode,
      sender: sender,
      peerId: link.muxer.connection.peerId,
      connectionId: link.id,
      topicId: topicId,
      message: msg,
      reason: reason,
    )
  )

proc findConnection(p: Waggle, stream: Stream): WaggleConnection =
  if p.links.len == 0:
    return nil
  var current = stream
  while current != nil:
    for link in p.links:
      if current == link.muxer.connection:
        return link
    let wrapped = current.getWrapped()
    if wrapped == current:
      break
    current = wrapped

proc beginWriter(p: Waggle, session: TopicSession)
proc pendingSlots(p: Waggle, peer: PeerId): tuple[total, perPeer: int] =
  var slots = (total: 0, perPeer: 0)
  for link in p.links:
    slots.total += link.opening
    if link.muxer.connection.peerId == peer:
      slots.perPeer += link.opening
  return slots

proc admit(p: Waggle, stream: Stream, receiving: bool): LPResult[TopicSession] =
  if p.stopping:
    return err(WaggleStoppedCause)
  let pending = p.pendingSlots(stream.peerId)
  if p.streams.len + pending.total >= p.maxStreams or
      p.streams.countIt(it.stream.peerId == stream.peerId) + pending.perPeer >=
      p.maxStreamsPerPeer:
    return err(WaggleStreamLimitCause)
  let session =
    TopicSession(stream: stream, receiving: receiving, link: p.findConnection(stream))
  p.streams.add(session)
  return ok(session)

proc updateLink(session: TopicSession, p: Waggle) =
  if session.link == nil:
    session.link = p.findConnection(session.stream)

proc existingSession(p: Waggle, session: TopicSession, topicId: TopicId): TopicSession =
  for other in p.streams:
    if other != session and other.ready and other.receiving == session.receiving and
        other.stream.peerId == session.stream.peerId and
        (other.link == session.link or other.link == nil or session.link == nil) and
        other.topicId == topicId:
      return other

proc validateTopic(
    p: Waggle, session: TopicSession, topicId: TopicId
): LPResult[ValidatedTopic] =
  if topicId.len > p.maxTopicSize:
    return err(WaggleTopicTooLongCause)
  if session.receiving and p.existingSession(session, topicId) != nil:
    return err(WaggleDuplicateStreamCause)
  return ok(ValidatedTopic(topicId))

proc setTopic(session: TopicSession, topicId: ValidatedTopic) =
  session.topicId = TopicId(topicId)
  session.ready = true

proc forget(p: Waggle, session: TopicSession) =
  p.streams.keepItIf(it != session)

proc invalidSubscription(p: Waggle, session: TopicSession, reason: string) =
  trace "Invalid Waggle subscription", peer = session.stream.peerId, err = reason
  p.notify(WaggleEventKind.InvalidData, session.link, session.topicId, reason = reason)

proc validate*(config: TopicConfig): Result[void, string] =
  if config.maxQueued < 0 or config.maxQueuedBytes < 0:
    return err(WaggleInvalidQueueLimit)
  if config.publishFanout <= 0 or config.forwardFanout <= 0 or config.gossipFanout < 0:
    return err(WaggleFanoutConfigCause)
  ok()

proc validate*(config: WaggleConfig): Result[void, string] =
  if config.maxMessageSize <= 0 or config.maxTopicSize notin 0 .. MaxWaggleTopicSize:
    return err(WaggleSizeLimitConfigCause)
  if config.maxStreams <= 0 or config.maxStreamsPerPeer <= 0:
    return err(WaggleStreamLimitConfigCause)
  if config.maxCachedObjects <= 0 or config.maxTopics <= 0:
    return err(WaggleObjectLimitConfigCause)
  if config.maxQueued <= 0 or config.maxQueuedBytes <= 0:
    return err(WaggleQueueLimitConfigCause)
  if config.objectLifetime <= ZeroDuration:
    return err(WaggleLifetimeConfigCause)
  ?config.defaultTopicConfig.validate()
  ok()

proc releaseQueued(session: TopicSession, slots, bytes: int) =
  session.queued -= slots
  session.link.queued -= slots
  session.link.queuedBytes -= bytes
  session.queuedBytes -= bytes

proc closeReason(stream: Stream, link: WaggleConnection): WaggleCloseReason =
  if stream.remoteResetCode.isSome:
    case stream.remoteResetCode.get()
    of WaggleUnsubscribe:
      return WaggleCloseReason.Unsubscribed
    of WaggleNotInterested:
      return WaggleCloseReason.NotInterested
    of ProtocolViolation:
      return WaggleCloseReason.ProtocolViolation
    else:
      return WaggleCloseReason.Reset
  if link.muxer.connection.closed:
    return WaggleCloseReason.ConnectionClosed
  if stream.localResetCode == Opt.some(WaggleUnsubscribe):
    return WaggleCloseReason.Unsubscribed
  if stream.localResetCode == Opt.some(ProtocolViolation):
    return WaggleCloseReason.ProtocolViolation
  WaggleCloseReason.Unknown

proc retireSubscription(
    p: Waggle,
    session: TopicSession,
    reason: WaggleCloseReason,
    resetCode = Opt.none(uint32),
) =
  session.ready = false
  session.sender.retire()
  let link = session.link
  # Release the budget before callbacks can publish on another topic.
  session.releaseQueued(session.queued, session.queuedBytes)
  p.state.removeSubscription(session.topicId, link.id)
  p.notify(
    WaggleEventKind.Unsubscribed,
    link,
    session.topicId,
    closeReason = reason,
    resetCode = resetCode,
  )

proc new*(
    T: typedesc[Waggle],
    config = WaggleConfig(),
    onEvent: WaggleEventHandler = nil,
    rng: Rng = nil,
    switch: Switch = nil,
): T =
  ## Connection and optional topic queue limits exclude active writes.
  ## If rng is nil, create a generator seeded from system entropy. Inject a seeded
  ## generator for reproducible peer selection, or share the switch generator.
  doAssert config.validate().isOk, "Invalid Waggle configuration"
  let random =
    if rng == nil:
      newRng()
    else:
      rng
  doAssert random != nil
  let p = T(
    random: random,
    maxCachedObjects: config.maxCachedObjects,
    objectLifetime: config.objectLifetime,
    maxTopics: config.maxTopics,
    maxQueued: config.maxQueued,
    maxQueuedBytes: config.maxQueuedBytes,
    defaultTopicConfig: config.defaultTopicConfig,
    topicWhitelist: config.topicWhitelist,
    onEvent: onEvent,
    state:
      WaggleState.new(config.maxCachedObjects, config.maxTopics, config.objectLifetime),
    maxMessageSize: config.maxMessageSize,
    maxTopicSize: config.maxTopicSize,
    maxStreams: config.maxStreams,
    maxStreamsPerPeer: config.maxStreamsPerPeer,
  )
  proc handle(stream: Stream, proto: ProtoCodec) {.async: (raises: [CancelledError]).} =
    var session: TopicSession
    try:
      session = p.admit(stream, receiving = false).valueOr:
        p.notify(
          WaggleEventKind.StreamFailed, p.findConnection(stream), @[], reason = $error
        )
        await noCancel stream.reset(ResourceLimitExceeded)
        return
      let subscription =
        TopicSubscription.decode(await stream.readLp(MaxSubscriptionSize))
      if subscription.isErr:
        p.invalidSubscription(session, subscription.error)
        await noCancel stream.reset(ProtocolViolation)
        return
      session.updateLink(p)
      let topicId = p.validateTopic(session, subscription.get().topicId).valueOr:
        p.invalidSubscription(session, $error)
        await noCancel stream.reset(ProtocolViolation)
        return
      if p.topicWhitelist.isSome and TopicId(topicId) notin p.topicWhitelist.get():
        await noCancel stream.reset(WaggleNotInterested)
        return
      let previous = p.existingSession(session, TopicId(topicId))
      if previous != nil:
        let oldId = previous.stream.muxerStreamId
        let newId = stream.muxerStreamId
        if session.link == nil or previous.link != session.link or oldId.isNone or
            newId.isNone:
          p.invalidSubscription(session, "Duplicate Waggle topic stream")
          return
        if oldId.get() >= newId.get():
          await noCancel stream.reset(0'u32)
          return
        # Retire synchronously. Late writer cleanup must not erase the new view.
        previous.replaced = true
        p.retireSubscription(previous, WaggleCloseReason.Replaced)
      session.setTopic(topicId)
      session.sender = newPieceSender(stream, p.maxMessageSize)
      if session.link != nil:
        p.beginWriter(session)
        p.notify(
          WaggleEventKind.Subscribed,
          session.link,
          session.topicId,
          sender = session.sender,
        )
      if previous != nil:
        await noCancel previous.stream.reset(0'u32)
      # The subscriber only writes its handshake; further bytes are a violation.
      var unexpected: byte
      try:
        await stream.readExactly(addr unexpected, 1)
      except LPStreamRemoteClosedError:
        # FIN still permits delivery. Unsubscribe uses a reset.
        await stream.join()
        return
      p.invalidSubscription(session, "Unexpected data after subscription handshake")
      await noCancel stream.reset(ProtocolViolation)
    except InvalidVarintError, MaxSizeError:
      p.invalidSubscription(session, getCurrentExceptionMsg())
      await noCancel stream.reset(ProtocolViolation)
    except LPStreamError as exc:
      if session != nil and not session.ready and not session.replaced:
        p.notify(
          WaggleEventKind.StreamFailed, session.link, session.topicId, reason = exc.msg
        )
      else:
        trace "Waggle subscription stream ended", peer = stream.peerId, err = exc.msg
    finally:
      if session != nil:
        p.forget(session)
        if session.writer != nil:
          if not session.replaced:
            p.retireSubscription(
              session, stream.closeReason(session.link), stream.remoteResetCode
            )
          await noCancel session.writer.cancelAndWait()
        else:
          session.sender.retire()
      await noCancel stream.reset()

  p.codec = WaggleCodec
  p.handler = handle
  if switch != nil:
    p.manager = switch.connManager
  p

type OpenHandler = proc(stream: Stream) {.gcsafe, raises: [].}

proc receiveStream(
    p: Waggle,
    stream: Stream,
    topicId: TopicId,
    handler: PiecesHandler,
    onOpen: OpenHandler,
): Future[LPResult[void]] {.async: (raises: [CancelledError]).} =
  doAssert handler != nil
  var session: TopicSession
  try:
    session = ?p.admit(stream, receiving = true)
    session.updateLink(p)
    session.setTopic(?p.validateTopic(session, topicId))
    let subscription = TopicSubscription(topicId: topicId).encode()
    await stream.writeLp(subscription)
    if onOpen != nil:
      onOpen(stream)
    let received = await stream.readPieces(topicId, handler, p.maxMessageSize)
    if received.isErr:
      await noCancel stream.reset(ProtocolViolation)
    return received
  except CancelledError as exc:
    await noCancel stream.reset(WaggleUnsubscribe)
    raise exc
  except LPStreamResetError, LPStreamClosedError, LPStreamConnDownError:
    return err(getCurrentExceptionMsg())
  except LPStreamEOFError as exc:
    trace "Waggle receive stream ended", peer = stream.peerId, err = exc.msg
  except InvalidVarintError, MaxSizeError:
    await noCancel stream.reset(ProtocolViolation)
    return err(getCurrentExceptionMsg(), WaggleInvalidDataCause)
  except LPStreamError as exc:
    return err(exc)
  finally:
    if session != nil:
      p.forget(session)
    await noCancel stream.reset()
  return ok()

proc subscribe*(
    p: Waggle, stream: Stream, topicId: TopicId, handler: PiecesHandler
): Future[LPResult[void]] {.async: (raises: [CancelledError], raw: true).} =
  ## Takes ownership of a stream opened for WaggleCodec, sends the subscription,
  ## and receives until EOF, cancellation, or a returned error. The stream is reset
  ## on every exit.
  p.receiveStream(stream, topicId, handler, nil)

proc subscribers*(p: Waggle, topicId: TopicId): seq[PeerId] =
  ## Peers with an active inbound subscription for this topic.
  var peers: seq[PeerId]
  for session in p.streams:
    if session.ready and not session.receiving and not session.stream.closed and
        session.topicId == topicId:
      if session.stream.peerId notin peers:
        peers.add(session.stream.peerId)
  return peers

proc findSessionOpenWith(
    sessions: seq[TopicSession], peer: PeerId, topicId: TopicId
): Opt[TopicSession] =
  for session in sessions:
    if session.ready and not session.receiving and not session.stream.closed and
        session.stream.peerId == peer and session.topicId == topicId:
      return Opt.some(session)
  return Opt.none(TopicSession)

proc send*(
    p: Waggle, peer: PeerId, topicId: TopicId, msg: ObjectPieces
): Future[LPResult[bool]] {.async: (raises: [CancelledError]).} =
  ## Concurrent sends are serialized by a per-stream lock. A cancelled or failed
  ## write resets the stream because its frame may be incomplete.
  ## Returns ok(true) after writing, or ok(false) if no writable subscription exists.
  ## Validation and stream failures return errors; cancellation propagates.
  ## Do not mix this direct wire API with managed publishing on one subscription:
  ## direct sends bypass its queue and do not update reconciliation state.
  if msg.encodedSize() > p.maxMessageSize:
    return err(WaggleMessageTooLongCause)
  while true:
    let session = p.streams.findSessionOpenWith(peer, topicId)
    if session.isNone:
      return ok(false)
    let written = await session.get().sender.send(msg)
    if written.isErr or written.get():
      return written
    # The stream closed before writing; reselect after the lock wait, since
    # subscriptions may have changed while this send was suspended.

proc beginWriter(p: Waggle, session: TopicSession) =
  session.queue = newAsyncQueue[ObjectPieces](p.maxQueued)
  proc writeLoop() {.async: (raises: [CancelledError]).} =
    try:
      while true:
        let msg = await session.queue.popFirst()
        # Retirement may release this message while popFirst is resuming.
        if not session.ready:
          return
        session.releaseQueued(1, msg.encodedSize())
        let written = await session.sender.send(msg)
        if not session.ready:
          return
        if written.isErr:
          p.notify(
            WaggleEventKind.StreamFailed,
            session.link,
            session.topicId,
            reason = $written.error,
          )
          return
        if not written.get():
          return
    finally:
      await noCancel session.stream.reset()

  session.writer = writeLoop()
  p.tasks.trackFut(session.writer)

proc target(p: Waggle, link: WaggleConnection, topicId: TopicId): Opt[TopicSession] =
  for session in p.streams:
    if session.link == link and not session.receiving and session.ready and
        session.topicId == topicId and not session.stream.closed:
      return Opt.some(session)
  return Opt.none(TopicSession)

proc config(p: Waggle, topicId: TopicId): TopicConfig =
  p.topicConfigs.getOrDefault(topicId, p.defaultTopicConfig)

type QueueCapacity* = object
  slots*: int
  bytes*: int

proc remaining(p: Waggle, session: TopicSession): QueueCapacity =
  let limits = p.config(session.topicId)
  var available = QueueCapacity(
    slots: p.maxQueued - session.link.queued,
    bytes: p.maxQueuedBytes - session.link.queuedBytes,
  )
  # Unlike connection limits, topic limits can drop below current usage.
  if limits.maxQueued > 0:
    available.slots = min(available.slots, max(0, limits.maxQueued - session.queue.len))
  if limits.maxQueuedBytes > 0:
    available.bytes =
      min(available.bytes, max(0, limits.maxQueuedBytes - session.queuedBytes))
  return available

proc capacity*(
    p: Waggle, connectionId: ConnectionId, topicId: TopicId
): Opt[QueueCapacity] =
  ## Snapshot of the managed send budget. Does not reserve space or include active writes.
  for link in p.links:
    if link.id == connectionId:
      p.target(link, topicId).ifValue(session):
        return Opt.some(p.remaining(session))
  Opt.none(QueueCapacity)

proc enqueue(p: Waggle, session: TopicSession, msg: ObjectPieces): bool =
  let link = session.link
  let topicId = session.topicId
  if p.stopping or session.stream.closed:
    return false
  let size = msg.encodedSize()
  if size > p.maxMessageSize:
    p.notify(
      WaggleEventKind.OutgoingRejected, link, topicId, msg,
      "Outgoing message exceeds maximum length",
    )
    return false
  let available = p.remaining(session)
  if available.slots <= 0 or size > available.bytes:
    p.notify(WaggleEventKind.FullQueue, link, topicId)
    return false
  try:
    session.queue.addLastNoWait(msg)
    inc link.queued
    inc session.queued
    link.queuedBytes += size
    session.queuedBytes += size
    return true
  except AsyncQueueFullError:
    p.notify(WaggleEventKind.FullQueue, link, topicId)
    return false

include ./waggle/dissemination

proc receiveTopic(
    p: Waggle, link: WaggleConnection, topicId: TopicId, onOpen: OpenHandler
): Future[Opt[ReceiverFailure]] {.async: (raises: [CancelledError]).} =
  var stream: Stream
  let handler = p.topics.getOrDefault(topicId)
  var opening = true
  try:
    stream = await link.muxer.newStream()
    if not (await MultistreamSelect.select(stream, WaggleCodec)):
      return Opt.some((WaggleEventKind.StreamFailed, "Peer does not support Waggle"))
    proc onPieces(
        peer: PeerId, topicId: TopicId, msg: ObjectPieces
    ) {.async: (raises: [CancelledError]).} =
      if p.stopping or link notin p.links or topicId notin p.topics or
          p.topics.getOrDefault(topicId) != handler:
        return
      if handler != nil:
        await handler(peer, topicId, msg)
      else:
        p.processReceived(link, topicId, msg)

    dec link.opening
    opening = false
    let received = await p.receiveStream(stream, topicId, onPieces, onOpen)
    if received.isErr:
      if stream.remoteResetCode == Opt.some(WaggleNotInterested):
        return Opt.none(ReceiverFailure)
      let kind =
        if received.isOfError(WaggleInvalidDataCause):
          WaggleEventKind.InvalidData
        else:
          WaggleEventKind.StreamFailed
      return Opt.some((kind, $received.error))
  except InvalidVarintError, MaxSizeError:
    let kind =
      if opening: WaggleEventKind.StreamFailed else: WaggleEventKind.InvalidData
    return Opt.some((kind, getCurrentExceptionMsg()))
  except LPError as exc:
    return Opt.some((WaggleEventKind.StreamFailed, exc.msg))
  finally:
    if opening:
      dec link.opening
    if stream != nil:
      await noCancel stream.reset()
  return Opt.none(ReceiverFailure)

proc beginReceiver(
    p: Waggle, link: WaggleConnection, topicId: TopicId
): Result[void, string] =
  if p.stopping or topicId notin p.topics or link notin p.links:
    return ok()
  if link.readers.hasKey(topicId):
    if not link.readers.getOrDefault(topicId).finished():
      return ok()
    link.readers.del(topicId)
  let peer = link.muxer.connection.peerId
  let pending = p.pendingSlots(peer)
  let activePeer = p.streams.countIt(it.stream.peerId == peer)
  if p.streams.len + pending.total >= p.maxStreams or
      activePeer + pending.perPeer >= p.maxStreamsPerPeer:
    return err(WaggleStreamLimitCause)
  inc link.opening
  var opened: Stream
  proc onOpen(stream: Stream) {.gcsafe, raises: [].} =
    opened = stream
    p.notify(WaggleEventKind.ReceiveStreamOpened, link, topicId)

  let task = p.receiveTopic(link, topicId, onOpen)
  link.readers[topicId] = task
  task.addCallback proc(udata: pointer) {.gcsafe, raises: [].} =
    if link.readers.getOrDefault(topicId) == task:
      link.readers.del(topicId)
    if opened != nil:
      var reason = opened.closeReason(link)
      if reason == WaggleCloseReason.Unknown:
        reason =
          if task.completed() and task.value().isNone:
            WaggleCloseReason.EndOfStream
          else:
            WaggleCloseReason.StreamFailed
      p.notify(
        WaggleEventKind.ReceiveStreamClosed,
        link,
        topicId,
        closeReason = reason,
        resetCode = opened.remoteResetCode,
      )
    # A close handler may already have started the replacement receiver.
    if task.completed() and not p.stopping and link in p.links and topicId in p.topics and
        topicId notin link.readers:
      let failure = task.value()
      if failure.isSome:
        let (kind, reason) = failure.get()
        p.notify(kind, link, topicId, reason = reason)
  ok()

proc beginReceiverOrNotify(p: Waggle, link: WaggleConnection, topicId: TopicId) =
  let admission = p.beginReceiver(link, topicId)
  if admission.isErr:
    p.notify(WaggleEventKind.StreamFailed, link, topicId, reason = admission.error)

proc subscribe*(
    p: Waggle, topicId: TopicId, handler: PiecesHandler = nil
): Result[SubscriptionAttempt, string] =
  ## A handler receives every frame in order per stream, bypassing reconciliation.
  ## Unsubscribe before changing handlers or switching delivery modes.
  ## Register a topic and retry finished receivers on current connections.
  ## Validation errors leave registration unchanged. The topic remains registered
  ## when connections are blocked, and other or future connections are still attempted.
  ## Explicit admission failures are returned in the report, without failure events.
  ## Negotiation and subsequent stream failures are reported through events.
  if p.stopping:
    return err(WaggleStoppedCause)
  if topicId.len > p.maxTopicSize:
    return err(WaggleTopicTooLongCause)
  if p.topicWhitelist.isSome and topicId notin p.topicWhitelist.get():
    return err(WaggleTopicNotAllowedCause)
  let added = topicId notin p.topics
  if not added and p.topics.getOrDefault(topicId) != handler:
    return err(WaggleHandlerMismatchCause)
  if added and p.topics.len >= p.maxTopics:
    return err(WaggleSubscriptionLimitCause)
  ?p.state.reserveTopic(topicId)
  p.topics[topicId] = handler
  let links = p.links
  var attempt = SubscriptionAttempt(added: added)
  for link in links:
    if p.beginReceiver(link, topicId).isErr:
      attempt.blockedConnections.add(link.id)
  ok(attempt)

proc unsubscribe*(p: Waggle, topicId: TopicId): Future[bool] {.async: (raises: []).} =
  if topicId notin p.topics:
    return false
  p.topics.del(topicId)
  p.state.removeTopic(topicId)
  p.topicConfigs.del(topicId)
  var readers: seq[Future[Opt[ReceiverFailure]]]
  let links = p.links
  for link in links:
    link.readers.withValue(topicId, task):
      readers.add(task[])
  for task in readers:
    await task.cancelAndWait()
  # A concurrent subscribe waits for the old receiver to finish before reopening.
  for link in links:
    p.beginReceiverOrNotify(link, topicId)
  return true

proc removeConnection(p: Waggle, link: WaggleConnection) {.async: (raises: []).} =
  p.links.keepItIf(it != link)
  p.registeredMuxers.excl(link.muxer)
  p.state.removeConnection(link.id)
  let sessions = p.streams.filterIt(it.link == link)
  for session in sessions:
    await noCancel session.stream.reset()
  let readers = toSeq(link.readers.values)
  link.readers.clear()
  for task in readers:
    await task.cancelAndWait()

proc addConnection*(p: Waggle, muxer: Muxer): Result[bool, string] =
  ## Register an upgraded muxer whose stream handler routes incoming protocols.
  ## Pass a switch to Waggle.new for automatic connection discovery on start.
  if p.stopping or muxer == nil or muxer.connection == nil or muxer.connection.closed:
    return err(WaggleNoMuxerCause)
  if muxer in p.registeredMuxers:
    return ok(false)
  if p.links.len >= p.maxStreams:
    return err(WaggleConnectionLimitCause)
  inc p.nextConnectionId
  let link = WaggleConnection(id: p.nextConnectionId, muxer: muxer)
  p.links.add(link)
  p.registeredMuxers.incl(muxer)
  for topicId in toSeq(p.topics.keys):
    p.beginReceiverOrNotify(link, topicId)
  proc monitor() {.async: (raises: [CancelledError]).} =
    await muxer.connection.join()
    await p.removeConnection(link)

  p.tasks.trackFut(monitor())
  ok(true)

proc refreshConnections(p: Waggle) =
  for connections in p.manager.getConnections().values:
    for muxer in connections:
      let added = p.addConnection(muxer)
      if added.isErr:
        trace "Waggle connection not registered", reason = added.error

method start*(p: Waggle) {.async: (raises: [CancelledError]).} =
  p.stopping = false
  if p.manager != nil:
    if p.connHandler == nil:
      proc onConnection(
          peer: PeerId, event: ConnEvent
      ) {.async: (raises: [CancelledError]).} =
        if not p.stopping:
          for muxer in p.manager.getConnections(peer).get(@[]):
            let added = p.addConnection(muxer)
            if added.isErr:
              trace "Waggle connection not registered", reason = added.error

      p.connHandler = onConnection
    p.manager.addConnEventHandler(p.connHandler, ConnEventKind.Connected)
    p.refreshConnections()
  await procCall LPProtocol(p).start()

method stop*(p: Waggle) {.async: (raises: []).} =
  p.stopping = true
  if p.manager != nil and p.connHandler != nil:
    p.manager.removeConnEventHandler(p.connHandler, ConnEventKind.Connected)
    p.connHandler = nil
  let links = move p.links
  p.registeredMuxers.clear()
  var readers: seq[Future[Opt[ReceiverFailure]]]
  for link in links:
    readers.add(toSeq(link.readers.values))
    link.readers.clear()
  let streams = move p.streams
  await noCancel allFutures(streams.mapIt(it.stream.reset()))
  await readers.cancelAndWait()
  let tasks = move p.tasks
  await tasks.cancelAndWait()
  p.state = WaggleState.new(p.maxCachedObjects, p.maxTopics, p.objectLifetime)
  for topic in p.topics.keys:
    p.state.reserveTopic(topic).expect("registered topics fit within maxTopics")
  await procCall LPProtocol(p).stop()
