# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[importutils, sequtils, sets, tables]
import chronos
import ./utils
import ../../../../libp2p/[stream/bufferstream, muxers/muxer, varint]
import ../../../../libp2p/protocols/waggle {.all.}
import ../../../../libp2p/protocols/waggle/state {.all.}
import ../../../tools/[unittest, crypto, bufferstream, futures]

privateAccess(Waggle)
privateAccess(WaggleConnection)
privateAccess(TopicSession)
privateAccess(WaggleState)
privateAccess(state.TopicState)
privateAccess(CachedObject)

const topic = @[byte 0, 255, 1]

suite "Waggle wire messages":
  test "subscription uses field 1 with opaque bytes":
    let msg = TopicSubscription(topicId: topic)
    check msg.encode() == @[byte 0x0A, 3, 0, 255, 1]
    check TopicSubscription.decode(msg.encode()).get() == msg

  test "pieces use fields 1, 2 and 3":
    let msg = ObjectPieces(
      objectId: Opt.some(@[byte 1]),
      piecesMetadata: Opt.some(@[byte 2]),
      pieces: Opt.some(@[byte 3]),
    )
    check msg.encode() == @[byte 0x0A, 1, 1, 0x12, 1, 2, 0x1A, 1, 3]
    check msg.encodedSize() == msg.encode().len
    check ObjectPieces.decode(msg.encode()).get() == msg

  test "absent fields differ from present empty fields":
    let absent = ObjectPieces()
    let present = ObjectPieces(
      objectId: Opt.some(newSeq[byte]()),
      piecesMetadata: Opt.some(newSeq[byte]()),
      pieces: Opt.some(newSeq[byte]()),
    )
    check absent.encode().len == 0
    check present.encode() == @[byte 0x0A, 0, 0x12, 0, 0x1A, 0]
    check ObjectPieces.decode(absent.encode()).get() == absent
    check ObjectPieces.decode(present.encode()).get() == present

  test "default topics and payload-only frames are valid but truncation is rejected":
    check TopicSubscription.decode(@[]).get().topicId.len == 0
    check TopicSubscription.decode(@[byte 0x0A, 2, 1]).isErr
    check ObjectPieces.decode(@[byte 0x1A, 0]).get().pieces == Opt.some(newSeq[byte]())
    check ObjectPieces.decode(@[byte 0x0A, 1, 1, 0x1A, 2, 1]).isErr

  test "unknown fields are ignored":
    let msg = ObjectPieces(objectId: Opt.some(@[byte 1]))
    check ObjectPieces.decode(msg.encode() & @[byte 0x50, 1]).get() == msg

type TestStream = ref object of TestBufferStream
  readRequests: AsyncQueue[int]
  writes: AsyncQueue[seq[byte]]
  readFailure: ref LPStreamError
  wrapped: Stream

type FailingMuxer = ref object of Muxer

method newStream(
    m: FailingMuxer, name: string = "", lazy: bool = false
): Future[MuxedStream] {.async: (raises: [CancelledError, LPStreamError, MuxerError]).} =
  raise newException(MuxerError, "opening failed")

type TestStreamMuxer = ref object of Muxer
  stream: TestStream ## the stream every `newStream` returns

method newStream(
    m: TestStreamMuxer, name: string = "", lazy: bool = false
): Future[MuxedStream] {.async: (raises: [CancelledError, LPStreamError, MuxerError]).} =
  return m.stream

type StalledMuxer = ref object of Muxer

method newStream(
    m: StalledMuxer, name: string = "", lazy: bool = false
): Future[MuxedStream] {.async: (raises: [CancelledError, LPStreamError, MuxerError]).} =
  await waitForCancellation()
  return nil

method readOnce(
    s: TestStream, pbytes: pointer, nbytes: int
): Future[int] {.async: (raises: [CancelledError, LPStreamError]).} =
  await s.readRequests.addLast(nbytes)
  let count = await procCall BufferStream(s).readOnce(pbytes, nbytes)
  if s.readFailure != nil:
    raise s.readFailure
  return count

method getWrapped(s: TestStream): Connection =
  s.wrapped

func frame(data: seq[byte]): seq[byte] =
  let prefix = PB.toBytes(uint64(data.len))
  @(prefix.toOpenArray()) & data

proc ignorePieces(
    peer: PeerId, t: seq[byte], msg: ObjectPieces
) {.async: (raises: [CancelledError]).} =
  discard

suite "Waggle direct streams":
  const
    objectId = @[byte 42]
    firstPiece = 0b001
    secondPiece = 0b010
    allPieces = 0b011
    # BitShard and its BitMetadata track three pieces, so both reject metadata naming a fourth
    fourthPiece = 0b1000
    emptyTopic: seq[byte] = @[]
    otherTopic = @[byte 2]
    liveMuxerRequired = "Waggle requires a live running muxer"

  var
    waggle: Waggle
    streams: seq[TestStream]
    tasks: seq[Future[void]]

  proc openStream(peer: PeerId = PeerId.random(), wrapped: Stream = nil): TestStream =
    let writes = newAsyncQueue[seq[byte]]()
    proc write(
        data: sink seq[byte]
    ) {.async: (raises: [CancelledError, LPStreamError]).} =
      await writes.addLast(data)

    let stream = TestStream.new(write)
    stream.peerId = peer
    stream.wrapped = wrapped
    stream.readRequests = newAsyncQueue[int]()
    stream.writes = writes
    streams.add(stream)
    stream

  proc handle(stream: TestStream): Future[void] =
    let pending = waggle.handler(stream, WaggleCodec)
    tasks.add(pending)
    pending

  proc receive(
      stream: TestStream, t: seq[byte] = topic, handler: PiecesHandler = ignorePieces
  ): Future[LPResult[void]] =
    let pending = waggle.subscribe(stream, t, handler)
    tasks.add(pending.join())
    pending

  proc handshake(stream: TestStream, t: seq[byte] = topic) {.async.} =
    await stream.pushData(frame(TopicSubscription(topicId: t).encode()))
    # The next read after the handshake observes admission without a polling timer.
    while stream.peerId notin waggle.subscribers(t):
      discard await stream.readRequests.popFirst()

  proc recordEvents(): ref seq[WaggleEvent] =
    let events = new seq[WaggleEvent]
    waggle = Waggle.new(
      onEvent = proc(event: WaggleEvent) {.gcsafe, raises: [].} =
        events[].add(event)
    )
    events

  proc queueEvents(config = WaggleConfig()): AsyncQueue[WaggleEvent] =
    let events = newAsyncQueue[WaggleEvent]()
    proc onEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
      try:
        events.addLastNoWait(event)
      except AsyncQueueFullError:
        raiseAssert "an unbounded queue is never full"

    waggle = Waggle.new(config = config, onEvent = onEvent)
    events

  proc registeredConnection(peer: PeerId = PeerId.random()): TestStream =
    let connection = openStream(peer)
    doAssert waggle.addConnection(Muxer(connection: connection)).get()
    connection

  proc inboundSubscription(
      connection = registeredConnection(), t: seq[byte] = topic
  ): Future[TopicSession] {.async.} =
    let stream = openStream(connection.peerId, wrapped = connection)
    discard handle(stream)
    await handshake(stream, t)
    return waggle.streams.filterIt(it.stream == Stream(stream))[0]

  proc outboundSubscription(): Future[TestStream] {.async.} =
    let connection = openStream()
    let stream = openStream(connection.peerId, wrapped = connection)
    let muxer = TestStreamMuxer(connection: connection, stream: stream)
    doAssert waggle.addConnection(muxer).get()
    discard waggle.subscribe(topic).get()
    # the peer echoes the node's multistream header and Waggle codec
    for _ in 0 ..< 2:
      await stream.pushData(await stream.writes.popFirst())
    # the node sends its TopicSubscription, then waits for frames
    discard await stream.writes.popFirst()
    return stream

  setup:
    waggle = Waggle.new()
    streams = @[]
    tasks = @[]

  asyncTeardown:
    await waggle.stop()
    for stream in streams:
      await stream.reset()
    for task in tasks:
      await task.cancelAndWait()
    checkTrackers()

  asyncTest "restart preserves capacity reserved for subscriptions":
    privateAccess(Waggle)
    waggle = Waggle.new(config = WaggleConfig(maxTopics: 1))
    check waggle.subscribe(topic).get().added
    await waggle.stop()
    await waggle.start()
    let snapshot = BitShard(id: @[byte 1], have: 1)
    check waggle.state.store(@[byte 2], snapshot).isErr
    check not waggle.subscribe(topic).get().added
    check waggle.state.store(topic, snapshot).isOk
    check await waggle.unsubscribe(topic)
    check waggle.state.store(@[byte 2], snapshot).isOk

  asyncTest "send and subscribers isolate topics and ignore pending or closed streams":
    let stream = openStream()
    discard handle(stream)
    await handshake(stream)
    let other = openStream()
    discard handle(other)
    await handshake(other, @[])
    let pending = openStream()
    discard handle(pending)
    discard await pending.readRequests.popFirst()
    let msg = ObjectPieces(objectId: Opt.some(@[byte 42]))

    check:
      waggle.subscribers(topic) == @[stream.peerId]
      waggle.subscribers(@[]) == @[other.peerId]
      waggle.subscribers(@[byte 4]).len == 0
      not (await waggle.send(PeerId.random(), topic, msg)).get()
      not (await waggle.send(stream.peerId, @[byte 4], msg)).get()
      stream.writes.empty()
    check (await waggle.send(other.peerId, @[], msg)).get()
    check (await other.writes.popFirst()) == frame(msg.encode())
    check stream.writes.empty()

    await stream.reset()
    check:
      waggle.subscribers(topic).len == 0
      not (await waggle.send(stream.peerId, topic, msg)).get()

  asyncTest "send accepts the size limit and rejects a larger message without writing":
    let msg =
      ObjectPieces(objectId: Opt.some(@[byte 42]), pieces: Opt.some(newSeq[byte](16)))
    waggle = Waggle.new(config = WaggleConfig(maxMessageSize: msg.encodedSize()))
    let stream = openStream()
    discard handle(stream)
    await handshake(stream)

    check (await waggle.send(stream.peerId, topic, msg)).get()
    check (await stream.writes.popFirst()) == frame(msg.encode())
    let oversized =
      ObjectPieces(objectId: msg.objectId, pieces: Opt.some(newSeq[byte](17)))
    check:
      (await waggle.send(stream.peerId, topic, oversized)).isOfError(
        "Waggle message exceeds maximum length"
      )
      stream.writes.empty()
      not stream.closed

  asyncTest "concurrent sends serialize writes and preserve frames":
    const messageCount = 20
    let
      stream = openStream()
      started = newAsyncQueue[seq[byte]]()
      release = newAsyncQueue[bool]()
    discard handle(stream)
    await handshake(stream)
    stream.writeHandler = proc(
        data: sink seq[byte]
    ) {.async: (raises: [CancelledError, LPStreamError]).} =
      await started.addLast(data)
      discard await release.popFirst()

    var sends: seq[Future[LPResult[bool]]]
    for i in 0 ..< messageCount:
      sends.add(
        waggle.send(stream.peerId, topic, ObjectPieces(objectId: Opt.some(@[byte i])))
      )
    for i in 0 ..< messageCount:
      check (await started.popFirst()) ==
        frame(ObjectPieces(objectId: Opt.some(@[byte i])).encode())
      check started.empty()
      await release.addLast(true)
    for sending in sends:
      check (await sending).get()

  asyncTest "a failed write returns an error and resets the subscription":
    let stream = openStream()
    let handling = handle(stream)
    await handshake(stream)
    stream.writeHandler = proc(
        data: sink seq[byte]
    ) {.async: (raises: [CancelledError, LPStreamError]).} =
      raise newException(LPStreamError, "write failed")

    let written = await waggle.send(stream.peerId, topic, ObjectPieces())
    check:
      written.isOfError(WaggleWriteFailedCause)
      written.isOfError("write failed")
    await handling
    check:
      stream.wasResetLocally
      waggle.subscribers(topic).len == 0

  asyncTest "cancelling a write resets the stream and propagates cancellation":
    let
      stream = openStream()
      started = newAsyncEvent()
      release = newAsyncEvent()
    let handling = handle(stream)
    await handshake(stream)
    stream.writeHandler = proc(
        data: sink seq[byte]
    ) {.async: (raises: [CancelledError, LPStreamError]).} =
      started.fire()
      await release.wait()

    let sending = waggle.send(stream.peerId, topic, ObjectPieces())
    await started.wait()
    await sending.cancelAndWait()
    expect CancelledError:
      discard await sending
    await handling
    check:
      stream.wasResetLocally
      waggle.subscribers(topic).len == 0

  asyncTest "cancelling a queued send leaves the active write usable":
    let
      stream = openStream()
      started = newAsyncEvent()
      release = newAsyncEvent()
    discard handle(stream)
    await handshake(stream)
    stream.writeHandler = proc(
        data: sink seq[byte]
    ) {.async: (raises: [CancelledError, LPStreamError]).} =
      started.fire()
      await release.wait()

    let sending = waggle.send(stream.peerId, topic, ObjectPieces())
    await started.wait()
    let queued = waggle.send(stream.peerId, topic, ObjectPieces())
    await queued.cancelAndWait()
    expect CancelledError:
      discard await queued
    check not stream.closed
    release.fire()
    check (await sending).get()

  asyncTest "subscribe writes the handshake and dispatches pieces until EOF":
    let
      stream = openStream()
      received = newAsyncQueue[ObjectPieces]()
      metadata = ObjectPieces(
        objectId: Opt.some(@[byte 42]), piecesMetadata: Opt.some(@[byte 1])
      )
      piece = ObjectPieces(objectId: Opt.some(@[byte 42]), pieces: Opt.some(@[byte 2]))
    proc onPieces(
        peer: PeerId, t: seq[byte], msg: ObjectPieces
    ) {.async: (raises: [CancelledError]).} =
      check peer == stream.peerId
      check t == topic
      await received.addLast(msg)

    let receiving = receive(stream, handler = onPieces)
    check (await stream.writes.popFirst()) ==
      frame(TopicSubscription(topicId: topic).encode())
    check waggle.subscribers(topic).len == 0
    await stream.pushData(frame(metadata.encode()) & frame(piece.encode()))
    check (await received.popFirst()) == metadata
    check (await received.popFirst()) == piece
    await stream.pushEof()
    check (await receiving).isOk
    check stream.wasResetLocally

    let replacement = openStream(stream.peerId)
    discard receive(replacement)
    discard await replacement.writes.popFirst()
    check not replacement.closed

  asyncTest "subscribe rejects an oversized topic before writing":
    waggle = Waggle.new(config = WaggleConfig(maxTopicSize: topic.len - 1))
    let stream = openStream()
    check:
      (await receive(stream)).isOfError("Waggle topic exceeds maximum length")
      stream.writes.empty()
      stream.wasResetLocally

  asyncTest "the subscription limit is independent of the object frame limit":
    waggle = Waggle.new(config = WaggleConfig(maxMessageSize: 1))
    let stream = openStream()
    let maximum = newSeq[byte](1024)
    let receiving = receive(stream, maximum)
    check (await stream.writes.popFirst()) ==
      frame(TopicSubscription(topicId: maximum).encode())
    await receiving.cancelAndWait()
    check stream.localResetCode == Opt.some(WaggleUnsubscribe)
    check waggle.subscribe(newSeq[byte](1025)).isErr
    check WaggleConfig(maxTopicSize: 1025).validate().isErr

  asyncTest "a maximum-size inbound subscription fits the handshake limit":
    let events = queueEvents(WaggleConfig(maxMessageSize: 1))
    let connection = registeredConnection()
    let stream = openStream(connection.peerId, connection)
    let maximum = newSeq[byte](MaxWaggleTopicSize)
    discard handle(stream)
    await stream.pushData(frame(TopicSubscription(topicId: maximum).encode()))
    let event = await events.popFirst()
    check event.kind == WaggleEventKind.Subscribed
    check event.topicId == maximum

  asyncTest "subscribe rejects duplicate topics and releases them after cancellation":
    let stream = openStream()
    let receiving = receive(stream)
    discard await stream.writes.popFirst()
    let duplicate = openStream(stream.peerId)
    check:
      (await receive(duplicate)).isOfError("Duplicate Waggle topic stream")
      duplicate.wasResetLocally
      duplicate.writes.empty()
      not stream.closed

    await receiving.cancelAndWait()
    expect CancelledError:
      discard await receiving
    check stream.wasResetLocally
    let replacement = openStream(stream.peerId)
    discard receive(replacement)
    discard await replacement.writes.popFirst()
    check not replacement.closed

  asyncTest "subscribe enforces the total stream limit across peers":
    waggle = Waggle.new(config = WaggleConfig(maxStreams: 1))
    let stream = openStream()
    discard receive(stream)
    discard await stream.writes.popFirst()
    let rejected = openStream()
    check:
      (await receive(rejected)).isOfError("Waggle stream limit reached")
      rejected.wasResetLocally
      not stream.closed

  asyncTest "subscribe enforces per-peer limits without blocking another peer":
    waggle = Waggle.new(config = WaggleConfig(maxStreamsPerPeer: 1))
    let stream = openStream()
    discard receive(stream)
    discard await stream.writes.popFirst()
    let rejected = openStream(stream.peerId)
    check:
      (await receive(rejected, @[byte 4])).isOfError("Waggle stream limit reached")
      rejected.wasResetLocally
    let other = openStream()
    discard receive(other)
    discard await other.writes.popFirst()
    check not other.closed

  asyncTest "subscribe tags malformed protobuf, invalid lengths, and oversized frames":
    waggle = Waggle.new(config = WaggleConfig(maxMessageSize: 16))
    let peer = PeerId.random()
    for data in [
      frame(@[byte 0x1A, 1]), newSeqWith(10, byte 0x80), frame(newSeq[byte](17))
    ]:
      let stream = openStream(peer)
      let receiving = receive(stream)
      discard await stream.writes.popFirst()
      await stream.pushData(data)
      check:
        (await receiving).isOfError(WaggleInvalidDataCause)
        stream.wasResetLocally

  asyncTest "subscribe reports a truncated frame as a stream error":
    let stream = openStream()
    let receiving = receive(stream)
    discard await stream.writes.popFirst()
    await stream.pushData(@[byte 3, 0x12])
    await stream.pushEof()
    check:
      (await receiving).isOfError("Incomplete data received")
      stream.wasResetLocally

  asyncTest "subscribe returns transport read failures and resets the stream":
    let failures: array[4, ref LPStreamError] = [
      newLPStreamResetError(),
      newLPStreamClosedError(),
      newLPStreamConnDownError(),
      newException(LPStreamError, "read failed"),
    ]
    let peer = PeerId.random()
    for failure in failures:
      let stream = openStream(peer)
      let receiving = receive(stream)
      discard await stream.writes.popFirst()
      stream.readFailure = failure
      await stream.pushData(@[byte 0])
      check:
        (await receiving).isOfError(failure.msg)
        stream.wasResetLocally

  asyncTest "subscribe returns handshake write failures and resets the stream":
    let stream = openStream()
    stream.writeHandler = proc(
        data: sink seq[byte]
    ) {.async: (raises: [CancelledError, LPStreamError]).} =
      raise newException(LPStreamError, "handshake write failed")
    check:
      (await receive(stream)).isOfError("handshake write failed")
      stream.wasResetLocally

  asyncTest "handler rejects malformed, oversized, and trailing subscription data":
    var events: seq[WaggleEvent]
    waggle = Waggle.new(
      config = WaggleConfig(maxMessageSize: 16, maxTopicSize: topic.len),
      onEvent = proc(event: WaggleEvent) {.gcsafe, raises: [].} =
        events.add(event),
    )
    let valid = frame(TopicSubscription(topicId: topic).encode())
    let connection = registeredConnection()
    let peer = connection.peerId
    for data in [
      frame(@[byte 0x0A, 1]),
      newSeqWith(10, byte 0x80),
      frame(newSeq[byte](17)),
      frame(TopicSubscription(topicId: @[byte 1, 2, 3, 4]).encode()),
      valid & @[byte 1],
    ]:
      events.setLen(0)
      let stream = openStream(peer, wrapped = connection)
      let handling = handle(stream)
      await stream.pushData(data)
      await handling
      check:
        events.countIt(it.kind == WaggleEventKind.InvalidData) == 1
        events.countIt(it.kind == WaggleEventKind.StreamFailed) == 0
        stream.wasResetLocally
        waggle.subscribers(topic).len == 0

    let replacement = openStream(peer)
    discard handle(replacement)
    await handshake(replacement)
    check waggle.subscribers(topic) == @[peer]

  asyncTest "handler rejects duplicate subscriptions without closing the original":
    let stream = openStream()
    discard handle(stream)
    await handshake(stream)
    let duplicate = openStream(stream.peerId)
    let handling = handle(duplicate)
    await duplicate.pushData(frame(TopicSubscription(topicId: topic).encode()))
    await handling
    check:
      duplicate.wasResetLocally
      not stream.closed
      waggle.subscribers(topic) == @[stream.peerId]

  asyncTest "handler shares admission limits with receiving streams":
    waggle = Waggle.new(config = WaggleConfig(maxStreams: 1))
    let stream = openStream()
    discard receive(stream)
    discard await stream.writes.popFirst()
    let rejected = openStream()
    await handle(rejected)
    check:
      rejected.wasResetLocally
      not stream.closed
      waggle.subscribers(topic).len == 0

  asyncTest "subscriber FIN preserves delivery until reset":
    let stream = openStream()
    let handling = handle(stream)
    await handshake(stream)
    stream.readFailure = newLPStreamRemoteClosedError()
    await stream.pushEof()
    check await handling.isBlockedAfter(10.milliseconds)
    let msg = ObjectPieces()
    check (await waggle.send(stream.peerId, topic, msg)).get()
    check (await stream.writes.popFirst()) == @[byte 0]
    await stream.reset()
    await handling
    check waggle.subscribers(topic).len == 0

  asyncTest "an unregistered stream cannot replace a managed subscription":
    let connection = registeredConnection()
    let original = await inboundSubscription(connection)
    original.stream.muxerStreamId = Opt.some(1'u64)
    let duplicate = openStream(connection.peerId)
    duplicate.muxerStreamId = Opt.some(3'u64)
    let handling = handle(duplicate)
    await duplicate.pushData(frame(TopicSubscription(topicId: topic).encode()))
    await handling
    check duplicate.wasResetLocally
    check waggle.target(original.link, topic).get() == original
    check not original.stream.closed

  asyncTest "unsubscribe and replacement free queue capacity before notifying":
    for replace in [false, true]:
      let msg = ObjectPieces(pieces: Opt.some(@[byte 1]))
      let config = WaggleConfig(maxQueued: 1, maxQueuedBytes: msg.encodedSize())
      var observed: Opt[QueueCapacity]
      proc onEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
        if event.kind == WaggleEventKind.Unsubscribed and event.topicId == topic:
          observed = waggle.capacity(event.connectionId, otherTopic)

      waggle = Waggle.new(config = config, onEvent = onEvent)
      let connection = registeredConnection()
      let other = await inboundSubscription(connection, otherTopic)
      let stream = openStream(connection.peerId, connection)
      stream.muxerStreamId = Opt.some(1'u64)
      let handling = handle(stream)
      await handshake(stream)
      let session = waggle.target(other.link, topic).get()
      let started = newAsyncEvent()
      stream.writeHandler = proc(
          data: sink seq[byte]
      ) {.async: (raises: [CancelledError, LPStreamError]).} =
        started.fire()
        await waitForCancellation()

      check waggle.enqueue(session, msg)
      await started.wait()
      check waggle.enqueue(session, msg)
      if replace:
        let newer = openStream(connection.peerId, connection)
        newer.muxerStreamId = Opt.some(3'u64)
        discard handle(newer)
        await newer.pushData(frame(TopicSubscription(topicId: topic).encode()))
      else:
        await stream.reset()
      await handling
      check observed.get().slots == config.maxQueued
      check observed.get().bytes == config.maxQueuedBytes
      check other.link.queued == 0
      check other.link.queuedBytes == 0
      await waggle.stop()

  asyncTest "the highest stream ID wins even when handshakes finish out of order":
    let events = queueEvents()
    let connection = registeredConnection()
    let first = openStream(connection.peerId, connection)
    let delayed = openStream(connection.peerId, connection)
    let newest = openStream(connection.peerId, connection)
    first.muxerStreamId = Opt.some(1'u64)
    delayed.muxerStreamId = Opt.some(3'u64)
    newest.muxerStreamId = Opt.some(5'u64)
    let oldTask = handle(first)
    await handshake(first)
    let old = (await events.popFirst()).sender
    let started = newAsyncEvent()
    first.writeHandler = proc(
        data: sink seq[byte]
    ) {.async: (raises: [CancelledError, LPStreamError]).} =
      started.fire()
      await waitForCancellation()
    check waggle.publish(topic, BitShard(id: objectId, have: firstPiece)).get() == 1
    await started.wait()
    let waiting = old.send(ObjectPieces())
    let delayedTask = handle(delayed)
    discard handle(newest)
    let data = frame(TopicSubscription(topicId: topic).encode())
    await newest.pushData(data)
    let replaced = await events.popFirst()
    check replaced.kind == WaggleEventKind.Unsubscribed
    check replaced.closeReason == WaggleCloseReason.Replaced
    let current = (await events.popFirst()).sender
    await delayed.pushData(data)
    await delayedTask
    await oldTask
    check not (await waiting).get()
    check:
      first.localResetCode == Opt.some(0'u32)
      delayed.localResetCode == Opt.some(0'u32)
      events.empty()
      not (await old.send(ObjectPieces())).get()
      (await current.send(ObjectPieces())).get()
      (await newest.writes.popFirst()) == @[byte 0]

  asyncTest "handler cleans up EOF before and during the handshake":
    waggle = Waggle.new(config = WaggleConfig(maxStreams: 1))
    let peer = PeerId.random()
    for partial in [false, true]:
      let stream = openStream(peer)
      let handling = handle(stream)
      if partial:
        await stream.pushData(@[byte 5, 0x0A])
      await stream.pushEof()
      await handling
      check stream.wasResetLocally
    let replacement = openStream(peer)
    discard handle(replacement)
    await handshake(replacement)

  asyncTest "handler cancellation releases admission before and after the handshake":
    waggle = Waggle.new(config = WaggleConfig(maxStreams: 1))
    let peer = PeerId.random()
    for subscribed in [false, true]:
      let stream = openStream(peer)
      let handling = handle(stream)
      if subscribed:
        await handshake(stream)
      else:
        discard await stream.readRequests.popFirst()
      await handling.cancelAndWait()
      expect CancelledError:
        await handling
      check:
        stream.wasResetLocally
        waggle.subscribers(topic).len == 0
    let replacement = openStream(peer)
    discard handle(replacement)
    await handshake(replacement)

  asyncTest "stop closes both directions and rejects subscriptions until restarted":
    let stream = openStream()
    let handling = handle(stream)
    await handshake(stream)
    let outbound = openStream(stream.peerId)
    let receiving = receive(outbound)
    discard await outbound.writes.popFirst()
    check waggle.subscribers(topic) == @[stream.peerId]

    await waggle.stop()
    await handling
    discard await receiving
    check:
      stream.wasResetLocally
      outbound.wasResetLocally
      waggle.subscribers(topic).len == 0
    let rejected = openStream()
    check (await receive(rejected)).isOfError("Waggle has stopped")
    let rejectedInbound = openStream()
    await handle(rejectedInbound)
    check rejectedInbound.wasResetLocally

    await waggle.start()
    let replacement = openStream()
    discard handle(replacement)
    await handshake(replacement)
    check waggle.subscribers(topic) == @[replacement.peerId]

  asyncTest "pending inbound handshakes count against the total stream limit":
    waggle = Waggle.new(config = WaggleConfig(maxStreams: 1))
    let first = openStream()
    discard handle(first)
    discard await first.readRequests.popFirst()
    let rejected = openStream()
    await handle(rejected)
    check rejected.wasResetLocally
    await handshake(first)
    check waggle.subscribers(topic) == @[first.peerId]

  asyncTest "pending inbound handshakes count against per-peer limits":
    waggle = Waggle.new(config = WaggleConfig(maxStreamsPerPeer: 1))
    let first = openStream()
    discard handle(first)
    discard await first.readRequests.popFirst()
    let rejected = openStream(first.peerId)
    await handle(rejected)
    check rejected.wasResetLocally
    let other = openStream()
    discard handle(other)
    await handshake(other)
    check waggle.subscribers(topic) == @[other.peerId]

  asyncTest "registered connections filter topics, report events and close subscriptions":
    var events: seq[WaggleEvent]
    waggle = Waggle.new(
      config = WaggleConfig(topicWhitelist: Opt.some([topic].toHashSet())),
      onEvent = proc(event: WaggleEvent) {.gcsafe, raises: [].} =
        events.add(event),
    )
    let connection = openStream()
    let muxer = Muxer(connection: connection)
    let first = openStream(connection.peerId, wrapped = connection)
    let firstHandling = handle(first)
    await handshake(first)
    check events.len == 0
    check waggle.addConnection(muxer).get()
    check not waggle.addConnection(muxer).get()

    let duplicate = openStream(connection.peerId, wrapped = connection)
    let duplicateHandling = handle(duplicate)
    await duplicate.pushData(frame(TopicSubscription(topicId: topic).encode()))
    await duplicateHandling
    check waggle.subscribers(topic) == @[connection.peerId]
    check events.len == 1
    check events[0].kind == WaggleEventKind.InvalidData
    check events[0].reason == "Duplicate Waggle topic stream"

    let blocked = openStream(connection.peerId, wrapped = connection)
    let blockedHandling = handle(blocked)
    await blocked.pushData(frame(TopicSubscription(topicId: @[byte 2]).encode()))
    await blockedHandling
    check waggle.subscribers(@[byte 2]).len == 0
    check blocked.localResetCode == Opt.some(WaggleNotInterested)
    check events.len == 1

    let truncated = openStream(connection.peerId, wrapped = connection)
    let truncatedHandling = handle(truncated)
    await truncated.pushData(@[byte 5])
    await truncated.pushEof()
    await truncatedHandling
    check:
      events.countIt(it.kind == WaggleEventKind.InvalidData) == 1
      events[^1].kind == WaggleEventKind.StreamFailed
    await first.reset()
    await firstHandling
    check waggle.subscribers(topic).len == 0

    let accepted = openStream(connection.peerId, wrapped = connection)
    let acceptedHandling = handle(accepted)
    await handshake(accepted)
    let opened = events.filterIt(it.kind == WaggleEventKind.Subscribed)
    check opened.len == 1
    check opened[0].topicId == topic
    check opened[0].connectionId != 0
    check events.allIt(
      it.peerId == connection.peerId and it.connectionId == opened[0].connectionId
    )
    await connection.close()
    await acceptedHandling
    check accepted.closed
    check waggle.subscribers(topic).len == 0
    let closed = events.filterIt(it.kind == WaggleEventKind.Unsubscribed)
    check closed.len == 1
    check closed[0].peerId == connection.peerId
    check closed[0].connectionId == opened[0].connectionId
    check closed[0].topicId == topic

  asyncTest "stop suppresses queued receiver failures":
    var failures = 0
    waggle = Waggle.new(
      onEvent = proc(event: WaggleEvent) {.gcsafe, raises: [].} =
        if event.kind in {WaggleEventKind.StreamFailed, WaggleEventKind.InvalidData}:
          inc failures
    )
    let connection = openStream()
    let muxer = FailingMuxer(connection: connection)
    check waggle.addConnection(muxer).get()
    check waggle.subscribe(topic).get().added
    check failures == 0
    await waggle.stop()
    let drained = newAsyncEvent()
    callSoon proc(udata: pointer) {.gcsafe, raises: [].} =
      drained.fire()
    await drained.wait()
    check failures == 0

  asyncTest "late connection registration survives stop and restart":
    var
      events: seq[WaggleEvent]
      subscribed =
        Future[WaggleEvent].Raising([CancelledError]).init("waggle-test-subscribed")
    waggle = Waggle.new(
      onEvent = proc(event: WaggleEvent) {.gcsafe, raises: [].} =
        events.add(event)
        if event.kind == WaggleEventKind.Subscribed and not subscribed.finished():
          subscribed.complete(event)
    )
    let connection = openStream()
    let muxer = Muxer(connection: connection)
    var previousId: ConnectionId
    for cycle in 0 .. 1:
      if cycle > 0:
        await waggle.start()
        subscribed =
          Future[WaggleEvent].Raising([CancelledError]).init("waggle-test-resubscribed")
      let stream = openStream(connection.peerId, wrapped = connection)
      let handling = handle(stream)
      discard await stream.readRequests.popFirst()
      check waggle.addConnection(muxer).get()
      await stream.pushData(frame(TopicSubscription(topicId: topic).encode()))
      let opened = await subscribed
      check:
        opened.peerId == connection.peerId
        opened.topicId == topic
        opened.connectionId > previousId
      previousId = opened.connectionId

      await waggle.stop()
      await handling
      check:
        stream.wasResetLocally
        waggle.subscribers(topic).len == 0
        not connection.closed
        events[^1].kind == WaggleEventKind.Unsubscribed
        events[^1].connectionId == opened.connectionId
        events[^1].topicId == topic
    check events.len == 4

  asyncTest "an update sends nothing to a known peer over forwardFanout while an unknown peer gets our metadata":
    var config = WaggleConfig().defaultTopicConfig
    config.forwardFanout = 1
    check waggle.setTopicConfig(topic, config).isOk
    var known: seq[TopicSession]
    for _ in 0 ..< 2:
      known.add(await inboundSubscription())
    let unknown = await inboundSubscription()
    # the first piece is cached, as by a publish made before these peers subscribed
    check waggle.state.store(topic, BitShard(id: objectId, have: firstPiece)).isOk
    # the known peers hold the first piece too, so no reply carries our metadata to them
    for session in known:
      let action = waggle.state.received(
        topic,
        session.link.id,
        session.stream.peerId,
        ObjectPieces(
          objectId: Opt.some(objectId), piecesMetadata: Opt.some(@[byte firstPiece])
        ),
      )
      check action.get().reply.isNone

    check:
      # one known peer is forwarded the second piece and the unknown peer is sent our metadata
      waggle.publish(topic, BitShard(id: objectId, have: allPieces)).get() == 2
      # the other known peer gets nothing, not even our metadata
      known.mapIt(toSeq(it.queue)).concat() ==
        @[
          ObjectPieces(
            objectId: Opt.some(objectId),
            piecesMetadata: Opt.some(@[byte allPieces]),
            pieces: Opt.some(@[byte secondPiece]),
          )
        ]
      # the unknown peer gets our metadata through discovery
      toSeq(unknown.queue) ==
        @[
          ObjectPieces(
            objectId: Opt.some(objectId), piecesMetadata: Opt.some(@[byte allPieces])
          )
        ]

  asyncTest "gossipFanout limits discovery after an update":
    var config = WaggleConfig().defaultTopicConfig
    # an update sends metadata to at most one peer with unknown state
    config.gossipFanout = 1
    check waggle.setTopicConfig(topic, config).isOk
    var unknown: seq[TopicSession]
    for _ in 0 ..< 2:
      unknown.add(await inboundSubscription())
    # the first piece is cached, as by a publish made before these peers subscribed
    check waggle.state.store(topic, BitShard(id: objectId, have: firstPiece)).isOk

    check:
      waggle.publish(topic, BitShard(id: objectId, have: allPieces)).get() == 1
      # one peer is sent our metadata and the other gets nothing
      unknown.mapIt(it.queue.toSeq()).concat() ==
        @[
          ObjectPieces(
            objectId: Opt.some(objectId), piecesMetadata: Opt.some(@[byte allPieces])
          )
        ]

  asyncTest "forwardFanout counts only the forwards that carry pieces":
    var config = WaggleConfig().defaultTopicConfig
    # on an update, at most one known peer is sent pieces
    config.forwardFanout = 1
    check waggle.setTopicConfig(topic, config).isOk
    let withAllPieces = await inboundSubscription()
    let withFirstPiece = await inboundSubscription()
    # the node holds the first piece
    check waggle.state.store(topic, BitShard(id: objectId, have: firstPiece)).isOk
    # withAllPieces reports holding both pieces, and withFirstPiece only the first
    for (session, pieces) in [(withAllPieces, allPieces), (withFirstPiece, firstPiece)]:
      check waggle.state.received(
        topic,
        session.link.id,
        session.stream.peerId,
        ObjectPieces(
          objectId: Opt.some(objectId), piecesMetadata: Opt.some(@[byte pieces])
        ),
      ).isOk

    check:
      # the node gains the second piece and sends each peer one message
      waggle.publish(topic, BitShard(id: objectId, have: allPieces)).get() == 2
      # withAllPieces holds both pieces already, so it is sent only the node's metadata
      withAllPieces.queue.toSeq() ==
        @[
          ObjectPieces(
            objectId: Opt.some(objectId), piecesMetadata: Opt.some(@[byte allPieces])
          )
        ]
      # withFirstPiece is sent the second piece, the one payload forwardFanout allows
      withFirstPiece.queue.toSeq() ==
        @[
          ObjectPieces(
            objectId: Opt.some(objectId),
            piecesMetadata: Opt.some(@[byte allPieces]),
            pieces: Opt.some(@[byte secondPiece]),
          )
        ]

  asyncTest "an update that reaches no subscriber fails and can be retried unchanged":
    var config = WaggleConfig().defaultTopicConfig
    # an update does not send metadata to peers with unknown state
    config.gossipFanout = 0
    check waggle.setTopicConfig(topic, config).isOk
    let subscription = await inboundSubscription()
    # the first piece is cached, as by a publish made before the peer subscribed
    check waggle.state.store(topic, BitShard(id: objectId, have: firstPiece)).isOk
    let update = BitShard(id: objectId, have: allPieces)

    check:
      # an update skips peers with unknown state
      waggle.publish(topic, update).error == "Message not sent on any connection"
      # the failed publish still cached update, so this publish is unchanged and seeds
      # peers with unknown state
      waggle.publish(topic, update).get() == 1
      subscription.queue.toSeq() ==
        @[
          ObjectPieces(
            objectId: Opt.some(objectId),
            piecesMetadata: Opt.some(@[byte allPieces]),
            pieces: Opt.some(@[byte allPieces]),
          )
        ]

  test "publish with no subscriber fails and caches nothing":
    check:
      # no peer has subscribed to the node
      waggle.publish(topic, BitShard(id: objectId, have: firstPiece)).error ==
        "No peers subscribed to the topic"
      # the refused publish caches no snapshot of the object
      not waggle.state.hasLocal(topic, objectId)

  asyncTest "publish fails for a nil shard while a peer is subscribed":
    # a peer subscribes, so publish has someone to send the shard to
    discard await inboundSubscription()
    # the nil shard is refused before publish reads it
    check waggle.publish(topic, nil).error == "Waggle is stopped or the shard is nil"

  asyncTest "publish fails when the cached snapshot rejects the update's metadata":
    # a peer subscribes, so publish has someone to send the update to
    let subscription = await inboundSubscription()
    # the cache holds a snapshot of the object with the first piece
    check waggle.state.store(topic, BitShard(id: objectId, have: firstPiece)).isOk

    check:
      # the cached snapshot's metadata rejects the update's, which names the fourth piece
      waggle.publish(topic, BitShard(id: objectId, have: fourthPiece)).error ==
        "invalid bit metadata"
      # the refused update queues nothing
      subscription.queue.empty()
      # the cache still holds the snapshot with the first piece
      BitShard(waggle.state.topics[topic].local[objectId].shard).have == firstPiece

  asyncTest "a published snapshot expires after the configured objectLifetime":
    const objectLifetime = 50.milliseconds
    waggle = Waggle.new(config = WaggleConfig(objectLifetime: objectLifetime))
    # a peer subscribes, so publish has someone to send the snapshot to
    discard await inboundSubscription()

    check:
      # the publish sends the snapshot to the peer
      waggle.publish(topic, BitShard(id: objectId, have: firstPiece)).get() == 1
      # the publish caches the snapshot
      waggle.state.hasLocal(topic, objectId)
      # the snapshot is gone once the configured lifetime has passed
      not waggle.state.hasLocal(topic, objectId, Moment.now() + objectLifetime)

  asyncTest "clean EOF ends the local receive stream without a failure":
    let events = queueEvents()
    let stream = await outboundSubscription()
    let opened = await events.popFirst()
    stream.readFailure = newLPStreamRemoteClosedError()
    await stream.pushEof()
    let closed = await events.popFirst()
    check:
      opened.kind == WaggleEventKind.ReceiveStreamOpened
      closed.kind == WaggleEventKind.ReceiveStreamClosed
      closed.connectionId == opened.connectionId
      closed.topicId == topic
      closed.peerId == stream.peerId
      events.len == 0
      topic notin waggle.links[0].readers

  asyncTest "a clean close callback can immediately renew its receiver":
    let connection = openStream()
    let first = openStream(connection.peerId, wrapped = connection)
    let replacement = openStream(connection.peerId, wrapped = connection)
    let muxer = TestStreamMuxer(connection: connection, stream: first)
    var openings = 0
    waggle = Waggle.new(
      onEvent = proc(event: WaggleEvent) {.gcsafe, raises: [].} =
        if event.kind == WaggleEventKind.ReceiveStreamOpened:
          inc openings
        elif event.kind == WaggleEventKind.ReceiveStreamClosed and openings == 1:
          doAssert not waggle.subscribe(topic).get().added
    )
    check waggle.addConnection(muxer).get()
    check waggle.subscribe(topic).get().added
    for stream in [first, replacement]:
      for _ in 0 ..< 2:
        await stream.pushData(await stream.writes.popFirst())
      check (await stream.writes.popFirst()) ==
        frame(TopicSubscription(topicId: topic).encode())
      if stream == first:
        muxer.stream = replacement
        first.readFailure = newLPStreamRemoteClosedError()
        await first.pushEof()
    check openings == 2

  asyncTest "event senders target exactly one subscription and expire on renewal":
    let events = queueEvents()
    let first = registeredConnection()
    let second = registeredConnection(first.peerId)
    let original = await inboundSubscription(first)
    let old = (await events.popFirst()).sender
    let parallel = await inboundSubscription(second)
    let current = (await events.popFirst()).sender
    let msg = ObjectPieces(objectId: Opt.some(@[byte 9]))
    check (await current.send(msg)).get()
    check (await TestStream(parallel.stream).writes.popFirst()) == frame(msg.encode())
    check TestStream(original.stream).writes.empty()
    await original.stream.reset()
    check (await events.popFirst()).kind == WaggleEventKind.Unsubscribed
    let replacement = await inboundSubscription(first)
    let fresh = (await events.popFirst()).sender
    check not (await old.send(msg)).get()
    check TestStream(replacement.stream).writes.empty()
    check (await fresh.send(msg)).get()
    check (await TestStream(replacement.stream).writes.popFirst()) == frame(
      msg.encode()
    )

  asyncTest "lowering topic limits below queued usage leaves zero capacity":
    let connection = registeredConnection()
    let session = await inboundSubscription(connection)
    let msg = ObjectPieces(objectId: Opt.some(@[byte 1]))
    check waggle.enqueue(session, msg)
    check waggle.enqueue(session, msg)

    var config = WaggleConfig().defaultTopicConfig
    config.maxQueued = 1
    config.maxQueuedBytes = msg.encodedSize()
    check waggle.setTopicConfig(topic, config).isOk
    check waggle.capacity(session.link.id, topic).get() == QueueCapacity()
    check not waggle.enqueue(session, msg)
    await waggle.stop()

  asyncTest "topic limits preserve room for another subscriber stream":
    for byBytes in [false, true]:
      let msg = ObjectPieces(objectId: Opt.some(@[byte 1]))
      waggle = Waggle.new(
        config = WaggleConfig(maxQueued: 2, maxQueuedBytes: 2 * msg.encodedSize())
      )
      var config = WaggleConfig().defaultTopicConfig
      if byBytes:
        config.maxQueuedBytes = msg.encodedSize()
      else:
        config.maxQueued = 1
      check waggle.setTopicConfig(topic, config).isOk
      let connection = registeredConnection()
      let hot = await inboundSubscription(connection)
      let other = await inboundSubscription(connection, otherTopic)
      let id = hot.link.id
      check waggle.capacity(id, topic).isSome
      check waggle.enqueue(hot, msg)
      let remaining = waggle.capacity(id, topic).get()
      check (if byBytes: remaining.bytes == 0 else: remaining.slots == 0)
      check not waggle.enqueue(hot, msg)
      check waggle.enqueue(other, msg)
      check not waggle.enqueue(other, msg)
      discard await TestStream(hot.stream).writes.popFirst()
      check waggle.enqueue(hot, msg)
      await waggle.stop()

  asyncTest "a message handled after unsubscribe is dropped":
    let events = recordEvents()
    let stream = await outboundSubscription()

    # pushData completes the receiver's pending read, which unsubscribe's cancel
    # cannot interrupt, so the receiver handles this message after the topic is gone
    await stream.pushData(
      frame(
        ObjectPieces(
          objectId: Opt.some(objectId), piecesMetadata: Opt.some(@[byte firstPiece])
        ).encode()
      )
    )
    check:
      await waggle.unsubscribe(topic)
      events[].mapIt(it.kind) ==
        @[WaggleEventKind.ReceiveStreamOpened, WaggleEventKind.ReceiveStreamClosed]
      # the message creates no state for the unsubscribed topic
      not waggle.state.topics.hasKey(topic)

  asyncTest "transport failures before the handshake are reported as stream failures":
    let failures: array[5, ref LPStreamError] = [
      newLPStreamResetError(),
      newLPStreamRemoteClosedError(),
      newLPStreamClosedError(),
      newLPStreamConnDownError(),
      newException(LPStreamError, "read failed"),
    ]
    for failure in failures:
      let events = recordEvents()
      let connection = registeredConnection()
      let stream = openStream(connection.peerId, wrapped = connection)
      let handling = handle(stream)

      stream.readFailure = failure
      await stream.pushEof()
      await handling
      check:
        events[].len == 1
        events[][0].kind == WaggleEventKind.StreamFailed
        events[][0].peerId == connection.peerId
        events[][0].connectionId == waggle.links[0].id
        events[][0].topicId.len == 0
        events[][0].reason == failure.msg
        stream.wasResetLocally
        waggle.streams.len == 0

  asyncTest "a stream arriving after stop is refused with no event":
    let events = recordEvents()
    let connection = registeredConnection()
    # stop unregisters the connection
    await waggle.stop()

    # the stopped Waggle refuses the peer's stream before reading its TopicSubscription
    let stream = openStream(connection.peerId, wrapped = connection)
    await handle(stream)
    check:
      stream.wasResetLocally
      # events require a registered connection, so the refusal raises none
      events[].len == 0

  asyncTest "a stream without its TopicSubscription does not count as a duplicate":
    let pending = openStream()
    discard handle(pending)
    # pending's session exists, and its topic id stays empty until its
    # TopicSubscription arrives
    discard await pending.readRequests.popFirst()

    # only ready sessions count as duplicates, so the same peer's subscription to
    # the empty topic is accepted
    let stream = openStream(pending.peerId)
    discard handle(stream)
    await handshake(stream, emptyTopic)
    check waggle.subscribers(emptyTopic) == @[stream.peerId]

  asyncTest "send ignores the node's own subscription to the peer":
    # the node subscribes to the peer, and the peer does not subscribe to the node
    let stream = openStream()
    discard receive(stream)
    # the node writes its TopicSubscription first
    discard await stream.writes.popFirst()

    check:
      not (
        await waggle.send(
          stream.peerId, topic, ObjectPieces(objectId: Opt.some(objectId))
        )
      ).get()
      # the node writes nothing after its TopicSubscription
      stream.writes.empty()

  asyncTest "send ignores a stream whose TopicSubscription has not arrived":
    let pending = openStream()
    discard handle(pending)
    # the node accepts pending and keeps its topic empty until its TopicSubscription arrives
    discard await pending.readRequests.popFirst()

    check:
      # the peer has subscribed to no topic yet, the empty topic included
      not (
        await waggle.send(
          pending.peerId, emptyTopic, ObjectPieces(objectId: Opt.some(objectId))
        )
      ).get()
      pending.writes.empty()

  asyncTest "a queued send uses another subscription after the active write fails":
    let events = queueEvents()
    let peer = PeerId.random()
    # the peer subscribes to topic on two connections
    let first = openStream(peer, wrapped = registeredConnection(peer))
    let second = openStream(peer, wrapped = registeredConnection(peer))
    discard handle(first)
    discard handle(second)
    var sender: PieceSender
    for stream in [first, second]:
      await stream.pushData(frame(TopicSubscription(topicId: topic).encode()))
      let event = await events.popFirst()
      check event.kind == WaggleEventKind.Subscribed
      if stream == first:
        sender = event.sender

    let
      started = newAsyncEvent()
      release = newAsyncEvent()
    # the first connection's write is held until released, then fails
    first.writeHandler = proc(
        data: sink seq[byte]
    ) {.async: (raises: [CancelledError, LPStreamError]).} =
      started.fire()
      await release.wait()
      raise newException(LPStreamError, "write failed")

    let msg = ObjectPieces(objectId: Opt.some(objectId))
    # send picks the first connection's subscription, admitted first
    let active = waggle.send(peer, topic, msg)
    await started.wait()
    # Both calls wait on the same lock. Only the peer-based send can reselect.
    let scoped = sender.send(msg)
    check not scoped.finished
    let queued = waggle.send(peer, topic, msg)
    release.fire()

    check:
      (await active).isOfError("write failed")
      not (await scoped).get()
      (await queued).get()
      waggle.subscribers(topic) == @[peer]
    require second.writes.len == 1
    check (await second.writes.popFirst()) == frame(msg.encode())

  asyncTest "subscribe applies backpressure while its handler runs":
    let
      stream = openStream()
      received = newAsyncQueue[ObjectPieces]()
      release = newAsyncEvent()
      messages = (1 .. 2).mapIt(ObjectPieces(objectId: Opt.some(@[byte it])))
    proc onPieces(
        peer: PeerId, t: seq[byte], msg: ObjectPieces
    ) {.async: (raises: [CancelledError]).} =
      await received.addLast(msg)
      # the first message holds the handler until the test releases it
      await release.wait()

    discard receive(stream, handler = onPieces)
    # the node writes its TopicSubscription first
    discard await stream.writes.popFirst()
    await stream.pushData(messages.mapIt(frame(it.encode())).concat())
    check:
      (await received.popFirst()) == messages[0]
      # the second frame is already buffered, and the node reads it only
      # once the handler returns
      received.empty()

    release.fire()
    check:
      (await received.popFirst()) == messages[1]

  test "subscribe raises an AssertionDefect for a nil handler before writing":
    let stream = openStream()
    expect AssertionDefect:
      discard waggle.subscribe(stream, topic, nil)
    # the node never sends its TopicSubscription
    check stream.writes.empty()

  asyncTest "queue limits exclude the active write":
    let connection = registeredConnection()
    let stream = openStream(connection.peerId, wrapped = connection)
    discard handle(stream)
    await handshake(stream)
    let
      started = newAsyncEvent()
      release = newAsyncEvent()
    # every write to the subscriber is held
    stream.writeHandler = proc(
        data: sink seq[byte]
    ) {.async: (raises: [CancelledError, LPStreamError]).} =
      started.fire()
      await release.wait()

    check waggle.publish(topic, BitShard(id: objectId, have: firstPiece)).get() == 1
    # wait until the writer takes the message off the queue and writes it
    await started.wait()
    check:
      # the message counts against neither limit while it is written
      waggle.links[0].queued == 0
      waggle.links[0].queuedBytes == 0

  asyncTest "the queued message limit is per connection and shared by its topics":
    let shards = (1 .. 2).mapIt(BitShard(id: @[byte it], have: firstPiece))
    waggle = Waggle.new(config = WaggleConfig(maxQueued: 1))
    # the first connection's peer subscribes to two topics, the second's to one
    let firstConnection = registeredConnection()
    let first = await inboundSubscription(firstConnection)
    discard await inboundSubscription(firstConnection, otherTopic)
    let second = await inboundSubscription()

    check:
      # shards[0] fills the first connection's limit
      waggle.publish(otherTopic, shards[0]).get() == 1
      # shards[1] is queued on the second connection only
      waggle.publish(topic, shards[1]).get() == 1
      # the first connection's topics share its limit
      first.queue.empty()
      # the second connection's limit is its own
      second.queue.toSeq().mapIt(it.objectId.get()) == @[shards[1].id]

  asyncTest "recursive failure events are dropped per connection and topic":
    let
      config = WaggleConfig(maxQueued: 1)
      events = newAsyncQueue[WaggleEvent]()
      peer = PeerId.random()
      oversized = BitShard(id: newSeq[byte](config.maxMessageSize), have: firstPiece)
    proc onEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
      try:
        events.addLastNoWait(event)
      except AsyncQueueFullError:
        raiseAssert "an unbounded queue is never full"
      if event.kind == WaggleEventKind.FullQueue:
        # these publishes run inside the failure handler, so their failures are recursive
        discard waggle.publish(topic, oversized)
        discard waggle.publish(otherTopic, oversized)

    waggle = Waggle.new(config = config, onEvent = onEvent)
    proc subscribedConnectionId(
        connection: TestStream, t: seq[byte]
    ): Future[ConnectionId] {.async.} =
      let stream = openStream(peer, wrapped = connection)
      discard handle(stream)
      await stream.pushData(frame(TopicSubscription(topicId: t).encode()))
      return (await events.popFirst()).connectionId

    let
      connection = registeredConnection(peer)
      otherConnection = registeredConnection(peer)
      # the peer subscribes to topic on both connections and to otherTopic on connection
      connectionId = await subscribedConnectionId(connection, topic)
      otherConnectionId = await subscribedConnectionId(otherConnection, topic)
    discard await subscribedConnectionId(connection, otherTopic)

    check:
      # fills connection's limit, which both its topics share
      waggle.publish(otherTopic, BitShard(id: @[byte 1], have: firstPiece)).get() == 1
      # connection is at its limit, so only otherConnection gets the shard
      waggle.publish(topic, BitShard(id: objectId, have: firstPiece)).get() == 1
      events.toSeq().mapIt((it.kind, it.connectionId, it.topicId)) ==
        @[
          # connection's failure on topic calls the handler
          (WaggleEventKind.FullQueue, connectionId, topic),
          # of the handler's failures, the one on connection and topic is dropped
          (WaggleEventKind.OutgoingRejected, otherConnectionId, topic),
          (WaggleEventKind.OutgoingRejected, connectionId, otherTopic),
        ]

  asyncTest "a failed write after publish reports StreamFailed and releases the queued budget":
    let events = recordEvents()
    let shards = (1 .. 2).mapIt(BitShard(id: @[byte it], have: firstPiece))
    let connection = registeredConnection()
    let stream = openStream(connection.peerId, wrapped = connection)
    let handling = handle(stream)
    await handshake(stream)
    let session = waggle.streams.filterIt(it.stream == Stream(stream))[0]
    let
      started = newAsyncEvent()
      release = newAsyncEvent()
      writeFailure = newException(LPStreamError, "write failed")
    # the write to the subscriber is held until released, then fails
    stream.writeHandler = proc(
        data: sink seq[byte]
    ) {.async: (raises: [CancelledError, LPStreamError]).} =
      started.fire()
      await release.wait()
      raise writeFailure

    check waggle.publish(topic, shards[0]).get() == 1
    # wait until the writer takes shards[0] off the queue and writes it
    await started.wait()
    check:
      # shards[1] waits in the queue behind the held write
      waggle.publish(topic, shards[1]).get() == 1
      waggle.links[0].queued == 1
      waggle.links[0].queuedBytes > 0

    # shards[0]'s write fails
    release.fire()
    # wait until the failed write ends the subscription
    await handling
    check:
      # the writer reports the write's error
      events[].filterIt(it.kind == WaggleEventKind.StreamFailed).mapIt(it.reason) ==
        @[WaggleWriteFailedCause & ": " & writeFailure.msg]
      # the writer stopped at the failure, so shards[1] stays in the queue unwritten
      session.queue.toSeq().mapIt(it.objectId.get()) == @[shards[1].id]
      # the ended subscription gives back shards[1]'s place in the queue limits
      waggle.links[0].queued == 0
      waggle.links[0].queuedBytes == 0

  asyncTest "a failed stream open is reported once as StreamFailed":
    let events = queueEvents()
    let connection = openStream()
    # every stream the node opens on the connection fails
    check waggle.addConnection(FailingMuxer(connection: connection)).get()

    # subscribe opens a stream on the connection to receive topic
    check waggle.subscribe(topic).get().added
    # wait for the failed open to be reported
    let failure = await events.popFirst()
    check:
      failure.kind == WaggleEventKind.StreamFailed
      failure.peerId == connection.peerId
      failure.topicId == topic
      # the failed open is reported once
      events.empty()

  asyncTest "open pending stream count against the total stream limit":
    let events = queueEvents(WaggleConfig(maxStreams: 2))
    let admitted = openStream()
    let blocked = openStream()
    for connection in [admitted, blocked]:
      check waggle.addConnection(StalledMuxer(connection: connection)).get()
    let admittedLink = waggle.links[0]
    let blockedLink = waggle.links[1]
    # admitted's peer subscribes to the node, taking the first of the two streams
    discard await inboundSubscription(admitted)
    check (await events.popFirst()).kind == WaggleEventKind.Subscribed

    let attempt = waggle.subscribe(topic).get()
    check:
      # admitted gets a receiver, which is still opening
      admittedLink.opening == 1
      # the inbound subscription and admitted's pending open fill maxStreams, so blocked is refused
      attempt.blockedConnections == @[blockedLink.id]
      # the refusal raises no event
      events.empty()

  asyncTest "pending stream count against the total stream limit for inbound subscriptions":
    waggle = Waggle.new(config = WaggleConfig(maxStreams: 1))
    let connection = openStream()
    # a stream the node opens on connection stays pending
    check waggle.addConnection(StalledMuxer(connection: connection)).get()
    let link = waggle.links[0]
    discard waggle.subscribe(topic).get()
    # connection gets a receiver, which is still opening
    check link.opening == 1

    # another peer opens a stream to subscribe to the node
    let stream = openStream()
    await handle(stream)
    # the pending open fills maxStreams, so the node refuses the stream
    check stream.wasResetLocally

  asyncTest "addConnection refuses a nil muxer and a missing or closed connection":
    let connection = openStream()
    await connection.close()
    for muxer in [
      # no muxer
      Muxer(nil),
      # a muxer without a connection
      Muxer(connection: nil),
      # a muxer whose connection is closed
      Muxer(connection: connection),
    ]:
      check waggle.addConnection(muxer).error == liveMuxerRequired

  test "maxStreams limits registered connections":
    waggle = Waggle.new(config = WaggleConfig(maxStreams: 1))
    # one registered connection reaches maxStreams
    discard registeredConnection()
    # a second connection is refused
    check waggle.addConnection(Muxer(connection: openStream())).error ==
      "Waggle connection limit reached"

  asyncTest "addConnection and subscribe(topic) return errors after stop":
    await waggle.stop()
    check:
      # a live connection is refused while Waggle is stopped
      waggle.addConnection(Muxer(connection: openStream())).error == liveMuxerRequired
      # a managed subscription is refused while Waggle is stopped
      waggle.subscribe(topic).error == "Waggle has stopped"

  asyncTest "a closed connection is unregistered with the peer views it carried":
    # the node registers a connection to the peer and subscribes to the peer on it
    let stream = await outboundSubscription()
    let link = waggle.links[0]
    # the peer's metadata gives the node a view of the peer's object
    check:
      waggle.state.received(
        topic,
        link.id,
        stream.peerId,
        ObjectPieces(
          objectId: Opt.some(objectId), piecesMetadata: Opt.some(@[byte firstPiece])
        ),
      ).isOk
      waggle.state.trackedObjects(topic, link.id) == 1

    # the connection to the peer closes
    await link.muxer.connection.close()
    # the node resets the receive stream once it has unregistered the connection
    await stream.join()
    check:
      link notin waggle.links
      link.muxer notin waggle.registeredMuxers
      # the peer never subscribed to the node, so the view goes only with the connection
      waggle.state.trackedObjects(topic, link.id) == 0
