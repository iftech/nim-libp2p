# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[sequtils, sets]
import chronos
import ./utils
import
  ../../../../libp2p/[
    switch,
    stream/bufferstream,
    multistream,
    muxers/yamux/yamux,
    transports/transport,
    transports/tcptransport,
    upgrademngrs/upgrade,
  ]
import ../../../tools/[unittest, crypto, multiaddress, bufferstream, futures]

const topic = @[byte 0, 255, 1]

type Node = ref object
  peer: PeerId
  protocol: Waggle
  manager: ConnManager
  ms: MultistreamSelect
  events: seq[WaggleEvent]
  onEvent: WaggleEventHandler
  have: byte
  integrate: bool

type CountingShard = ref object of BitShard
  preparations: int

method actionFromMetadata(
    s: CountingShard, peer: PeerId, connectionId: ConnectionId, metadata: Opt[seq[byte]]
): Result[WaggleAction, string] =
  inc s.preparations
  procCall BitShard(s).actionFromMetadata(peer, connectionId, metadata)

type
  RequestMetadata = ref object of WaggleMetadata
    have, want: byte

  RequestShard = ref object of BitShard
    want: byte

{.push raises: [], gcsafe.}

method clone(m: RequestMetadata): WaggleMetadata =
  RequestMetadata(have: m.have, want: m.want)

method bytes(m: RequestMetadata): seq[byte] =
  @[m.have, m.want]

method update(m: RequestMetadata, data: seq[byte]): Result[bool, string] =
  if data.len != 2 or data[0] > 7 or data[1] > 7:
    return err("invalid request metadata")
  let changed = m.have != data[0] or m.want != data[1]
  # Requests replace optimistic possession estimates, including rejected pieces.
  m.have = data[0]
  m.want = data[1]
  ok(changed)

method metadata(s: RequestShard): WaggleMetadata =
  RequestMetadata(have: s.have, want: s.want)

method actionFromMetadata(
    s: RequestShard, peer: PeerId, connectionId: ConnectionId, metadata: Opt[seq[byte]]
): Result[WaggleAction, string] =
  let remote = RequestMetadata()
  if metadata.isSome:
    discard ?remote.update(metadata.get())
  let missing = s.have and (not remote.have or remote.want)
  var action = WaggleAction(need: (remote.have and not s.have) != 0)
  if missing != 0:
    action.send = Opt.some(
      PieceSend(
        pieces: @[missing],
        peerMetadata: RequestMetadata(
          have: remote.have or missing, want: remote.want and not missing
        ),
      )
    )
  ok(action)

{.pop.}

type StalledMuxer = ref object of Muxer
  gate: AsyncEvent
  opened: int

method newStream(
    m: StalledMuxer, name: string = "", lazy: bool = false
): Future[Stream] {.async: (raises: [CancelledError, LPStreamError, MuxerError]).} =
  inc m.opened
  await m.gate.wait()
  return nil

suite "Waggle configuration":
  test "topic fanout validation accepts only valid boundaries":
    check TopicConfig(publishFanout: 1, forwardFanout: 1, gossipFanout: 0).validate().isOk
    for invalid in [0, -1]:
      check TopicConfig(publishFanout: invalid, forwardFanout: 1).validate().isErr
      check TopicConfig(publishFanout: 1, forwardFanout: invalid).validate().isErr
    check TopicConfig(publishFanout: 1, forwardFanout: 1, gossipFanout: -1).validate().isErr

  test "topic queue limits can inherit the connection budget but cannot be negative":
    let invalidLimit = Result[void, string].err(WaggleInvalidQueueLimit)
    var config = WaggleConfig().defaultTopicConfig
    check config.validate().isOk
    config.maxQueued = -1
    check config.validate() == invalidLimit
    config.maxQueued = 0
    config.maxQueuedBytes = -1
    check config.validate() == invalidLimit

  test "protocol limits and default topic config are validated":
    check WaggleConfig().validate().isOk
    check WaggleConfig(maxTopicSize: 0).validate().isOk
    check WaggleConfig(maxTopicSize: -1).validate().isErr
    check WaggleConfig(objectLifetime: ZeroDuration).validate().isErr
    check WaggleConfig(objectLifetime: -1.seconds).validate().isErr
    check WaggleConfig(objectLifetime: 1.seconds).validate().isOk
    for invalid in [0, -1]:
      check WaggleConfig(maxMessageSize: invalid).validate().isErr
      check WaggleConfig(maxStreams: invalid).validate().isErr
      check WaggleConfig(maxStreamsPerPeer: invalid).validate().isErr
      check WaggleConfig(maxCachedObjects: invalid).validate().isErr
      check WaggleConfig(maxTopics: invalid).validate().isErr
      check WaggleConfig(maxQueued: invalid).validate().isErr
      check WaggleConfig(maxQueuedBytes: invalid).validate().isErr
    check WaggleConfig(defaultTopicConfig: TopicConfig()).validate().isErr
    expect AssertionDefect:
      discard Waggle.new(config = WaggleConfig(maxQueued: 0))

suite "Waggle managed dissemination":
  var
    listener, dialer: Transport
    listening: Future[void]
    nodes: seq[Node]
    muxers: seq[Muxer]

  proc newNode(
      have: byte = 0,
      integrate = false,
      fanout = 50,
      maxQueued = 5000,
      maxQueuedBytes = 4 * 1024 * 1024,
      managed = false,
      forwardFanout = 50,
      gossipFanout = 50,
      start = true,
      maxStreamsPerPeer = 16,
  ): Future[Node] {.async.} =
    let node = Node(
      peer: PeerId.random(),
      have: have,
      integrate: integrate,
      ms: MultistreamSelect.new(),
    )
    proc onEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
      node.events.add(event)
      if node.onEvent != nil:
        node.onEvent(event)
      if node.integrate and event.kind == WaggleEventKind.Received and
          event.message.objectId.isSome and event.message.pieces.isSome:
        let pieces = event.message.pieces.get()
        doAssert pieces.len == 1 and pieces[0] <= 7
        let have = node.have or pieces[0]
        if have != node.have:
          node.have = have
          discard node.protocol.publish(
            event.topicId, BitShard(id: event.message.objectId.get(), have: have)
          )

    if managed:
      node.manager = ConnManager.new(maxConnsPerPeer = 4)
    node.protocol = Waggle.new(
      config = WaggleConfig(
        maxStreamsPerPeer: maxStreamsPerPeer,
        maxQueued: maxQueued,
        maxQueuedBytes: maxQueuedBytes,
        defaultTopicConfig: TopicConfig(
          publishFanout: fanout,
          forwardFanout: forwardFanout,
          gossipFanout: gossipFanout,
        ),
      ),
      switch = (if managed: Switch(connManager: node.manager) else: nil),
      onEvent = onEvent,
      rng = rng(),
    )
    node.ms.addHandler(node.protocol)
    nodes.add(node)
    if start:
      await node.protocol.start()
    return node

  proc firstEvent(node: Node, kind: WaggleEventKind): Future[WaggleEvent] {.async.} =
    for event in node.events:
      if event.kind == kind:
        return event
    let received = newFuture[WaggleEvent]()
    node.onEvent = proc(event: WaggleEvent) {.gcsafe, raises: [].} =
      if event.kind == kind and not received.finished:
        received.complete(event)
    try:
      return await received
    finally:
      node.onEvent = nil

  proc connect(a, b: Node): Future[(Muxer, Muxer)] {.async.} =
    let accepting = listener.accept()
    let outgoing = await dialer.dial(listener.addrs[0])
    let incoming = await accepting
    outgoing.peerId = b.peer
    incoming.peerId = a.peer
    let ready = newAsyncEvent()
    proc handleA(stream: Stream) {.async: (raises: []).} =
      try:
        await ready.wait()
        await a.ms.handle(stream)
      except CancelledError:
        discard
      finally:
        await stream.reset()

    proc handleB(stream: Stream) {.async: (raises: []).} =
      try:
        await ready.wait()
        await b.ms.handle(stream)
      except CancelledError:
        discard
      finally:
        await stream.reset()

    let am: Muxer = Yamux.new(outgoing)
    let bm: Muxer = Yamux.new(incoming)
    am.streamHandler = handleA
    bm.streamHandler = handleB
    am.handler = am.handle()
    bm.handler = bm.handle()
    muxers.add(am)
    muxers.add(bm)
    if a.manager != nil:
      doAssert (await a.manager.storeMuxer(am)).isOk
    else:
      doAssert a.protocol.addConnection(am).get()
    if b.manager != nil:
      doAssert (await b.manager.storeMuxer(bm)).isOk
    else:
      doAssert b.protocol.addConnection(bm).get()
    ready.fire()
    return (am, bm)

  asyncSetup:
    listener = TcpTransport.new(upgrade = Upgrade())
    dialer = TcpTransport.new(upgrade = Upgrade())
    listening = listener.start(@[TcpWildcardAddress])
    nodes = @[]
    muxers = @[]

  asyncTeardown:
    for node in nodes:
      await node.protocol.stop()
    for node in nodes:
      if node.manager != nil:
        await node.manager.stop()
    for muxer in muxers:
      await muxer.close()
      await muxer.handler
    await listener.stop()
    await listening
    await dialer.stop()
    checkTrackers()

  asyncTest "three peers reconcile complementary pieces along a chain":
    let a = await newNode(1, integrate = true)
    let b = await newNode(2, integrate = true)
    let c = await newNode(4, integrate = true)
    for node in nodes:
      check node.protocol.subscribe(topic).get().added
    discard await connect(a, b)
    discard await connect(b, c)
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 1 and b.protocol.subscribers(topic).len == 2 and
        c.protocol.subscribers(topic).len == 1
    for node in nodes:
      check node.protocol.publish(topic, BitShard(id: @[byte 1], have: node.have)).isOk
    checkUntilTimeout:
      a.have == 7 and b.have == 7 and c.have == 7
    for node in nodes:
      check node.protocol.publish(topic, BitShard(id: @[byte 1], have: 7)).get() == 0
      check node.events.allIt(it.kind != WaggleEventKind.InvalidData)

  asyncTest "publish fanout limits initial recipients":
    let source = await newNode(7, fanout = 1)
    let b = await newNode()
    let c = await newNode()
    for node in nodes:
      discard node.protocol.subscribe(topic).get()
    discard await connect(source, b)
    discard await connect(source, c)
    checkUntilTimeout:
      source.protocol.subscribers(topic).len == 2
    let shard = CountingShard(id: @[byte 1], have: 7)
    check source.protocol.publish(topic, shard).get() == 1
    check shard.preparations == 1
    checkUntilTimeout:
      b.events.countIt(it.kind == WaggleEventKind.Received) +
        c.events.countIt(it.kind == WaggleEventKind.Received) == 1

  asyncTest "first publish of a relayed object preserves the seed budget":
    let relay = await newNode(fanout = 1)
    let source = await newNode()
    let other = await newNode()
    for node in nodes:
      discard node.protocol.subscribe(topic).get()
    discard await connect(relay, source)
    discard await connect(relay, other)
    checkUntilTimeout:
      relay.protocol.subscribers(topic).len == 2 and
        source.protocol.subscribers(topic).len == 1 and
        other.protocol.subscribers(topic).len == 1
    check source.protocol.publish(topic, BitShard(id: @[byte 1], have: 7)).get() == 1
    checkUntilTimeout:
      relay.events.anyIt(
        it.kind == WaggleEventKind.Received and it.message.pieces == Opt.some(@[byte 7])
      )
    check relay.protocol.publish(topic, BitShard(id: @[byte 1], have: 7)).get() == 2
    checkUntilTimeout:
      other.events.anyIt(
        it.kind == WaggleEventKind.Received and it.message.pieces == Opt.some(@[byte 7])
      )

  asyncTest "oversized outgoing messages report local rejection without blaming peers":
    let a = await newNode()
    let b = await newNode()
    discard a.protocol.subscribe(topic).get()
    discard b.protocol.subscribe(topic).get()
    discard await connect(a, b)
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 1 and b.protocol.subscribers(topic).len == 1
    let shard = BitShard(id: newSeq[byte](65536), have: 1)
    var rejections = 0
    var retryFailed = false
    proc onEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
      if event.kind == WaggleEventKind.OutgoingRejected:
        inc rejections
        if rejections < 3:
          retryFailed = a.protocol.publish(topic, shard).isErr

    a.onEvent = onEvent
    check a.protocol.publish(topic, shard).isErr
    check rejections == 1
    check retryFailed
    let rejected = a.events.filterIt(it.kind == WaggleEventKind.OutgoingRejected)
    require rejected.len == 1
    check rejected[0].peerId == b.peer
    check rejected[0].topicId == topic
    check rejected[0].message.objectId.get() == shard.id
    check rejected[0].reason == "Outgoing message exceeds maximum length"
    check a.events.allIt(it.kind != WaggleEventKind.InvalidData)
    check a.protocol.publish(topic, BitShard(id: @[byte 1], have: 1)).get() == 1
    checkUntilTimeout:
      b.events.anyIt(it.kind == WaggleEventKind.Received)
    check b.events.allIt(
      it.kind != WaggleEventKind.Received or it.message.objectId.get() != shard.id
    )

  asyncTest "stopping in a failure callback skips remaining peer preparations":
    let a = await newNode()
    let b = await newNode()
    let c = await newNode()
    discard b.protocol.subscribe(topic).get()
    discard c.protocol.subscribe(topic).get()
    discard await connect(a, b)
    discard await connect(a, c)
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 2
    var stopping: Future[void]
    proc onEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
      if event.kind == WaggleEventKind.OutgoingRejected:
        stopping = a.protocol.stop()

    a.onEvent = onEvent
    let shard = CountingShard(id: newSeq[byte](65536), have: 1)
    check a.protocol.publish(topic, shard).isErr
    check shard.preparations == 1
    require stopping != nil
    await stopping
    check a.protocol.publish(topic, shard).isErr
    check shard.preparations == 1

  asyncTest "queue saturation reports an event and unchanged snapshots can retry":
    let a = await newNode(1, maxQueued = 1)
    let b = await newNode()
    discard a.protocol.subscribe(topic).get()
    discard b.protocol.subscribe(topic).get()
    discard await connect(a, b)
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 1
    check a.protocol.publish(topic, BitShard(id: @[byte 1], have: 1)).isOk
    var failures = 0
    var retryFailed = false
    proc onEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
      if event.kind == WaggleEventKind.FullQueue:
        inc failures
        if failures < 3:
          retryFailed =
            a.protocol.publish(topic, BitShard(id: @[byte 2], have: 1)).isErr

    a.onEvent = onEvent
    check a.protocol.publish(topic, BitShard(id: @[byte 2], have: 1)).isErr
    check failures == 1
    check retryFailed
    checkUntilTimeout:
      b.events.anyIt(it.kind == WaggleEventKind.Received)
    check a.protocol.publish(topic, BitShard(id: @[byte 2], have: 1)).get() == 1
    checkUntilTimeout:
      b.events.anyIt(
        it.kind == WaggleEventKind.Received and it.message.objectId.get() == @[byte 2] and
          it.message.pieces == Opt.some(@[byte 1]) and
          it.message.piecesMetadata == Opt.some(@[byte 1])
      )

  asyncTest "application requests retry rejected pieces on the same connection":
    let a = await newNode()
    let b = await newNode()
    for node in nodes:
      discard node.protocol.subscribe(topic).get()
    let (am, bm) = await connect(a, b)
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 1 and b.protocol.subscribers(topic).len == 1
    let shard = RequestShard(id: @[byte 1], have: 1)
    check a.protocol.publish(topic, shard).get() == 1
    checkUntilTimeout:
      b.events.anyIt(it.kind == WaggleEventKind.Received and it.message.pieces.isSome)
    let first = b.events.filterIt(
      it.kind == WaggleEventKind.Received and it.message.pieces.isSome
    )
    require first.len == 1
    check first[0].message.pieces.get() == @[byte 1]
    # The application rejects the first payload, leaving its snapshot empty.
    check b.have == 0
    check a.protocol.publish(topic, shard).get() == 0
    proc acceptRetry(event: WaggleEvent) {.gcsafe, raises: [].} =
      if event.kind == WaggleEventKind.Received and event.message.pieces.isSome:
        doAssert event.message.pieces.get() == @[byte 1]
        b.have = 1
        discard b.protocol.publish(topic, RequestShard(id: shard.id, have: b.have))

    b.onEvent = acceptRetry
    check b.protocol.publish(topic, RequestShard(id: shard.id, want: 1)).get() == 1
    checkUntilTimeout:
      b.have == 1
    let received = b.events.filterIt(
      it.kind == WaggleEventKind.Received and it.message.pieces.isSome
    )
    check received.len == 2
    check received[^1].connectionId == first[0].connectionId
    check not am.connection.closed and not bm.connection.closed
    for node in nodes:
      check node.events.countIt(it.kind == WaggleEventKind.Subscribed) == 1
      check node.events.allIt(
        it.kind notin {
          WaggleEventKind.Unsubscribed, WaggleEventKind.StreamFailed,
          WaggleEventKind.InvalidData,
        }
      )

  asyncTest "byte budget is shared across topics and released after writing":
    let a = await newNode(maxQueuedBytes = 9)
    let b = await newNode()
    let other = @[byte 2]
    discard b.protocol.subscribe(topic).get()
    discard b.protocol.subscribe(other).get()
    discard await connect(a, b)
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 1 and a.protocol.subscribers(other).len == 1
    check a.protocol.publish(topic, BitShard(id: @[byte 1], have: 1)).get() == 1
    check a.protocol.publish(other, BitShard(id: @[byte 2], have: 1)).isErr
    check a.events.countIt(it.kind == WaggleEventKind.FullQueue) == 1
    checkUntilTimeout:
      b.events.countIt(it.kind == WaggleEventKind.Received) == 1
    check a.protocol.publish(other, BitShard(id: @[byte 2], have: 1)).get() == 1
    checkUntilTimeout:
      b.events.countIt(it.kind == WaggleEventKind.Received) == 2
    # A single message larger than the byte budget must also be rejected.
    check a.protocol.publish(topic, BitShard(id: @[byte 3, 4], have: 1)).isErr
    check a.events.countIt(it.kind == WaggleEventKind.FullQueue) == 2

  asyncTest "unsubscribing releases the topic configuration budget":
    let p =
      Waggle.new(config = WaggleConfig(maxTopics: 1, maxTopicSize: 3), rng = rng())
    let config = TopicConfig(publishFanout: 1, forwardFanout: 1, gossipFanout: 1)
    check p.setTopicConfig(@[byte 1, 2, 3, 4], config).error ==
      "Waggle topic exceeds maximum length"
    check p.subscribe(topic).get().added
    check p.setTopicConfig(topic, config).isOk
    check p.setTopicConfig(@[byte 2], config).error ==
      "Waggle topic configuration limit reached"
    check await p.unsubscribe(topic)
    check p.subscribe(@[byte 2]).get().added
    check p.setTopicConfig(@[byte 2], config).isOk
    await p.stop()

  test "setTopicConfig on a topic that holds a configuration needs no room in maxTopics":
    const otherTopic = @[byte 2]
    let initialConfig = TopicConfig(publishFanout: 1, forwardFanout: 1, gossipFanout: 1)
    let updatedConfig = TopicConfig(publishFanout: 2, forwardFanout: 2, gossipFanout: 2)
    let waggle = Waggle.new(config = WaggleConfig(maxTopics: 1), rng = rng())
    check:
      # topic's configuration fills maxTopics
      waggle.setTopicConfig(topic, initialConfig).isOk
      # otherTopic holds no configuration, so the limit refuses it
      waggle.setTopicConfig(otherTopic, initialConfig).error ==
        "Waggle topic configuration limit reached"
      # topic already holds a configuration, so replacing it adds no configuration and returns no error
      waggle.setTopicConfig(topic, updatedConfig).isOk

  test "subscribe enforces topic size and maxTopics, but allows repeating an existing topic":
    const otherTopic = @[byte 2]
    let oversizedTopic = newSeq[byte](topic.len + 1)
    # topic fits maxTopicSize and fills maxTopics
    let p = Waggle.new(
      config = WaggleConfig(maxTopics: 1, maxTopicSize: topic.len), rng = rng()
    )
    check:
      p.subscribe(oversizedTopic).error == "Waggle topic exceeds maximum length"
      # the refused topic is not registered, so maxTopics still has room for topic
      p.subscribe(topic).get().added
      p.subscribe(otherTopic).error == "Waggle topic subscription limit reached"
      # topic is already registered, so the repeat subscribe adds nothing and returns no error
      not p.subscribe(topic).get().added

  asyncTest "start discovers existing switch connections":
    let a = await newNode(managed = true)
    let b = await newNode(managed = true)
    discard await connect(a, b)
    await a.protocol.stop()
    check a.ms.removeHandler(a.protocol)
    a.protocol = Waggle.new(switch = Switch(connManager: a.manager), rng = rng())
    a.ms.addHandler(a.protocol)
    discard a.protocol.subscribe(topic).get()
    discard b.protocol.subscribe(topic).get()
    await a.protocol.start()
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 1 and b.protocol.subscribers(topic).len == 1
    check a.protocol.publish(topic, BitShard(id: @[byte 1], have: 1)).get() == 1
    checkUntilTimeout:
      b.events.countIt(it.kind == WaggleEventKind.Received) == 1

  asyncTest "subscriptions follow new connections and unsubscribe/resubscribe":
    let a = await newNode(managed = true)
    let b = await newNode(managed = true)
    discard a.protocol.subscribe(topic).get()
    discard b.protocol.subscribe(topic).get()
    discard await connect(a, b)
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 1 and b.protocol.subscribers(topic).len == 1
    check a.protocol.publish(topic, BitShard(id: @[byte 1], have: 1)).get() == 1
    checkUntilTimeout:
      b.events.countIt(it.kind == WaggleEventKind.Received) == 1
    check await b.protocol.unsubscribe(topic)
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 0 and
        a.events.anyIt(
          it.kind == WaggleEventKind.Unsubscribed and
            it.closeReason == WaggleCloseReason.Unsubscribed and
            it.resetCode == Opt.some(WaggleUnsubscribe)
        )
    check b.protocol.subscribe(topic).get().added
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 1
    check a.protocol.publish(topic, BitShard(id: @[byte 1], have: 1)).get() == 1
    checkUntilTimeout:
      b.events.countIt(it.kind == WaggleEventKind.Received) == 2
    let c = await newNode(managed = true)
    discard c.protocol.subscribe(topic).get()
    discard await connect(a, c)
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 2 and c.protocol.subscribers(topic).len == 1

  asyncTest "connection views are independent and reconnect clears old state":
    let a = await newNode(1)
    let b = await newNode()
    discard a.protocol.subscribe(topic).get()
    discard b.protocol.subscribe(topic).get()
    let (first, _) = await connect(a, b)
    discard await connect(a, b)
    checkUntilTimeout:
      a.events.countIt(it.kind == WaggleEventKind.Subscribed) == 2
    check a.protocol.publish(topic, BitShard(id: @[byte 1], have: 1)).get() == 2
    checkUntilTimeout:
      b.events.countIt(it.kind == WaggleEventKind.Received) == 2
    await first.close()
    checkUntilTimeout:
      a.events.countIt(it.kind == WaggleEventKind.Unsubscribed) == 1
    discard await connect(a, b)
    checkUntilTimeout:
      a.events.countIt(it.kind == WaggleEventKind.Subscribed) == 3
    check a.protocol.publish(topic, BitShard(id: @[byte 1], have: 1)).get() == 1
    checkUntilTimeout:
      b.events.countIt(it.kind == WaggleEventKind.Received) == 3

  asyncTest "invalid metadata is surfaced without disconnecting healthy peers":
    let a = await newNode(1)
    let b = await newNode(2)
    discard a.protocol.subscribe(topic).get()
    discard b.protocol.subscribe(topic).get()
    discard await connect(a, b)
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 1 and b.protocol.subscribers(topic).len == 1
    discard a.protocol.publish(topic, BitShard(id: @[byte 1], have: 1)).get()
    check (
      await b.protocol.send(
        a.peer,
        topic,
        ObjectPieces(
          objectId: Opt.some(@[byte 1]), piecesMetadata: Opt.some(@[byte 255])
        ),
      )
    ).get()
    checkUntilTimeout:
      a.events.anyIt(it.kind == WaggleEventKind.InvalidData)
    check a.protocol.subscribers(topic).len == 1

  asyncTest "a one-way Yamux subscriber can half-close, receive and then unsubscribe":
    let publisher = await newNode()
    let subscriber = await newNode()
    let (_, muxer) = await connect(publisher, subscriber)
    let stream = await muxer.newStream()
    check await MultistreamSelect.new().select(stream, WaggleCodec)
    await stream.writeLp(TopicSubscription(topicId: topic).encode())
    await stream.closeWrite()
    let subscribed = await publisher.firstEvent(WaggleEventKind.Subscribed)
    check subscribed.topicId == topic
    let msg = ObjectPieces(pieces: Opt.some(@[byte 1]))
    check (await publisher.protocol.send(subscriber.peer, topic, msg)).get()
    check ObjectPieces.decode(await stream.readLp(100)).get() == msg
    await stream.reset(WaggleUnsubscribe)
    let ended = await publisher.firstEvent(WaggleEventKind.Unsubscribed)
    check ended.closeReason == WaggleCloseReason.Unsubscribed

  asyncTest "managed messages without object IDs reach the application without caching":
    let a = await newNode()
    let b = await newNode(integrate = true)
    let (aPeer, bPeer) = (a.peer, b.peer)
    let subscribed = newAsyncEvent()
    a.onEvent = proc(event: WaggleEvent) {.gcsafe, raises: [].} =
      if event.kind == WaggleEventKind.Subscribed and event.peerId == bPeer and
          event.topicId == topic:
        subscribed.fire()

    require b.protocol.subscribe(topic).get().added
    discard await connect(a, b)
    await subscribed.wait()
    for frame in [ObjectPieces(), ObjectPieces(pieces: Opt.some(@[byte 1]))]:
      let msg = frame
      let received = newAsyncEvent()
      b.onEvent = proc(event: WaggleEvent) {.gcsafe, raises: [].} =
        if event.kind == WaggleEventKind.Received and event.peerId == aPeer and
            event.topicId == topic and event.message == msg:
          received.fire()

      require (await a.protocol.send(b.peer, topic, msg)).get()
      await received.wait()
    check b.have == 0
    check not b.protocol.removeObject(topic, @[])

  asyncTest "topic whitelist and configuration limits apply locally and remotely":
    let a = await newNode()
    let b = await newNode()
    await a.protocol.stop()
    a.protocol = Waggle.new(
      config = WaggleConfig(topicWhitelist: Opt.some([topic].toHashSet()), maxTopics: 1),
      onEvent = proc(event: WaggleEvent) {.gcsafe, raises: [].} =
        a.events.add(event),
    )
    a.ms = MultistreamSelect.new()
    a.ms.addHandler(a.protocol)
    check a.protocol.subscribe(@[byte 2]).isErr
    check a.protocol.subscribe(topic).get().added
    check a.protocol.setTopicConfig(
      topic, TopicConfig(publishFanout: 0, forwardFanout: 1, gossipFanout: 1)
    ).isErr
    check a.protocol.setTopicConfig(
      topic, TopicConfig(publishFanout: 1, forwardFanout: 1, gossipFanout: 1)
    ).isOk
    check a.protocol.setTopicConfig(
      @[byte 2], TopicConfig(publishFanout: 1, forwardFanout: 1, gossipFanout: 1)
    ).isErr
    discard b.protocol.subscribe(@[byte 2]).get()
    discard await connect(a, b)
    let subscribed = await b.firstEvent(WaggleEventKind.Subscribed)
    check subscribed.topicId == topic
    let ended = await b.firstEvent(WaggleEventKind.ReceiveStreamClosed)
    check ended.closeReason == WaggleCloseReason.NotInterested
    check ended.resetCode == Opt.some(WaggleNotInterested)
    check a.protocol.subscribers(@[byte 2]).len == 0

  asyncTest "stopping Waggle preserves the shared connection":
    let a = await newNode(managed = true)
    let b = await newNode(managed = true)
    discard a.protocol.subscribe(topic).get()
    discard b.protocol.subscribe(topic).get()
    let (am, bm) = await connect(a, b)
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 1
    await a.protocol.stop()
    check not am.connection.closed
    check not bm.connection.closed
    await a.protocol.start()
    # The remote explicitly renews the subscription closed by our stop.
    discard await b.protocol.unsubscribe(topic)
    discard b.protocol.subscribe(topic).get()
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 1 and b.protocol.subscribers(topic).len == 1

  asyncTest "constructor waits for start before opening subscriptions":
    let a = await newNode(managed = true, start = false)
    let b = await newNode(managed = true)
    discard a.protocol.subscribe(topic).get()
    discard await connect(a, b)
    await sleepAsync(20.milliseconds)
    check b.events.len == 0
    await a.protocol.start()
    checkUntilTimeout:
      b.protocol.subscribers(topic).len == 1

  asyncTest "subscriber peers are unique across multiple connections":
    let a = await newNode(managed = true)
    let b = await newNode(managed = true)
    discard a.protocol.subscribe(topic).get()
    discard await connect(a, b)
    discard await connect(a, b)
    checkUntilTimeout:
      b.events.countIt(it.kind == WaggleEventKind.Subscribed) == 2
    check b.protocol.subscribers(topic) == @[a.peer]
    for peer in b.protocol.subscribers(topic):
      check (
        await b.protocol.send(
          peer,
          topic,
          ObjectPieces(objectId: Opt.some(@[byte 1]), pieces: Opt.some(@[byte 1])),
        )
      ).get()
    checkUntilTimeout:
      a.events.countIt(it.kind == WaggleEventKind.Received) == 1

  proc queueEvents(node: Node, kinds: set[WaggleEventKind]): AsyncQueue[WaggleEvent] =
    let events = newAsyncQueue[WaggleEvent]()
    node.onEvent = proc(event: WaggleEvent) {.gcsafe, raises: [].} =
      if event.kind in kinds:
        try:
          events.addLastNoWait(event)
        except AsyncQueueFullError:
          raiseAssert "an unbounded queue is never full"

    events

  asyncTest "raw topic handlers receive every frame in order with per-stream backpressure":
    let a = await newNode()
    let b = await newNode()
    let closed = a.queueEvents({WaggleEventKind.ReceiveStreamClosed})
    let subscribed = b.queueEvents({WaggleEventKind.Subscribed})
    let gate = newAsyncEvent()
    let messages = newAsyncQueue[ObjectPieces]()
    proc raw(
        peer: PeerId, id: TopicId, msg: ObjectPieces
    ) {.async: (raises: [CancelledError]).} =
      doAssert peer == b.peer and id == topic
      await messages.addLast(msg)
      await gate.wait()

    check a.protocol.subscribe(topic, raw).get().added
    check not a.protocol.subscribe(topic, raw).get().added
    check a.protocol.subscribe(topic).isErr
    discard await connect(a, b)
    discard await subscribed.popFirst()
    check b.protocol.subscribers(topic) == @[a.peer]
    let msg = ObjectPieces(objectId: Opt.some(@[byte 1]))
    for i in 0 ..< 2:
      check (await b.protocol.send(a.peer, topic, msg)).get()
    check (await messages.popFirst()) == msg
    check messages.empty()
    check a.events.mapIt(it.kind) == @[WaggleEventKind.ReceiveStreamOpened]
    gate.fire()
    check (await messages.popFirst()) == msg
    check await a.protocol.unsubscribe(topic)
    discard await closed.popFirst()
    check messages.empty()
    check a.events.mapIt(it.kind) ==
      @[WaggleEventKind.ReceiveStreamOpened, WaggleEventKind.ReceiveStreamClosed]
    check a.events[0].connectionId == a.events[1].connectionId
    check a.protocol.subscribe(topic).get().added

  asyncTest "a blocked raw stream isolates other topics and peers and cancels on unsubscribe":
    let a = await newNode()
    let b = await newNode()
    let c = await newNode()
    let bSubscribed = b.queueEvents({WaggleEventKind.Subscribed})
    let cSubscribed = c.queueEvents({WaggleEventKind.Subscribed})
    let other = @[byte 2]
    let blocked = newAsyncEvent()
    let delivered = newAsyncQueue[(PeerId, TopicId)]()
    var cancelled = false
    proc raw(
        peer: PeerId, id: TopicId, msg: ObjectPieces
    ) {.async: (raises: [CancelledError]).} =
      if peer == b.peer and id == topic:
        blocked.fire()
        try:
          await waitForCancellation()
        finally:
          cancelled = true
      else:
        await delivered.addLast((peer, id))

    for id in [topic, other]:
      check a.protocol.subscribe(id, raw).get().added
    discard await connect(a, b)
    discard await connect(a, c)
    for i in 0 ..< 2:
      discard await bSubscribed.popFirst()
    while (await cSubscribed.popFirst()).topicId != topic:
      discard
    check:
      b.protocol.subscribers(topic) == @[a.peer]
      b.protocol.subscribers(other) == @[a.peer]
      c.protocol.subscribers(topic) == @[a.peer]
    let msg = ObjectPieces(objectId: Opt.some(@[byte 42]))
    check (await b.protocol.send(a.peer, topic, msg)).get()
    await blocked.wait()
    check (await b.protocol.send(a.peer, other, msg)).get()
    check (await c.protocol.send(a.peer, topic, msg)).get()
    let first = await delivered.popFirst()
    let second = await delivered.popFirst()
    let deliveries = [first, second]
    check:
      (b.peer, other) in deliveries
      (c.peer, topic) in deliveries
      not cancelled
    check await a.protocol.unsubscribe(topic)
    check cancelled
    check (await b.protocol.send(a.peer, other, msg)).get()
    check (await delivered.popFirst()) == (b.peer, other)
    check delivered.empty()

  asyncTest "raw handlers survive reconnect and restart":
    let a = await newNode(managed = true)
    let b = await newNode(managed = true)
    let subscriptions =
      b.queueEvents({WaggleEventKind.Subscribed, WaggleEventKind.Unsubscribed})
    let ids = newAsyncQueue[ObjectId]()
    proc raw(
        peer: PeerId, id: TopicId, msg: ObjectPieces
    ) {.async: (raises: [CancelledError]).} =
      await ids.addLast(msg.objectId.get())

    check a.protocol.subscribe(topic, raw).get().added
    let (am, _) = await connect(a, b)
    for i in 1 .. 3:
      check (await subscriptions.popFirst()).kind == WaggleEventKind.Subscribed
      check b.protocol.subscribers(topic) == @[a.peer]
      let msg = ObjectPieces(objectId: Opt.some(@[byte i]))
      check (await b.protocol.send(a.peer, topic, msg)).get()
      check (await ids.popFirst()) == msg.objectId.get()
      if i == 1:
        await am.close()
        check (await subscriptions.popFirst()).kind == WaggleEventKind.Unsubscribed
        check b.protocol.subscribers(topic).len == 0
        discard await connect(a, b)
      elif i == 2:
        await a.protocol.stop()
        check (await subscriptions.popFirst()).kind == WaggleEventKind.Unsubscribed
        check b.protocol.subscribers(topic).len == 0
        await a.protocol.start()
    check ids.empty()

  asyncTest "explicit subscribe reopens a receiver after remote stop":
    let a = await newNode(managed = true)
    let b = await newNode(managed = true)
    discard a.protocol.subscribe(topic).get()
    let (am, bm) = await connect(a, b)
    checkUntilTimeout:
      b.protocol.subscribers(topic).len == 1
    await b.protocol.stop()
    checkUntilTimeout:
      a.events.anyIt(it.kind == WaggleEventKind.StreamFailed)
    await b.protocol.start()
    check not a.protocol.subscribe(topic).get().added
    checkUntilTimeout:
      b.protocol.subscribers(topic).len == 1
    check not am.connection.closed and not bm.connection.closed

  asyncTest "subscribe during unsubscribe waits for the old receivers":
    let a = await newNode(managed = true)
    let b = await newNode(managed = true)
    let c = await newNode(managed = true)
    discard a.protocol.subscribe(topic).get()
    discard await connect(a, b)
    discard await connect(a, c)
    checkUntilTimeout:
      b.protocol.subscribers(topic).len == 1 and c.protocol.subscribers(topic).len == 1
    let stopping = a.protocol.unsubscribe(topic)
    check a.protocol.subscribe(topic).get().added
    check await stopping
    checkUntilTimeout:
      b.events.countIt(it.kind == WaggleEventKind.Subscribed) == 2 and
        c.events.countIt(it.kind == WaggleEventKind.Subscribed) == 2
    check b.protocol.subscribers(topic) == @[a.peer]
    check c.protocol.subscribers(topic) == @[a.peer]
    check not a.events.anyIt(it.reason == "Duplicate Waggle topic stream")

  asyncTest "failure callbacks can change topics while connections are registered":
    let a = await newNode(managed = true, maxStreamsPerPeer = 1)
    let b = await newNode(managed = true)
    let c = await newNode(managed = true)
    discard await connect(a, b)
    discard await connect(a, c)
    discard a.protocol.subscribe(topic).get()
    checkUntilTimeout:
      b.protocol.subscribers(topic).len == 1 and c.protocol.subscribers(topic).len == 1
    var unsubscribing: Future[bool]
    proc onEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
      if event.kind == WaggleEventKind.StreamFailed and unsubscribing == nil:
        unsubscribing = a.protocol.unsubscribe(@[byte 2])

    a.onEvent = onEvent
    check a.protocol.subscribe(@[byte 2]).get().blockedConnections.len == 2
    check unsubscribing == nil
    let d = await newNode(managed = true)
    discard await connect(a, d)
    check unsubscribing != nil
    check await unsubscribing
    check a.events.countIt(it.kind == WaggleEventKind.StreamFailed) == 1
    a.onEvent = nil
    # Adding a connection replays topics; its callback may mutate the topic set.
    let e = await newNode(managed = true)
    discard a.protocol.subscribe(@[byte 3]).get()
    var changed = false
    proc changeTopics(event: WaggleEvent) {.gcsafe, raises: [].} =
      if event.kind == WaggleEventKind.StreamFailed and not changed:
        changed = true
        discard a.protocol.subscribe(@[byte 4]).get()

    a.onEvent = changeTopics
    discard await connect(a, e)
    check changed

  asyncTest "failure callback can retry after negotiation failure":
    let a = await newNode(managed = true, maxStreamsPerPeer = 1)
    let b = await newNode(managed = true)
    check b.ms.removeHandler(b.protocol)
    discard await connect(a, b)
    var failures = 0
    proc onEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
      if event.kind == WaggleEventKind.StreamFailed:
        inc failures
        if failures == 1:
          b.ms.addHandler(b.protocol)
          discard a.protocol.subscribe(topic).get()

    a.onEvent = onEvent
    check a.protocol.subscribe(topic).get().added
    checkUntilTimeout:
      b.protocol.subscribers(topic) == @[a.peer]
    check failures == 1

  asyncTest "failure callback can retry after invalid data":
    let a = await newNode(managed = true, maxStreamsPerPeer = 1)
    let b = await newNode(managed = true)
    let handle = b.protocol.handler
    var corrupted = false
    proc corruptOnce(
        stream: Stream, proto: ProtoCodec
    ) {.async: (raises: [CancelledError]).} =
      if not corrupted:
        corrupted = true
        try:
          discard await stream.readLp(1024)
          await stream.writeLp(@[byte 0xff])
        except LPStreamError:
          discard
      else:
        await handle(stream, proto)

    b.protocol.handler = corruptOnce
    discard await connect(a, b)
    var failures = 0
    proc onEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
      if event.kind == WaggleEventKind.InvalidData:
        inc failures
        if failures == 1:
          discard a.protocol.subscribe(topic).get()

    a.onEvent = onEvent
    check a.protocol.subscribe(topic).get().added
    checkUntilTimeout:
      b.protocol.subscribers(topic) == @[a.peer]
    check failures == 1

  asyncTest "background failure callbacks can inspect admission when retrying":
    let a = await newNode(managed = true, maxStreamsPerPeer = 1)
    let b = await newNode(managed = true)
    let other = @[byte 2]
    check a.protocol.subscribe(topic).get().added
    check a.protocol.subscribe(other).get().added
    var failures = 0
    var retryBlocked = false
    var blockedTopic: TopicId
    var blockedConnection: ConnectionId
    proc onEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
      if event.kind == WaggleEventKind.StreamFailed:
        inc failures
        blockedTopic = event.topicId
        blockedConnection = event.connectionId
        if failures < 3:
          let retry = a.protocol.subscribe(event.topicId).get()
          retryBlocked =
            not retry.added and event.connectionId in retry.blockedConnections

    a.onEvent = onEvent
    discard await connect(a, b)
    checkUntilTimeout:
      failures == 1 and
        b.protocol.subscribers(topic).len + b.protocol.subscribers(other).len == 1
    check retryBlocked
    let retry = a.protocol.subscribe(blockedTopic).get()
    check not retry.added
    check retry.blockedConnections == @[blockedConnection]
    let drained = newAsyncEvent()
    callSoon proc(udata: pointer) {.gcsafe, raises: [].} =
      drained.fire()
    await drained.wait()
    check failures == 1
    let activeTopic = if blockedTopic == topic: other else: topic
    check await a.protocol.unsubscribe(activeTopic)
    let admitted = a.protocol.subscribe(blockedTopic).get()
    check not admitted.added
    check admitted.blockedConnections.len == 0
    checkUntilTimeout:
      b.protocol.subscribers(blockedTopic) == @[a.peer]

  asyncTest "admission reports preserve subscriptions and still attempt healthy connections":
    let a = await newNode(managed = true, maxStreamsPerPeer = 1)
    let b = await newNode(managed = true)
    let c = await newNode(managed = true)
    discard b.protocol.subscribe(topic).get()
    discard await connect(a, b)
    checkUntilTimeout:
      a.protocol.subscribers(topic) == @[b.peer]
    discard await connect(a, c)
    let other = @[byte 2]
    let blockedConnection =
      a.events.filterIt(it.kind == WaggleEventKind.Subscribed and it.peerId == b.peer)[
        0
      ].connectionId
    let attempt = a.protocol.subscribe(other).get()
    check attempt.added
    check attempt.blockedConnections == @[blockedConnection]
    checkUntilTimeout:
      c.protocol.subscribers(other) == @[a.peer]
    let retry = a.protocol.subscribe(other).get()
    check not retry.added
    check retry.blockedConnections == @[blockedConnection]
    check not a.events.anyIt(it.kind == WaggleEventKind.StreamFailed)
    check c.events.countIt(it.kind == WaggleEventKind.Subscribed) == 1
    let d = await newNode(managed = true)
    discard await connect(a, d)
    checkUntilTimeout:
      d.protocol.subscribers(other) == @[a.peer]
    check await b.protocol.unsubscribe(topic)
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 0
    let admitted = a.protocol.subscribe(other).get()
    check not admitted.added
    check admitted.blockedConnections.len == 0
    checkUntilTimeout:
      b.protocol.subscribers(other) == @[a.peer]
    check c.events.countIt(it.kind == WaggleEventKind.Subscribed) == 1

  asyncTest "explicit admission reports do not cascade retry callbacks across peers":
    let a = await newNode(managed = true, maxStreamsPerPeer = 1)
    let b = await newNode(managed = true)
    let c = await newNode(managed = true)
    discard b.protocol.subscribe(topic).get()
    discard c.protocol.subscribe(topic).get()
    discard await connect(a, b)
    discard await connect(a, c)
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 2
    var failures = 0
    let other = @[byte 2]
    proc onEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
      if event.kind == WaggleEventKind.StreamFailed:
        inc failures
        if failures < 10:
          discard a.protocol.subscribe(other).get()

    a.onEvent = onEvent
    let attempt = a.protocol.subscribe(other).get()
    check attempt.added
    check attempt.blockedConnections.len == 2
    check failures == 0

  asyncTest "pending outgoing opens obey stream budgets":
    const
      maxStreams = 2
      subscribeCount = 10

    let stream = TestBufferStream.new()
    stream.peerId = PeerId.random()
    let mux = StalledMuxer(connection: stream, gate: newAsyncEvent())
    var rejected = 0
    proc onEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
      if event.kind == WaggleEventKind.StreamFailed:
        inc rejected

    let p = Waggle.new(
      config = WaggleConfig(maxStreams: maxStreams, maxStreamsPerPeer: maxStreams),
      onEvent = onEvent,
    )
    for index in 0 ..< subscribeCount:
      discard p.subscribe(@[index.byte]).get()
    check p.addConnection(mux).get()
    checkUntilTimeout:
      mux.opened == maxStreams
    check rejected == subscribeCount - maxStreams
    let incoming = TestBufferStream.new()
    incoming.peerId = stream.peerId
    await p.handler(incoming, WaggleCodec)
    check incoming.closed
    await p.stop()
    check not stream.closed
    await stream.close()

  asyncTest "closing a topic releases its queued connection budget":
    let a = await newNode(1, maxQueued = 1)
    let b = await newNode()
    discard a.protocol.subscribe(topic).get()
    discard b.protocol.subscribe(topic).get()
    discard await connect(a, b)
    checkUntilTimeout:
      a.protocol.subscribers(topic).len == 1
    for index in 1.byte .. 3.byte:
      check a.protocol.publish(topic, BitShard(id: @[index], have: 1)).get() == 1
      discard await b.protocol.unsubscribe(topic)
      checkUntilTimeout:
        a.protocol.subscribers(topic).len == 0
      discard b.protocol.subscribe(topic).get()
      checkUntilTimeout:
        a.protocol.subscribers(topic).len == 1
    check a.protocol.publish(topic, BitShard(id: @[byte 4], have: 1)).get() == 1

  asyncTest "forwarding targets known peers and discovery sends only metadata":
    let source = await newNode(1, fanout = 1, forwardFanout = 1)
    let known = await newNode()
    for node in nodes:
      discard node.protocol.subscribe(topic).get()
    discard await connect(source, known)
    checkUntilTimeout:
      source.protocol.subscribers(topic).len == 1
    check source.protocol.publish(topic, BitShard(id: @[byte 1], have: 1)).get() == 1
    checkUntilTimeout:
      known.events.anyIt(it.kind == WaggleEventKind.Received)
    known.events.setLen(0)
    let unknown = await newNode()
    discard unknown.protocol.subscribe(topic).get()
    discard await connect(source, unknown)
    checkUntilTimeout:
      source.protocol.subscribers(topic).len == 2
    check source.protocol.publish(topic, BitShard(id: @[byte 1], have: 3)).get() == 2
    checkUntilTimeout:
      known.events.anyIt(it.kind == WaggleEventKind.Received) and
        unknown.events.anyIt(it.kind == WaggleEventKind.Received)
    let forwarded = known.events.filterIt(it.kind == WaggleEventKind.Received)
    let discovered = unknown.events.filterIt(it.kind == WaggleEventKind.Received)
    check forwarded.len == 1 and forwarded[0].message.pieces == Opt.some(@[byte 2])
    check discovered.len == 1 and discovered[0].message.pieces.isNone
    check discovered[0].message.piecesMetadata == Opt.some(@[byte 3])

  asyncTest "observers get updates beyond forwarding budget with discovery disabled":
    let source = await newNode(1, forwardFanout = 1, gossipFanout = 0)
    let b = await newNode()
    let c = await newNode()
    for node in nodes:
      discard node.protocol.subscribe(topic).get()
    discard await connect(source, b)
    discard await connect(source, c)
    checkUntilTimeout:
      source.protocol.subscribers(topic).len == 2
    check source.protocol.publish(topic, BitShard(id: @[byte 1], have: 1)).get() == 2
    checkUntilTimeout:
      b.events.anyIt(it.kind == WaggleEventKind.Received) and
        c.events.anyIt(it.kind == WaggleEventKind.Received)
    b.events.setLen(0)
    c.events.setLen(0)
    let unknown = await newNode()
    discard unknown.protocol.subscribe(topic).get()
    discard await connect(source, unknown)
    checkUntilTimeout:
      source.protocol.subscribers(topic).len == 3
    check source.protocol.publish(topic, BitShard(id: @[byte 1], have: 3)).get() == 2
    checkUntilTimeout:
      b.events.anyIt(it.kind == WaggleEventKind.Received) and
        c.events.anyIt(it.kind == WaggleEventKind.Received)
    let received = (b.events & c.events).filterIt(it.kind == WaggleEventKind.Received)
    check received.len == 2
    check received.countIt(it.message.pieces == Opt.some(@[byte 2])) == 1
    check received.allIt(it.message.piecesMetadata == Opt.some(@[byte 3]))
    check unknown.events.allIt(it.kind != WaggleEventKind.Received)
    check source.protocol.removeObject(topic, @[byte 1])
    check not source.protocol.removeObject(topic, @[byte 1])

  asyncTest "malformed subscriptions and extra subscriber bytes emit invalid data":
    let a = await newNode()
    let b = await newNode()
    let (_, bm) = await connect(a, b)
    for m in [true, false]:
      let malformed = m
      let stream = await bm.newStream()
      check await MultistreamSelect.new().select(stream, WaggleCodec)
      if malformed:
        await stream.writeLp(@[byte 0])
      else:
        await stream.writeLp(TopicSubscription(topicId: topic).encode())
        await stream.write(@[byte 1])
      checkUntilTimeout:
        a.events.countIt(it.kind == WaggleEventKind.InvalidData) ==
          (if malformed: 1 else: 2)
      await stream.reset()
    check a.events.filterIt(it.kind == WaggleEventKind.InvalidData).allIt(
      it.peerId == b.peer and it.connectionId > 0 and it.reason.len > 0
    )

  asyncTest "malformed object bodies, lengths, and oversized frames emit invalid data":
    let frames = @[@[byte 1, 0], newSeqWith(10, 128.byte), @[byte 129, 128, 4]]
    for rawFrame in frames:
      let frame = rawFrame
      let a = await newNode()
      let b = await newNode()
      proc corrupt(
          stream: Stream, proto: ProtoCodec
      ) {.async: (raises: [CancelledError]).} =
        try:
          try:
            discard await stream.readLp(WaggleConfig().maxMessageSize)
            await stream.write(frame)
          except LPStreamError as e:
            raiseAssert e.msg
          # Malformed input must make the receiver reset this stream.
          expect LPStreamResetError:
            var data: byte
            await stream.readExactly(addr data, 1)
        finally:
          await stream.reset()

      b.protocol.handler = corrupt
      discard a.protocol.subscribe(topic).get()
      discard await connect(a, b)
      checkUntilTimeout:
        a.events.anyIt(it.kind == WaggleEventKind.InvalidData)
      let invalid = a.events.filterIt(it.kind == WaggleEventKind.InvalidData)
      check invalid.len == 1
      check invalid[0].peerId == b.peer and invalid[0].connectionId > 0
      check invalid[0].topicId == topic and invalid[0].reason.len > 0

  asyncTest "initial metadata-only publications obey the publication fanout":
    let source = await newNode(fanout = 1)
    let b = await newNode()
    let c = await newNode()
    for node in nodes:
      discard node.protocol.subscribe(topic).get()
    discard await connect(source, b)
    discard await connect(source, c)
    checkUntilTimeout:
      source.protocol.subscribers(topic).len == 2
    check source.protocol.publish(topic, BitShard(id: @[byte 1], have: 0)).get() == 1
    checkUntilTimeout:
      b.events.countIt(it.kind == WaggleEventKind.Received) +
        c.events.countIt(it.kind == WaggleEventKind.Received) == 1

  asyncTest "ordinary protocol rejection is not reported as invalid data":
    let a = await newNode()
    let b = await newNode()
    b.ms = MultistreamSelect.new()
    discard a.protocol.subscribe(topic).get()
    discard await connect(a, b)
    checkUntilTimeout:
      a.events.anyIt(it.kind == WaggleEventKind.StreamFailed)
    check a.events.allIt(it.kind != WaggleEventKind.InvalidData)
