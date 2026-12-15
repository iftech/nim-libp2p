# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/sequtils
import chronos
import ./woof_node
import ../../../tools/unittest

const topic = @[byte 0, 255, 2]

proc connectMesh(nodes: seq[WoofNode]) {.async.} =
  for i in 0 ..< nodes.len:
    for j in i + 1 ..< nodes.len:
      await connect(nodes[i], nodes[j])
  for node in nodes:
    await node.waitForSubscribers(nodes.len - 1)

proc connectLine(nodes: seq[WoofNode]) {.async.} =
  for i in 0 ..< nodes.len - 1:
    await connect(nodes[i], nodes[i + 1])
  for i, node in nodes:
    await node.waitForSubscribers(if i == 0 or i == nodes.len - 1: 1 else: 2)

proc subscribeAll(nodes: seq[WoofNode]) =
  for node in nodes:
    doAssert node.woof.subscribe(topic).get().added

proc have(msg: ObjectPieces): ChunkSet =
  ProofChunkMetadata.decode(msg.piecesMetadata.get()).get().have

proc requestOf(msg: ObjectPieces): ChunkSet =
  if msg.piecesMetadata.isNone:
    return EmptyChunks
  ProofChunkMetadata.decode(msg.piecesMetadata.get()).get().request

proc nextRequest(node: WaggleNode): Future[ChunkSet] {.async.} =
  ## Awaits the next message that requests chunks.
  while true:
    let request = requestOf(await node.nextReceived())
    if not request.isEmpty:
      return request

proc relayWithRawPeers(
    config: WoofConfig
): Future[tuple[relay: WoofNode, source, sink: WaggleNode]] {.async.} =
  ## A WOOF relay between two plain Waggle nodes subscribed to the topic.
  let relay = setupWoofNode(config)
  let source = setupWaggleNode()
  let sink = setupWaggleNode()
  await relay.start()
  await source.switch.start()
  await sink.switch.start()
  check relay.woof.subscribe(topic).get().added
  for raw in [source, sink]:
    discard raw.waggle.subscribe(topic).get()
    await connect(raw, relay)
    await raw.waitForSubscribers()
  await relay.waitForSubscribers(2)
  (relay, source, sink)

proc stopAll(relay: WoofNode, raws: seq[WaggleNode]) {.async.} =
  await relay.stop()
  for raw in raws:
    await raw.switch.stop()

suite "WOOF announce and pull":
  teardown:
    checkTrackers()

  test "the parameter sets match the network specs":
    let pull = WoofConfig.init(WoofMode.AnnouncePull)
    let pushes = WoofConfig.init(WoofMode.WithPushes)
    check:
      pull.pushPhase == ZeroDuration
      pull.requestDelay == ZeroDuration
      pull.announcesAndPulls()
      pushes.pushPhase == 250.milliseconds
      pushes.requestDelay == 100.milliseconds
      not pushes.announcesAndPulls()
      # the EIP's recommended values are announce and pull
      WoofConfig().announcesAndPulls()
    for config in [pull, pushes]:
      check:
        config.validate().isOk
        config.pushPeers == DefaultPushPeers
        config.announceInterval == DefaultAnnounceInterval
        config.announcePeers == DefaultAnnouncePeers
        config.maxRequestsPerPeer == DefaultMaxRequestsPerPeer
        config.requestTimeout == DefaultRequestTimeout
        config.requestTimeoutPerByte == DefaultRequestTimeoutPerByte

  test "ANNOUNCE_PEERS defaults to the EIP's value and must not be negative":
    check:
      DefaultAnnouncePeers == 6
      WoofConfig(announcePeers: 0).validate().isOk
      WoofConfig(announcePeers: -1).validate().isErr

  asyncTest "a relay announces to ANNOUNCE_PEERS peers per round until every peer is told":
    const
      interval = 300.milliseconds
      peers = 5
    let relay = setupWoofNode(
      WoofConfig(announceInterval: interval, announcePeers: 2)
    )
    let raws = setupWaggleNodes(peers)
    await relay.start()
    for raw in raws:
      await raw.switch.start()
    defer:
      await stopAll(relay, raws)
    check relay.woof.subscribe(topic).get().added
    for raw in raws:
      discard raw.waggle.subscribe(topic).get()
      await connect(raw, relay)
      await raw.waitForSubscribers()
    await relay.waitForSubscribers(peers)
    # the late subscriptions have nothing to announce yet
    let f = fixture()
    check (
      await raws[0].waggle.send(
        relay.switch.peerInfo.peerId, topic, message(f.id, Opt.some(f.piece(0, true)))
      )
    ).get()
    let start = Moment.now()
    let announcements = raws.mapIt(it.nextReceived())

    proc told(): int =
      announcements.countIt(it.finished)

    # rounds at `interval`, 2 * `interval` and 3 * `interval`, the last one with
    # the fifth peer alone
    await sleepAsync(start + interval * 3 div 2 - Moment.now())
    check told() == 2
    await sleepAsync(start + interval * 5 div 2 - Moment.now())
    check told() == 4
    await sleepAsync(start + interval * 7 div 2 - Moment.now())
    check told() == peers
    for announcement in announcements:
      let msg = announcement.read()
      check:
        msg.pieces.isNone
        msg.have == chunkSet([0])

    # once every peer was told, the rounds stop
    let more = raws.mapIt(it.nextReceived())
    await sleepAsync(interval * 2)
    check more.allIt(not it.finished)
    for future in more:
      await future.cancelAndWait()

  asyncTest "a relay announces a new chunk and serves it on request, but never pushes it":
    let (relay, source, sink) =
      await relayWithRawPeers(WoofConfig.init(WoofMode.AnnouncePull))
    defer:
      await stopAll(relay, @[source, sink])
    let f = fixture()
    let target = relay.switch.peerInfo.peerId
    check (
      await source.waggle.send(target, topic, message(f.id, Opt.some(f.piece(0, true))))
    ).get()

    let announced = await sink.nextReceived()
    check:
      announced.objectId == f.id.encode()
      announced.pieces.isNone
      announced.have == chunkSet([0])
      requestOf(announced).isEmpty

    check (
      await sink.waggle.send(
        target, topic, message(f.id, metadata = metadata(EmptyChunks, chunkSet([0])))
      )
    ).get()
    let served = decodePiece(await sink.nextReceived()).get()
    check:
      served.signedHeader == Opt.some(f.header)
      served.chunk.index == 0
      served.chunk.chunk == f.chunks[0]
    let stats = relay.woof.stats
    check:
      stats.chunksPushed == 0
      stats.chunksServed == 1
      stats.chunksReceived == 1
      stats.headersSent == 1
      stats.chunksRequested == 0
      relay.events.len == 0

  asyncTest "with pushes, a relay pushes within PUSH_PHASE and only announces after it":
    let (relay, source, sink) =
      await relayWithRawPeers(WoofConfig.init(WoofMode.WithPushes))
    defer:
      await stopAll(relay, @[source, sink])
    let f = fixture()
    let target = relay.switch.peerInfo.peerId
    check (
      await source.waggle.send(target, topic, message(f.id, Opt.some(f.piece(0, true))))
    ).get()
    let pushed = await sink.nextReceived()
    let first = decodePiece(pushed).get()
    check:
      first.chunk.index == 0
      first.signedHeader == Opt.some(f.header)
      pushed.have == chunkSet([0])

    await sleepAsync(WithPushesPushPhase + 50.milliseconds)
    check (
      await source.waggle.send(
        target, topic, message(f.id, Opt.some(f.piece(1, false)))
      )
    ).get()
    let announced = await sink.nextReceived()
    check:
      announced.pieces.isNone
      announced.have == chunkSet([0, 1])
    let stats = relay.woof.stats
    check:
      stats.chunksPushed == 1
      stats.chunksServed == 0
      stats.chunksReceived == 2

  asyncTest "REQUEST_DELAY holds requests back after tracking starts":
    const delay = 300.milliseconds
    let (relay, source, sink) = await relayWithRawPeers(WoofConfig(requestDelay: delay))
    defer:
      await stopAll(relay, @[source, sink])
    let f = fixture()
    let start = Moment.now()
    check (
      await source.waggle.send(
        relay.switch.peerInfo.peerId,
        topic,
        message(f.id, metadata = metadata(AllChunks, EmptyChunks)),
      )
    ).get()
    let request = await source.nextRequest()
    check:
      Moment.now() - start >= delay
      request.card == DefaultMaxRequestsPerPeer
      relay.woof.stats.chunksRequested == 1

  asyncTest "a proof crosses a line of relays by announcements and requests alone":
    let nodes = setupWoofNodes(5, WoofConfig.init(WoofMode.AnnouncePull))
    await startAll(nodes)
    defer:
      await stopAll(nodes)
    nodes.subscribeAll()
    await connectLine(nodes)

    let f = fixture(30000)
    # the aggregator has one peer, so it pushes every chunk once
    check nodes[0].woof.publish(topic, f.id, f.header, f.proof).get() == TotalProofChunks
    for node in nodes[1 ..^ 1]:
      let completed = await node.waitForEvent(WoofEventKind.Completed)
      check completed.proof == f.proof
    check nodes[0].woof.stats.chunksPushed == TotalProofChunks
    for i in 1 ..< nodes.len:
      let stats = nodes[i].woof.stats
      check:
        stats.chunksPushed == 0
        stats.chunksReceived == TotalProofChunks
        stats.duplicateChunks == 0
        stats.duplicateHeaders == 0
        nodes[i].headersReceived() == 1
        nodes[i].received.countIt(it.message.pieces.isSome) == TotalProofChunks
      # every relay pulled what it holds, except the aggregator's direct peer
      if i > 1:
        check stats.chunksRequested >= TotalProofChunks
      # and served it all to the next relay
      if i < nodes.len - 1:
        check stats.chunksServed == TotalProofChunks
    for node in nodes:
      check node.events.len == 0

  proc meshRelayPushes(mode: WoofMode): Future[uint64] {.async.} =
    ## Pushes made by the nodes other than the aggregator, over a five-node mesh.
    let nodes = setupWoofNodes(5, WoofConfig.init(mode))
    await startAll(nodes)
    defer:
      await stopAll(nodes)
    nodes.subscribeAll()
    await connectMesh(nodes)

    let f = fixture(20000)
    check nodes[0].woof.publish(topic, f.id, f.header, f.proof).get() ==
      TotalProofChunks * DefaultPushPeers
    var relayPushes = 0'u64
    for node in nodes[1 ..^ 1]:
      let completed = await node.waitForEvent(WoofEventKind.Completed)
      check completed.proof == f.proof
      relayPushes += node.woof.stats.chunksPushed
    for node in nodes:
      check node.events.len == 0
    relayPushes

  asyncTest "over a mesh in announce and pull mode only the aggregator pushes":
    check (await meshRelayPushes(WoofMode.AnnouncePull)) == 0

  asyncTest "over a mesh with pushes the relays push too, and stop their timers":
    check (await meshRelayPushes(WoofMode.WithPushes)) > 0

  asyncTest "a request timer set before completion does not outlive it":
    # REQUEST_DELAY outlasts the push that completes the aggregate
    let nodes = setupWoofNodes(2, WoofConfig(requestDelay: 200.milliseconds))
    let (a, b) = (nodes[0], nodes[1])
    await startAll(nodes)
    defer:
      await stopAll(nodes)
    nodes.subscribeAll()
    await connect(a, b)
    await a.waitForSubscribers()
    await b.waitForSubscribers()
    let f = fixture()
    discard a.woof.publish(topic, f.id, f.header, f.proof).get()
    discard await b.waitForEvent(WoofEventKind.Completed)
    # a timer loop spinning on the stale deadline never yields, so this hangs
    await sleepAsync(300.milliseconds)
    check b.woof.stats.chunksRequested == 0
