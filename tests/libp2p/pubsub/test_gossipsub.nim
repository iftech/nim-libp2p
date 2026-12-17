# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[sets, tables]
import chronos, chronos/rateLimit, stew/byteutils, utils, sequtils, strutils
import ../../../libp2p/[muxers/muxer, connmanager, switch]
import ../../../libp2p/stream/[bufferstream, connection]
import ../../../libp2p/utils/future
import ../../../libp2p/utils/protobuf_metrics
import ../../tools/metrics_utils
import ../../tools/stall_stream
import
  ../../../libp2p/protocols/pubsub/[
    floodsub,
    gossipsub,
    gossipsub/extensions,
    gossipsub/rpclimits,
    gossipsub/partial_message,
    mcache,
    peertable,
    pubsubpeer,
    rpc/message,
    rpc/protobuf,
    rpc_send,
    timedcache,
  ]
import ../../tools/[unittest, bufferstream, crypto, switch_builder, multiaddress]

func withSubs*(T: type RPCMsg, topics: openArray[string], subscribe: bool): RPCMsg =
  RPCMsg.withSubscriptions(topics.mapIt(SubOpts(subscribe: subscribe, topic: it)))

suite "GossipSub":
  const topic = "foobar"

  teardown:
    checkTrackers()

  proc checkGraylistedDecoding(first: RPCMsg) {.async.} =
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    let peer = peers[0]
    gossipSub.parameters.graylistThreshold = 100000.0

    gossipSub.extensionsState.removePeer(peer.peerId)
    await gossipSub.rpcHandler(peer, first.encode(false))
    check not gossipSub.extensionsState.negotiationPending(peer.peerId)
    let
      decoded = metricValue(libp2p_protobuf_messages_received, ["gossipsub.RPCMsg"])
      ignored = currentGraylistedRpcs("unknown")
      overhead = peer.overheadBytesInSecondWindow
      data = RPCMsg.withSubs([topic], true).encode(false)
    await gossipSub.rpcHandler(peer, data)
    check:
      metricValue(libp2p_protobuf_messages_received, ["gossipsub.RPCMsg"]) == decoded
      currentGraylistedRpcs("unknown") == ignored + 1
      peer.overheadBytesInSecondWindow == overhead + data.len
      not gossipSub.gossipsub.hasPeerId(topic, peer.peerId)

  asyncTest "rpcHandler - graylisted peers stop decoding after an extension advertisement":
    # Even an empty ControlExtensions records an explicit capability advertisement.
    await checkGraylistedDecoding(
      RPCMsg.withControl(ControlMessage.withExtensions(ControlExtensions()))
    )

  asyncTest "rpcHandler - graylisted peers stop decoding after an RPC without extensions":
    # Without an advertisement, receivedNonExtCtrlMsg settles negotiation instead.
    await checkGraylistedDecoding(RPCMsg())

  asyncTest "onNewPeer - sets peer stats and budgets and disconnects if bad score":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
      peerStats = PeerStats(
        score: gossipSub.parameters.graylistThreshold - 1.0,
        appScore: 10.0,
        slowPeerPenalty: 3.0,
        behaviourPenalty: 5.0,
      )
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And existing peer stats are set
    gossipSub.peerStats[peer.peerId] = peerStats

    # And the peer is connected
    check (await gossipSub.switch.connManager.storeMuxer(Muxer(connection: conns[0]))).isOk()
    check:
      gossipSub.switch.isConnected(peer.peerId)

    # When onNewPeer is called
    gossipSub.parameters.disconnectBadPeers = true
    gossipSub.onNewPeer(peer)

    # Then peer stats are updated
    check:
      peer.score == peerStats.score
      peer.appScore == peerStats.appScore
      peer.slowPeerPenalty == peerStats.slowPeerPenalty
      peer.behaviourPenalty == peerStats.behaviourPenalty

    # And peer budgets are set to default values
    check:
      peer.iHaveBudget == IHavePeerBudget

    # And peer is disconnected because score < graylistThreshold
    checkUntilTimeout:
      not gossipSub.switch.isConnected(peer.peerId)

  asyncTest "onPubSubPeerEvent - StreamClosed removes peer from mesh and fanout":
    # Given a GossipSub instance with one peer in both mesh and fanout
    let
      (gossipSub, conns, peers) =
        setupGossipSubWithPeers(1, topic, populateMesh = true, populateFanout = true)
      peer = peers[0]
      event = PubSubPeerEvent(kind: PubSubPeerEventKind.StreamClosed)
    defer:
      await teardownGossipSub(gossipSub, conns)

    check:
      gossipSub.mesh.hasPeerId(topic, peer.peerId)
      gossipSub.fanout.hasPeerId(topic, peer.peerId)

    # When StreamClosed event is handled
    gossipSub.onPubSubPeerEvent(peer, event)

    # Then peer is removed from both mesh and fanout
    check:
      not gossipSub.mesh.hasPeerId(topic, peer.peerId)
      not gossipSub.fanout.hasPeerId(topic, peer.peerId)

  asyncTest "onPubSubPeerEvent - DisconnectionRequested disconnects peer":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(
        1, topic, populateGossipsub = true, populateMesh = true, populateFanout = true
      )
      peer = peers[0]
      event = PubSubPeerEvent(kind: PubSubPeerEventKind.DisconnectionRequested)
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And the peer is connected
    check (await gossipSub.switch.connManager.storeMuxer(Muxer(connection: conns[0]))).isOk()
    check:
      gossipSub.switch.isConnected(peer.peerId)
      gossipSub.mesh.hasPeerId(topic, peer.peerId)
      gossipSub.fanout.hasPeerId(topic, peer.peerId)
      gossipSub.gossipsub.hasPeerId(topic, peer.peerId)

    # When DisconnectionRequested event is handled
    gossipSub.onPubSubPeerEvent(peer, event)

    # Then peer should be disconnected
    checkUntilTimeout:
      not gossipSub.switch.isConnected(peer.peerId)
      not gossipSub.mesh.hasPeerId(topic, peer.peerId)
      not gossipSub.fanout.hasPeerId(topic, peer.peerId)
      not gossipSub.gossipsub.hasPeerId(topic, peer.peerId)

  asyncTest "drop during Connected handlers does not leave stale pubsub peer":
    let
      gossipSub = TestGossipSub.init(makeStandardSwitch(), rng = rng())
      connMngr = gossipSub.switch.connManager
      peerId = PeerId.random()
      muxer = Muxer(connection: Connection.new(peerId, Direction.In))
      unblockConnected = newAsyncEvent()
      connectedStartedFut = newFuture[void]("connectedStarted")

    defer:
      await gossipSub.switch.stop()

    proc connectedHandler(
        handlerPeerId: PeerId, event: ConnEvent
    ) {.async: (raises: [CancelledError]).} =
      if handlerPeerId == peerId:
        connectedStartedFut.completeOnce()
        await unblockConnected.wait()

    connMngr.addConnEventHandler(connectedHandler, ConnEventKind.Connected)

    let storeFut = connMngr.storeMuxer(muxer)
    await connectedStartedFut

    check:
      peerId in connMngr
      peerId notin gossipSub.peers

    await connMngr.dropPeer(peerId)
    checkUntilTimeout:
      peerId notin connMngr
      peerId notin gossipSub.peers

    unblockConnected.fire()
    check (await storeFut).isOk()

    check:
      peerId notin connMngr
      peerId notin gossipSub.peers

  asyncTest "unsubscribePeer - handles nil peer gracefully":
    # Given a GossipSub instance
    let (gossipSub, conns, _) = setupGossipSubWithPeers(0, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And a non-existent peer ID
    let nonExistentPeerId = PeerId.random()

    # When unsubscribePeer is called with non-existent peer
    gossipSub.unsubscribePeer(nonExistentPeerId)

    # Then no errors occur (method returns early for nil peers)
    check:
      true

  asyncTest "unsubscribeAll does not crash when peers table is mutated during iteration":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(3, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)

    # An onSend hook fires synchronously from within the peers-table iteration
    # in onTopicSubscription (via sendSubs -> send -> sendObservers). We use it
    # to mutate `gossipSub.peers` mid-iteration, standing in for an incoming
    # subscription arriving on the network path.
    let extraPeerId = PeerId.random()
    let extraPeer = peers[0]

    var injected = false
    proc onSend(p: PubSubPeer, msg: var RPCMsg) {.gcsafe, raises: [].} =
      # Only inject during the unsubscribe subscription message (which carries
      # `subscriptions`), not during unrelated control-message broadcasts.
      if not injected and msg.subscriptions.len > 0:
        injected = true
        gossipSub.peers[extraPeerId] = extraPeer

    let observers = new(seq[PubSubObserver])
    observers[].add(PubSubObserver(onSend: onSend))
    for peer in peers:
      peer.observers = observers

    gossipSub.unsubscribeAll(topic)

    check injected

  asyncTest "unsubscribePeer - removes peer from mesh, gossipsub, fanout and subscribedDirectPeers":
    # Given a GossipSub instance with one peer in mesh
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(
        1, topic, populateGossipsub = true, populateMesh = true, populateFanout = true
      )
      peer = peers[0]
      peerId = peer.peerId
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And peer is configured as a direct peer
    gossipSub.parameters.directPeers[peerId] = @[]
    discard gossipSub.subscribedDirectPeers.addPeer(topic, peer)

    check:
      gossipSub.mesh.hasPeerId(topic, peerId)
      gossipSub.gossipsub.hasPeerId(topic, peerId)
      gossipSub.fanout.hasPeerId(topic, peerId)
      gossipSub.subscribedDirectPeers.hasPeerId(topic, peerId)

    # When unsubscribePeer is called
    gossipSub.unsubscribePeer(peerId)

    # Then peer is removed from mesh
    check:
      not gossipSub.mesh.hasPeerId(topic, peerId)
      not gossipSub.gossipsub.hasPeerId(topic, peerId)
      not gossipSub.fanout.hasPeerId(topic, peerId)
      not gossipSub.subscribedDirectPeers.hasPeerId(topic, peerId)

  asyncTest "unsubscribePeer - resets firstMessageDeliveries in peerStats":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
      peerId = peer.peerId
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And peer stats with firstMessageDeliveries set
    gossipSub.peerStats[peerId] = PeerStats()
    gossipSub.peerStats[peerId].topicInfos[topic] =
      TopicInfo(firstMessageDeliveries: 5.0)
    check:
      gossipSub.peerStats[peerId].topicInfos[topic].firstMessageDeliveries == 5.0

    # When unsubscribePeer is called
    gossipSub.unsubscribePeer(peerId)

    # Then firstMessageDeliveries is reset to 0
    gossipSub.peerStats.withValue(peerId, stats):
      check:
        stats[].topicInfos[topic].firstMessageDeliveries == 0.0

  asyncTest "unsubscribePeer - removes peer from peersInIP":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
      peerId = peer.peerId
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And peer has an address and is in peersInIP
    let
      testAddress = TcpAutoAddress
      testIP = testAddress.getIp().get()
    peer.address = Opt.some(testAddress)
    gossipSub.updateScores()

    # And verify peer is initially in peersInIP
    check:
      peerId in gossipSub.peersInIP[testIP]

    # When unsubscribePeer is called
    gossipSub.unsubscribePeer(peerId)

    # Then peer is removed from peersInIP
    check:
      testIP notin gossipSub.peersInIP

  asyncTest "unsubscribePeer - removes peer from peersInIP after its address changed":
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
      oldAddress = ma("/ip4/203.0.113.7/tcp/9000")
      newAddress = ma("/ip6/2001:db8::7/tcp/40000")
    defer:
      await teardownGossipSub(gossipSub, conns)

    peer.address = Opt.some(oldAddress)
    gossipSub.updateScores()

    peer.address = Opt.some(newAddress)
    gossipSub.updateScores()
    check:
      gossipSub.peersInIP.len == 1
      oldAddress.getIp().get() notin gossipSub.peersInIP
      peer.peerId in gossipSub.peersInIP[newAddress.getIp().get()]

    peer.address = Opt.none(MultiAddress)
    gossipSub.updateScores()
    check gossipSub.peersInIP.len == 0

    peer.address = Opt.some(oldAddress)
    gossipSub.updateScores()
    peer.address = Opt.some(newAddress)
    gossipSub.unsubscribePeer(peer.peerId)
    check gossipSub.peersInIP.len == 0

  asyncTest "handleSubscribe via rpcHandler - subscribe and unsubscribe with direct peer":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And the peer is configured as a direct peer
    gossipSub.parameters.directPeers[peer.peerId] = @[]

    # When a subscribe message is sent via RPC handler
    await gossipSub.rpcHandler(peer, RPCMsg.withSubs(@[topic], true).encode(false))

    # Then the peer is added to gossipsub for the topic
    # And the peer is added to subscribedDirectPeers
    check:
      gossipSub.gossipsub.hasPeer(topic, peer)
      gossipSub.subscribedDirectPeers.hasPeer(topic, peer)

    # When Peer is added to the mesh and fanout
    discard gossipSub.mesh.addPeer(topic, peer)
    discard gossipSub.fanout.addPeer(topic, peer)

    # And an unsubscribe message is sent via RPC handler
    await gossipSub.rpcHandler(peer, RPCMsg.withSubs(@[topic], false).encode(false))

    # Then the peer is removed from gossipsub, mesh and fanout
    # And the peer is removed from subscribedDirectPeers
    check:
      not gossipSub.gossipsub.hasPeer(topic, peer)
      not gossipSub.mesh.hasPeer(topic, peer)
      not gossipSub.fanout.hasPeer(topic, peer)
      not gossipSub.subscribedDirectPeers.hasPeer(topic, peer)

  asyncTest "handleSubscribe via rpcHandler - subscribe unknown peer":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And peer is not in gossipSub.peers
    let nonExistentPeerId = PeerId.random()
    peer.peerId = nonExistentPeerId # override PeerId

    # When a subscribe message is sent via RPC handler
    await gossipSub.rpcHandler(peer, RPCMsg.withSubs(@[topic], true).encode(false))

    # Then the peer is ignored
    check:
      not gossipSub.gossipsub.hasPeer(topic, peer)

  asyncTest "getOrCreatePeer removes peer created without a live connection":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)

    let disconnectedPeer = PeerId.random()
    let pubSubPeer = gossipSub.getOrCreatePeer(disconnectedPeer, @[], GossipSubCodec_12)

    check:
      not pubSubPeer.handler.isNil
      disconnectedPeer notin gossipSub.peers
      # peers created by other means are untouched
      peers[0].peerId in gossipSub.peers

  asyncTest "handleConn caps each peer independently and preserves send streams":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(2, "topic")
    var readers: seq[Future[void]]
    var streams: seq[TestBufferStream]
    for peer in peers:
      for i in 0 ..< MaxInboundStreamsPerPeer + 1:
        let stream = TestBufferStream.new()
        stream.peerId = peer.peerId
        streams.add(stream)
        readers.add(gossipSub.handleConn(stream, GossipSubCodec_12))
        await stream.pushData(@[byte 0x80, 0x08, 0x01])

    for peer in peers:
      check streams.countIt(it.peerId == peer.peerId and not it.closed) ==
        MaxInboundStreamsPerPeer
      check not peer.sendStream.closed
      await peer.stopTasks()
    await allFutures(readers)
    for stream in streams:
      check stream.closed
    await teardownGossipSub(gossipSub, conns)

  test "PubSubPeer requires a non-nil handler":
    expect AssertionDefect:
      discard
        PubSubPeer.new(PeerId.random(), nil, nil, GossipSubCodec_12, 1024 * 1024, nil)

  asyncTest "runHandleLoop dispatches the first message":
    var handled = false

    proc handler(
        peer: PubSubPeer, data: sink seq[byte]
    ) {.async: (raises: [CancelledError, PeerRateLimitError]).} =
      handled = data == @[byte 0]

    let
      stream = TestBufferStream.new()
      peer = PubSubPeer.new(
        PeerId.random(), nil, nil, GossipSubCodec_12, 1024 * 1024, handler = handler
      )
    defer:
      await peer.stopTasks()
      await stream.close()

    let handleFut = peer.runHandleLoop(stream)
    await stream.pushData(@[byte 1, 0])
    await stream.pushEof()
    await handleFut

    check handled

  asyncTest "heartbeat IHAVE RPCs stay within 128 KiB of control":
    let topics =
      (0 ..< 64).toSeq.mapIt("/eth2/00000000/beacon_attestation_" & $it & "/ssz_snappy")
    let (gossipSub, conns, peers) =
      setupGossipSubWithPeers(1, topics, populateGossipsub = true)
    gossipSub.fanout.clear()
    let peer = peers[0]
    let stream = peer.stallSendStream(stallCount = 0)
    defer:
      await peer.stopTasks()
      await stream.close()
      await teardownGossipSub(gossipSub, conns)

    var expected: Table[string, HashSet[MessageId]]
    for t, topic in topics:
      # Backoff keeps this peer outside every mesh and eligible for gossip.
      gossipSub.backingOff.mgetOrPut(topic)[peer.peerId] = Moment.now() + 1.hours
      for i in 0 ..< 100:
        let id = @[byte t, byte i] & newSeq[byte](18)
        expected.mgetOrPut(topic).incl(id)
        gossipSub.mcache.put(id, Message(topic: topic))

    let heartbeat = gossipSub.heartbeat()
    await heartbeat.cancelAndWait()
    var received: Table[string, HashSet[MessageId]]
    check stream.writes.len > 1
    for body in stream.writes:
      let rpc = RPCMsg.decode(body).tryGet()
      check:
        body.len <= 128 * 1024
        rpc.subscriptions.len == 0
        rpc.messages.len == 0
      for ihave in rpc.control.get().ihave:
        for id in ihave.messageIDs:
          check id notin received.getOrDefault(ihave.topicID)
          received.mgetOrPut(ihave.topicID).incl(id)
    check received == expected

  asyncTest "broadcastResponse splits oversized control":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    let stream = peers[0].stallSendStream(stallCount = 0)
    defer:
      await peers[0].stopTasks()
      await stream.close()
      await teardownGossipSub(gossipSub, conns)
    let ids = @[newSeq[byte](70000), @[1.byte] & newSeq[byte](70000)]
    gossipSub.broadcastResponse(
      peers,
      RPCMsg.withControl(ControlMessage(iwant: @[ControlIWant(messageIDs: ids)])),
      MessagePriority.High,
    )
    var received: seq[MessageId]
    check stream.writes.len == 2
    for body in stream.writes:
      check body.len <= 128 * 1024
      let rpc = RPCMsg.decode(body).tryGet()
      for entry in rpc.control.get().iwant:
        received.add(entry.messageIDs)
    check received == ids

  asyncTest "subscribe and unsubscribeAll":
    let (gossipSub, conns, _) =
      setupGossipSubWithPeers(15, topic, populateGossipsub = true, populateMesh = true)
    defer:
      await teardownGossipSub(gossipSub, conns)

    # test via dynamic dispatch
    gossipSub.PubSub.subscribe(topic, voidTopicHandler)

    check:
      gossipSub.topics.contains(topic)
      gossipSub.gossipsub[topic].len() > 0
      gossipSub.mesh[topic].len() > 0

    # test via dynamic dispatch
    gossipSub.PubSub.unsubscribeAll(topic)

    check:
      topic notin gossipSub.topics # not in local topics
      topic notin gossipSub.mesh # not in mesh
      topic in gossipSub.gossipsub # but still in gossipsub table (for fanning out)

  asyncTest "rpcHandler - drop messages of topics without subscription":
    var (gossipSub, conns, peers) = setupGossipSubWithPeers(30, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)

    # generate messages
    var seqno = 0'u64
    for i in 0 .. 5:
      let conn = conns[i]
      let peer = peers[i]
      inc seqno
      let msg = Message.init(conn.peerId, ("bar" & $i).toBytes(), topic, seqno)
      let msgId = gossipSub.salt(gossipSub.msgIdProvider(msg).get())
      await gossipSub.rpcHandler(peer, RPCMsg.withMessages(msg).encode(false))
      check msgId notin gossipSub.seen

    check gossipSub.mcache.msgs.len == 0

  asyncTest "rpcHandler - an outstanding IWANT is forgotten when the message arrives":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(2, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)

    gossipSub.verifySignature = false

    let
      sender = peers[0]
      announcer = peers[1]
      msg = Message.init(conns[0].peerId, "bar".toBytes(), topic, 1'u64)
      msgId = gossipSub.msgIdProvider(msg).get()
      ihave = ControlIHave(topicID: topic, messageIDs: @[msgId])

    # Given the announcer was asked for the message
    check:
      gossipSub.handleIHave(announcer, @[ihave]).messageIDs == @[msgId]
      gossipSub.requestedIWants[gossipSub.salt(msgId)].len == 1

    # When the message arrives from another peer
    await gossipSub.rpcHandler(sender, RPCMsg.withMessages(msg).encode(false))

    # Then the request is forgotten and the seen message is not requested again
    check:
      gossipSub.salt(msgId) notin gossipSub.requestedIWants
      gossipSub.handleIHave(announcer, @[ihave]).messageIDs.len == 0

  asyncTest "rpcHandler - an outstanding IWANT is forgotten when the message is invalid":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(3, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)

    let
      sender = peers[0]
      announcer = peers[1]
      otherAnnouncer = peers[2]
      msg = Message.init(conns[0].peerId, "bar".toBytes(), topic, 1'u64)
      msgId = gossipSub.msgIdProvider(msg).get()
      ihave = ControlIHave(topicID: topic, messageIDs: @[msgId])

    # Given the announcer was asked for the message
    check:
      gossipSub.handleIHave(announcer, @[ihave]).messageIDs == @[msgId]

    # When an unsigned copy arrives and fails verification
    await gossipSub.rpcHandler(sender, RPCMsg.withMessages(msg).encode(false))

    # Then the message is not seen, yet the request is released
    check:
      not gossipSub.hasSeen(gossipSub.salt(msgId))
      gossipSub.salt(msgId) notin gossipSub.requestedIWants

    # And another peer can still be asked for it
    check:
      gossipSub.handleIHave(otherAnnouncer, @[ihave]).messageIDs == @[msgId]

  test "seen cache uses configured maximum size":
    let
      params = GossipSubParams.init(seenMaxSize = 3)
      gossipSub =
        TestGossipSub.init(makeStandardSwitch(), parameters = params, rng = rng())

    for i in 0 .. 3:
      discard gossipSub.addSeen(gossipSub.salt(($i).toBytes()))

    check:
      gossipSub.seen.len == 3
      gossipSub.salt("0".toBytes()) notin gossipSub.seen

  test "invalid topic stream configuration fails GossipSub construction":
    const largeMessageSize = 10 * 1024 * 1024
    for (config, maxMessageSize) in [
      (TopicStreamsConfig(maxIncomingStreams: 2), DefaultPubSubMaxMessageSize),
      # Raising the message limit must not leave the incoming byte budget too small.
      (TopicStreamsConfig(), largeMessageSize),
    ]:
      let params = GossipSubParams.init(topicStreamsConfig = Opt.some(config))
      expect InitializationError:
        discard GossipSub.init(
          makeStandardSwitch(),
          parameters = params,
          maxMessageSize = maxMessageSize,
          rng = rng(),
        )

  test "a zero outbound budget fails GossipSub construction":
    let params = GossipSubParams.init(maxOutboundQueueBytes = 0)
    expectMsg InitializationError,
      "gossipsub: maxOutboundQueueBytes parameter error, Must be > 0":
      discard GossipSub.init(makeStandardSwitch(), parameters = params, rng = rng())

  test "topic streams reject an outbound budget below the minimum":
    const maxMessageSize = 64
    for budget in [127, 128, 135]:
      let params = GossipSubParams.init(
        topicStreamsConfig = Opt.some(TopicStreamsConfig()),
        maxOutboundQueueBytes = budget,
      )
      expectMsg InitializationError,
        "gossipsub: non-High outbound budget must be at least twice maxMessageSize with topic streams":
        discard GossipSub.init(
          makeStandardSwitch(),
          parameters = params,
          maxMessageSize = maxMessageSize,
          rng = rng(),
        )

  test "topic streams accept the minimum outbound budget including the High reserve":
    let params = GossipSubParams.init(
      topicStreamsConfig = Opt.some(TopicStreamsConfig()), maxOutboundQueueBytes = 136
    )
    discard GossipSub.init(
      makeStandardSwitch(), parameters = params, maxMessageSize = 64, rng = rng()
    )

  test "disabled topic streams accept outbound budgets below the topic stream minimum":
    for budget in [127, 128, 135, 136]:
      let params = GossipSubParams.init(
        topicStreamsConfig = Opt.none(TopicStreamsConfig),
        maxOutboundQueueBytes = budget,
      )
      discard GossipSub.init(
        makeStandardSwitch(), parameters = params, maxMessageSize = 64, rng = rng()
      )

  asyncTest "rpcHandler - subscription limits":
    let gossipSub = TestGossipSub.init(makeStandardSwitch(), rng = rng())
    gossipSub.topicsHigh = 10

    var tooManyTopics: seq[string]
    for i in 0 .. gossipSub.topicsHigh + 10:
      tooManyTopics &= topic & $i
    let lotOfSubs = RPCMsg.withSubs(tooManyTopics, true)

    let conn = TestBufferStream.new()
    let peerId = PeerId.random()
    conn.peerId = peerId
    let peer = gossipSub.getPubSubPeer(peerId)

    await gossipSub.rpcHandler(peer, encode(lotOfSubs, false))

    check:
      gossipSub.gossipsub.len == gossipSub.topicsHigh
      peer.behaviourPenalty > 0.0

    await conn.close()

  asyncTest "rpcHandler - cumulative subscription limit across messages":
    let gossipSub = TestGossipSub.init(makeStandardSwitch(), rng = rng())
    gossipSub.topicsHigh = 10

    let conn = TestBufferStream.new()
    let peerId = PeerId.random()
    conn.peerId = peerId
    let peer = gossipSub.getPubSubPeer(peerId)

    for i in 0 .. gossipSub.topicsHigh + 10:
      let sub = RPCMsg.withSubs(@[topic & $i], true)
      await gossipSub.rpcHandler(peer, encode(sub, false))

    check:
      gossipSub.gossipsub.len == gossipSub.topicsHigh
      peer.subscribedTopics == gossipSub.topicsHigh
      not gossipSub.gossipsub.hasKey(topic & $gossipSub.topicsHigh)
      peer.behaviourPenalty > 0.0

    let unsub = RPCMsg.withSubs(@[topic & "0"], false)
    await gossipSub.rpcHandler(peer, encode(unsub, false))
    check peer.subscribedTopics == gossipSub.topicsHigh - 1

    let lateSub = RPCMsg.withSubs(@[topic & "late"], true)
    await gossipSub.rpcHandler(peer, encode(lateSub, false))
    check:
      peer.subscribedTopics == gossipSub.topicsHigh
      gossipSub.gossipsub.hasKey(topic & "late")

    await conn.close()

  asyncTest "rpcHandler - cumulative subscription topic byte budget":
    let gossipSub = TestGossipSub.init(makeStandardSwitch(), rng = rng())
    let peer = gossipSub.getPubSubPeer(PeerId.random())
    gossipSub.maxMessageSize = 1024
    let
      first = repeat('a', 512)
      second = repeat('b', 512)
      replacement = repeat('c', 512)

    for (name, subscribe) in [
      (first, true),
      (second, true),
      (first, true),
      (replacement, false),
      (replacement, true),
    ]:
      await gossipSub.rpcHandler(
        peer, RPCMsg.withSubs(@[name], subscribe).encode(false)
      )
    check:
      gossipSub.gossipsub.hasPeer(first, peer)
      gossipSub.gossipsub.hasPeer(second, peer)
      not gossipSub.gossipsub.hasPeer(replacement, peer)
      peer.subscribedTopicBytes == 1024

    for (name, subscribe) in [(first, false), (replacement, true)]:
      await gossipSub.rpcHandler(
        peer, RPCMsg.withSubs(@[name], subscribe).encode(false)
      )
    check:
      not gossipSub.gossipsub.hasPeer(first, peer)
      gossipSub.gossipsub.hasPeer(second, peer)
      gossipSub.gossipsub.hasPeer(replacement, peer)
      peer.subscribedTopicBytes == 1024

  asyncTest "rpcHandler - extensions only see accepted subscriptions":
    proc unionPartsMetadata(
        a, b: PartsMetadata
    ): LPResult[PartsMetadata] {.gcsafe, raises: [].} =
      ok(a & b)

    proc materializeParts(
        topic: string, groupId: GroupId, metadata: PartsMetadata
    ): LPResult[PartsData] {.gcsafe, raises: [].} =
      ok(newSeq[byte]())

    proc validateRPC(
        rpc: PartialMessageExtensionRPC
    ): LPResult[void] {.gcsafe, raises: [].} =
      ok()

    proc onIncomingRPC(
        peer: PeerId, rpc: PartialMessageExtensionRPC
    ) {.gcsafe, raises: [].} =
      discard

    let gossipSub = TestGossipSub.init(
      makeStandardSwitch(),
      rng = rng(),
      parameters = GossipSubParams.init(
        partialMessageExtensionConfig = Opt.some(
          PartialMessageExtensionConfig(
            unionPartsMetadata: unionPartsMetadata,
            materializeParts: materializeParts,
            validateRPC: validateRPC,
            onIncomingRPC: onIncomingRPC,
            heartbeatsTillEviction: 1,
          )
        )
      ),
    )
    gossipSub.topicsHigh = 2

    let peerId = PeerId.random()
    let peer = gossipSub.getPubSubPeer(peerId)

    var subs: seq[SubOpts]
    for i in 0 .. gossipSub.topicsHigh:
      subs.add(
        SubOpts(subscribe: true, topic: topic & $i, requestsPartial: Opt.some(true))
      )

    await gossipSub.rpcHandler(peer, encode(RPCMsg.withSubscriptions(subs), false))

    check:
      gossipSub.extensionsState.peerRequestsPartial(peerId, topic & "0")
      not gossipSub.extensionsState.peerRequestsPartial(
        peerId, topic & $gossipSub.topicsHigh
      )

  asyncTest "rpcHandler - invalid message bytes":
    let gossipSub = TestGossipSub.init(makeStandardSwitch(), rng = rng())

    let peerId = PeerId.random()
    let peer = gossipSub.getPubSubPeer(peerId)

    expect PeerMessageDecodeError:
      await gossipSub.rpcHandler(peer, @[byte 1, 2, 3])

  asyncTest "rateLimit - records lightweight overhead metrics without a limiter":
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
    defer:
      await teardownGossipSub(gossipSub, conns)

    check peer.overheadRateLimitOpt.isNone()

    gossipSub.overheadMetricsWindowStart = Moment.now()
    peer.overheadSecondWindowStart = Moment.now()

    await gossipSub.rateLimit(peer, 1024)
    await gossipSub.rateLimit(peer, 4096)

    check:
      gossipSub.rpcOverheadBytesMax == 4096
      gossipSub.peerOverheadBytesPerSecondMax == 5120

    gossipSub.overheadMetricsWindowStart = Moment.now() - 1.minutes
    peer.overheadSecondWindowStart = Moment.now() - 1.seconds
    peer.overheadBytesInSecondWindow = 1024

    await gossipSub.rateLimit(peer, 2048)

    check:
      gossipSub.rpcOverheadBytesMax == 2048
      gossipSub.peerOverheadBytesPerSecondMax == 2048
      peer.overheadBytesInSecondWindow == 2048

  asyncTest "rpcHandler - peer is disconnected and rate limit is hit when overhead rate limit is exceeded":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
      rateLimitHits = currentRateLimitHits("unknown")
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And signature verification disabled to avoid message being dropped
    gossipSub.verifySignature = false

    # And peer disconnection is enabled when rate limit is exceeded
    gossipSub.parameters.disconnectPeerAboveRateLimit = true

    # And low overheadRateLimit is set
    const
      bytes = 1
      interval = 1.millis
      overheadRateLimit = Opt.some(RateLimit(bytes: bytes, interval: interval))

    gossipSub.parameters.overheadRateLimit = overheadRateLimit
    peer.overheadRateLimitOpt = Opt.some(TokenBucket.new(bytes, interval))

    # And a message is created that will exceed the overhead rate limit
    var msg = Message.init(peer.peerId, ("bar").toBytes(), topic, 1'u64)

    # When the GossipSub processes the message
    # Then it throws an exception due to peer disconnection
    expect PeerRateLimitError:
      await gossipSub.rpcHandler(peer, RPCMsg.withMessages(msg).encode(false))

    # And the rate limit hit counter is incremented
    check:
      currentRateLimitHits("unknown") == rateLimitHits + 1

  asyncTest "rpcHandler - peer is disconnected and rate limit is hit when overhead rate limit is exceeded when decode fails":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
      rateLimitHits = currentRateLimitHits("unknown")
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And peer disconnection is enabled when rate limit is exceeded
    gossipSub.parameters.disconnectPeerAboveRateLimit = true

    # And low overheadRateLimit is set
    const
      bytes = 1
      interval = 1.millis
      overheadRateLimit = Opt.some(RateLimit(bytes: bytes, interval: interval))

    gossipSub.parameters.overheadRateLimit = overheadRateLimit
    peer.overheadRateLimitOpt = Opt.some(TokenBucket.new(bytes, interval))

    # When invalid RPC data is sent that fails to decode
    expect PeerRateLimitError:
      await gossipSub.rpcHandler(peer, @[byte 1, 2, 3])

    # And the rate limit hit counter is incremented
    check:
      currentRateLimitHits("unknown") == rateLimitHits + 1

  asyncTest "rpcHandler - peer is punished and rate limit is hit when overhead rate limit is exceeded when decode fails":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
      rateLimitHits = currentRateLimitHits("unknown")
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And peer disconnection is disabled when rate limit is exceeded to not raise PeerRateLimitError
    gossipSub.parameters.disconnectPeerAboveRateLimit = false

    # And low overheadRateLimit is set
    const
      bytes = 1
      interval = 1.millis
      overheadRateLimit = Opt.some(RateLimit(bytes: bytes, interval: interval))

    gossipSub.parameters.overheadRateLimit = overheadRateLimit
    peer.overheadRateLimitOpt = Opt.some(TokenBucket.new(bytes, interval))

    # And initial behavior penalty is zero
    check:
      peer.behaviourPenalty == 0.0

    # When invalid RPC data is sent that fails to decode
    expect PeerMessageDecodeError:
      await gossipSub.rpcHandler(peer, @[byte 1, 2, 3])

    # And the rate limit hit counter is incremented
    check:
      currentRateLimitHits("unknown") == rateLimitHits + 1
      peer.behaviourPenalty == 0.1

  asyncTest "rpcHandler - peer is punished when decode fails":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And initial behavior penalty is zero
    check:
      peer.behaviourPenalty == 0.0

    # When invalid RPC data is sent that fails to decode
    expect PeerMessageDecodeError:
      await gossipSub.rpcHandler(peer, @[byte 1, 2, 3])

    # Then the peer is penalized with behavior penalty
    check:
      peer.behaviourPenalty == 0.1

  asyncTest "rpcHandler - more than MaxMessagesPerRpc messages is dropped whole without penalty":
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false

    proc seen(msg: Message): bool =
      gossipSub.salt(gossipSub.msgIdProvider(msg).get()) in gossipSub.seen

    var msgs: seq[Message]
    for i in 0 .. MaxMessagesPerRpc:
      msgs.add Message.init(peer.peerId, ("m" & $i).toBytes, topic, Opt.some(i.uint64))

    # one message too many: nothing is handled, nothing raised, no penalty
    let decoded = metricValue(libp2p_protobuf_messages_received, ["gossipsub.RPCMsg"])
    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(msgs).encode(false))
    check:
      metricValue(libp2p_protobuf_messages_received, ["gossipsub.RPCMsg"]) == decoded
      peer.behaviourPenalty == 0.0
      not seen(msgs[0])
      not seen(msgs[^1])

    msgs.setLen(MaxMessagesPerRpc)
    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(msgs).encode(false))
    check:
      metricValue(libp2p_protobuf_messages_received, ["gossipsub.RPCMsg"]) == decoded + 1
      peer.behaviourPenalty == 0.0
      seen(msgs[0])
      seen(msgs[^1])

  asyncTest "rpcHandler - message with too many fields is dropped whole without penalty":
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false

    proc field(num: int, payload: openArray[byte]): seq[byte] =
      var encoded = @[byte(num shl 3 or 2)]
      var len = payload.len
      while len >= 0x80:
        encoded.add(byte(len and 0x7f) or 0x80)
        len = len shr 7
      encoded.add byte(len)
      encoded.add payload
      encoded

    # a message whose non-repeated `data` field is written again and again:
    # `dataFields + 3` fields inside the message
    proc rpc(seqno: byte, dataFields: int): (Message, seq[byte]) =
      let msg = Message(
        fromPeer: peer.peerId, seqno: @[0'u8, 0, 0, 0, 0, 0, 0, seqno], topic: topic
      )
      var inner =
        field(1, peer.peerId.data) & field(3, msg.seqno) & field(4, topic.toBytes)
      for i in 0 ..< dataFields:
        inner.add field(2, [byte(i and 0xff)])
      (msg, field(2, inner))

    proc seen(msg: Message): bool =
      gossipSub.salt(gossipSub.msgIdProvider(msg).get()) in gossipSub.seen

    let
      (over, overBytes) = rpc(1, MaxFieldsPerMessage - 2)
      decoded = metricValue(libp2p_protobuf_messages_received, ["gossipsub.RPCMsg"])
    await gossipSub.rpcHandler(peer, overBytes)
    check:
      metricValue(libp2p_protobuf_messages_received, ["gossipsub.RPCMsg"]) == decoded
      peer.behaviourPenalty == 0.0
      not seen(over)

    let (within, withinBytes) = rpc(2, MaxFieldsPerMessage - 3)
    await gossipSub.rpcHandler(peer, withinBytes)
    check:
      metricValue(libp2p_protobuf_messages_received, ["gossipsub.RPCMsg"]) == decoded + 1
      peer.behaviourPenalty == 0.0
      seen(within)

  asyncTest "rpcHandler - control past MaxNonMessageFieldsPerRpc drops the whole RPC without penalty":
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false

    proc idontwant(n: int): ControlMessage =
      var ids: seq[MessageId]
      for i in 0 ..< n:
        ids.add @[byte(i shr 16), byte(i shr 8), byte(i)]
      ControlMessage.withIDontWant(ids)

    # 1 control + 1 idontwant entry + ids: exactly the budget, decoded
    var rpc = RPCMsg.withControl(idontwant(MaxNonMessageFieldsPerRpc - 2))
    await gossipSub.rpcHandler(peer, rpc.encode(false))
    check:
      peer.behaviourPenalty == 0.0
      peer.iDontWants[0].len == IDontWantMaxCount

    # one field more, next to a message: nothing is handled
    peer.iDontWants[0].clear()
    let msg = Message.init(peer.peerId, "bar".toBytes, topic, Opt.some(1'u64))
    rpc = RPCMsg.withControl(idontwant(MaxNonMessageFieldsPerRpc - 1))
    rpc.messages = @[msg]
    let decoded = metricValue(libp2p_protobuf_messages_received, ["gossipsub.RPCMsg"])
    await gossipSub.rpcHandler(peer, rpc.encode(false))
    check:
      metricValue(libp2p_protobuf_messages_received, ["gossipsub.RPCMsg"]) == decoded
      peer.behaviourPenalty == 0.0
      peer.iDontWants[0].len == 0
      gossipSub.salt(gossipSub.msgIdProvider(msg).get()) notin gossipSub.seen

  test "rpc field budget includes fields across published messages":
    var message = @[0x12'u8, 0x80, 0x01] # published message with 128-byte payload
    for i in 0 ..< MaxFieldsPerMessage:
      message.add [0x12'u8, 0x00] # empty data field

    var rpc: seq[byte]
    for i in 0 ..< 1008:
      rpc.add message # 1008 * (64 nested + 1 outer) = 65520 fields
    for i in 0 ..< 16:
      rpc.add [0x20'u8, 0x00] # 16 unknown fields
    check checkRpcLimits(rpc) == rpcWithinLimits

    rpc.add [0x20'u8, 0x00]
    check checkRpcLimits(rpc) == rpcOverLimits

  asyncTest "IWANT replies split before the published-message limit":
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
    defer:
      await teardownGossipSub(gossipSub, conns)

    var sent: seq[RPCMsg]
    proc onSend(p: PubSubPeer, msg: var RPCMsg) {.gcsafe, raises: [].} =
      if msg.messages.len > 0:
        sent.add msg

    peer.observers = new(seq[PubSubObserver])
    peer.observers[].add(PubSubObserver(onSend: onSend))

    var ids: seq[MessageId]
    for i in 0 .. MaxMessagesPerRpc:
      let
        msg = Message.init(peer.peerId, @[byte(i and 0xff)], topic, Opt.some(i.uint64))
        id = gossipSub.msgIdProvider(msg).get()
      ids.add id
      gossipSub.mcache.put(id, msg)
      peer.sentIHaves[0].incl(id)

    await gossipSub.rpcHandler(
      peer, RPCMsg.withControl(ControlMessage.withIWant(ids)).encode(false)
    )
    check:
      sent.len == 2
      sent[0].messages.len == MaxMessagesPerRpc
      sent[1].messages.len == 1
      sent[0].messages[0].seqno == gossipSub.mcache.get(ids[0]).get().seqno
      sent[1].messages[0].seqno == gossipSub.mcache.get(ids[^1]).get().seqno
    for rpc in sent:
      check checkRpcLimits(rpc.encode(false)) == rpcWithinLimits

  asyncTest "rpcHandler - message already seen - valid message dropped when ID already in seenMsgs":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And signature verification disabled to focus on seen message logic
    gossipSub.verifySignature = false

    # And a message is created
    let msg = Message.init(peer.peerId, "bar".toBytes, topic, 1'u64)
    let data = RPCMsg.withMessages(msg).encode(false)

    # And the message ID is marked as already seen
    let messageId = gossipSub.msgIdProvider(msg).get
    let saltedMessageId = gossipSub.salt(messageId)
    check:
      not gossipSub.addSeen(saltedMessageId)

    # When the message is processed again
    await gossipSub.rpcHandler(peer, data)

    # Then the message should be dropped (not cached)
    check:
      gossipSub.mcache.msgs.len == 0

  asyncTest "rpcHandler - peer is punished when message contains invalid sequence number":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And signature verification disabled to avoid message being dropped
    gossipSub.verifySignature = false

    # And a message is created with invalid sequence number
    var msg = Message.init(peer.peerId, ("bar").toBytes(), topic, 1'u64)
    msg.seqno = ("1").toBytes()

    # When the GossipSub processes the message
    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(msg).encode(false))

    # Then the peer's invalidMessageDeliveries counter is incremented 
    check:
      gossipSub.getPeerTopicInfo(peer.peerId, topic).invalidMessageDeliveries == 1.0

  asyncTest "rpcHandler - peer is punished when message id generation fails":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And signature verification disabled to avoid message being dropped
    gossipSub.verifySignature = false

    # And a custom msgIdProvider is set that always returns an error
    func customMsgIdProvider(m: Message): Result[MessageId, ValidationResult] =
      err(ValidationResult.Reject)
    gossipSub.msgIdProvider = customMsgIdProvider

    # And a message is created
    var msg = Message.init(peer.peerId, ("bar").toBytes(), topic, 1'u64)

    # When the GossipSub processes the message
    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(msg).encode(false))

    # Then the peer's invalidMessageDeliveries counter is incremented
    check:
      gossipSub.getPeerTopicInfo(peer.peerId, topic).invalidMessageDeliveries == 1.0

  asyncTest "rpcHandler - peer is punished when signature verification fails":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And signature verification enabled
    gossipSub.verifySignature = true

    # And a message without signature is created
    var msg = Message.init(peer.peerId, ("bar").toBytes(), topic, 1'u64)

    # When the GossipSub processes the message
    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(msg).encode(false))

    # Then the peer's invalidMessageDeliveries counter is incremented
    check:
      gossipSub.getPeerTopicInfo(peer.peerId, topic).invalidMessageDeliveries == 1.0

  asyncTest "rpcHandler - cancelled validation slot allows retry":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false
    let peer = peers[0]
    let msg = Message.init(peer.peerId, "bar".toBytes(), topic, 1'u64)
    let msgId = gossipSub.msgIdProvider(msg).get()
    let data = RPCMsg.withMessages(msg).encode(false)
    peer.validationSlots = newAsyncSemaphore(1)
    await peer.validationSlots.acquire()
    let receiving = gossipSub.rpcHandler(peer, data)
    checkUntilTimeout:
      gossipSub.hasSeen(gossipSub.salt(msgId))
      not receiving.finished()
    await receiving.cancelAndWait()
    when compiles(peer.validationSlots.release2()):
      peer.validationSlots.release2()
    else:
      peer.validationSlots.release()
    await gossipSub.rpcHandler(peer, data)
    checkUntilTimeout:
      gossipSub.mcache.get(msgId).isSome

  asyncTest "rpcHandler - peer is punished when message validation is rejected":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And signature verification disabled to avoid message being dropped earlier
    gossipSub.verifySignature = false

    # And a custom validator that always rejects messages
    proc rejectingValidator(
        topic: string, message: Message
    ): Future[ValidationResult] {.async.} =
      return ValidationResult.Reject

    # Register the rejecting validator for the topic
    gossipSub.addValidator(topic, rejectingValidator)

    # And a message is created
    var msg = Message.init(peer.peerId, ("bar").toBytes(), topic, 1'u64)

    # When the GossipSub processes the message
    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(msg).encode(false))

    # Then the peer's invalidMessageDeliveries counter is incremented
    check:
      gossipSub.getPeerTopicInfo(peer.peerId, topic).invalidMessageDeliveries == 1.0

  asyncTest "rpcHandler - message validation ignore drops message":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      peer = peers[0]
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And signature verification disabled to avoid message being dropped
    gossipSub.verifySignature = false

    # And a custom validator that ignores messages
    proc ignoringValidator(
        topic: string, message: Message
    ): Future[ValidationResult] {.async.} =
      return ValidationResult.Ignore

    gossipSub.addValidator(topic, ignoringValidator)

    # And a message is created
    let msg = Message.init(peer.peerId, ("bar").toBytes(), topic, 1'u64)
    let msgId = gossipSub.msgIdProvider(msg).tryGet()

    # When the message is processed via rpcHandler
    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(msg).encode(false))

    # Then the message should not be cached
    check:
      gossipSub.mcache.get(msgId).isNone

    # And the peer should not be punished
    check:
      gossipSub.getPeerTopicInfo(peer.peerId, topic).invalidMessageDeliveries == 0.0

  asyncTest "rpcHandler - message validation accept and successful relay":
    # Given a GossipSub instance with one peer
    let
      (gossipSub, conns, peers) =
        setupGossipSubWithPeers(5, topic, populateGossipsub = true, populateMesh = true)
      peer = peers[0]
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And signature verification disabled to avoid message being dropped
    gossipSub.verifySignature = false

    # And a custom validator that accepts messages
    proc acceptingValidator(
        topic: string, message: Message
    ): Future[ValidationResult] {.async.} =
      return ValidationResult.Accept

    gossipSub.addValidator(topic, acceptingValidator)

    # And a message is created
    let msg = Message.init(peer.peerId, ("bar").toBytes(), topic, 1'u64)
    let msgId = gossipSub.msgIdProvider(msg).tryGet()

    # When the message is processed via rpcHandler
    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(msg).encode(false))

    # Then the message should be cached
    checkUntilTimeout:
      gossipSub.mcache.get(msgId).isSome

    # And the peer should be rewarded for delivery
    check:
      gossipSub.getPeerTopicInfo(peer.peerId, topic).firstMessageDeliveries == 1.0

  asyncTest "onTopicSubscription - subscribe removes topic from fanout and rebalances mesh":
    # Given a GossipSub instance with peers in gossipsub and fanout
    let (gossipSub, conns, peers) =
      setupGossipSubWithPeers(5, topic, populateGossipsub = true, populateFanout = true)
    defer:
      await teardownGossipSub(gossipSub, conns)

    # And the topic is in fanout with peers
    check:
      gossipSub.fanout[topic].len == peers.len
      gossipSub.mesh[topic].len == 0

    # When onTopicSubscription is called with subscribed = true
    gossipSub.onTopicSubscription(topic, true)

    check:
      # Then the topic should be removed from fanout
      topic notin gossipSub.fanout
      # And mesh should be populated with peers (rebalanced)
      gossipSub.mesh[topic].len == peers.len

  asyncTest "onTopicSubscription - unsubscribe removes topic from mesh":
    # Given a GossipSub instance with peers in mesh
    let (gossipSub, conns, peers) =
      setupGossipSubWithPeers(3, topic, populateGossipsub = true, populateMesh = true)
    defer:
      await teardownGossipSub(gossipSub, conns)

    check:
      gossipSub.mesh[topic].len == peers.len

    # When onTopicSubscription is called with subscribed = false
    gossipSub.onTopicSubscription(topic, false)

    # Then the topic should be removed from mesh
    check:
      topic notin gossipSub.mesh

  asyncTest "publish - already-seen message is not delivered to local handlers again":
    # Given a GossipSub instance delivering to itself, with a peer to publish to
    let (gossipSub, conns, _) =
      setupGossipSubWithPeers(1, topic, populateMesh = true, populateGossipsub = true)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.triggerSelf = true

    # And a msgIdProvider that maps messages to an id derived from the first byte
    func firstByteMsgIdProvider(m: Message): Result[MessageId, ValidationResult] =
      ok(MessageId(@[m.data[0]]))
    gossipSub.msgIdProvider = firstByteMsgIdProvider

    # And a local handler counting deliveries
    var delivered = 0
    proc handler(topic: string, data: seq[byte]) {.async.} =
      inc delivered

    gossipSub.subscribe(topic, handler)

    # When two messages with the same id are published, then one with a new id
    discard await gossipSub.publish(topic, @[1'u8, 1])
    discard await gossipSub.publish(topic, @[1'u8, 2])

    # Then the duplicate is dropped before reaching the local handler
    check:
      delivered == 1

    discard await gossipSub.publish(topic, @[2'u8])

    # And a message with a different id is still delivered
    check:
      delivered == 2
