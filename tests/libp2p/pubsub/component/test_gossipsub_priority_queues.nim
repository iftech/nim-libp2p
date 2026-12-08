# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos, std/sequtils, stew/byteutils
import
  ../../../../libp2p/protocols/pubsub/
    [gossipsub, pubsubpeer, peertable, rpc/message, rpc/messages, rpc/protobuf]
import ../../../tools/[lifecycle, stall_stream, topology, unittest]
import ../utils

proc message(n: byte): seq[byte] =
  @[n, n, n]

proc messageSize(node: GossipSub, topic: string, data: seq[byte]): int =
  ## Encoded size of the RPC that `node.publish` sends for `data`.
  var msg =
    Message.init(node.localPeerInfo.peerId, data, topic, Opt.some(node.msgSeqno))
  if node.sign:
    msg.signMessage(node.localPeerInfo.privateKey).expect("sign message")
  RPCMsg.withMessages(msg).encodedSize()

suite "GossipSub Component - Priority Queues":
  const topic = "foobar"

  teardown:
    checkTrackers()

  asyncTest "High-priority queue overflow disconnects the peer":
    let nodes = generateNodes(2, gossip = true).toGossipSub()
    # Small cap so two pending high messages fill the high-priority queue.
    nodes[0].parameters.maxHighPriorityQueueLen = 2

    startAndDeferStop(nodes)
    await connectStar(nodes)
    subscribeAllNodes(nodes, topic, voidTopicHandler)
    waitSubscribeStar(nodes, topic)

    let peerId = nodes[1].switch.peerInfo.peerId
    let peer = nodes[0].getPeerByPeerId(topic, peerId)
    let mock = peer.stallSendStream()
    defer:
      await mock.close()
    let penaltyBefore = peer.slowPeerPenalty

    let msg = message(1)
    # Two pending high messages fill the high-priority queue to its cap.
    var msg1 = msg
    let f1 = peer.sendEncoded(move(msg1), MessagePriority.High)
    var msg2 = msg
    let f2 = peer.sendEncoded(move(msg2), MessagePriority.High)
    check:
      f1.finished
      f2.finished
    # The third high message finds the queue full and disconnects the peer.
    var msg3 = msg
    await peer.sendEncoded(move(msg3), MessagePriority.High)

    # Only the first two high messages were written; the third disconnected instead.
    check:
      mock.writes.len == 2
      peer.slowPeerPenalty == penaltyBefore
    checkUntilTimeout:
      not nodes[0].switch.isConnected(peerId)
      not nodes[0].gossipsub.hasPeerId(topic, peerId)
      not nodes[0].mesh.hasPeerId(topic, peerId)

  asyncTest "Medium-priority queue overflow drops the message but keeps the peer":
    let nodes = generateNodes(2, gossip = true).toGossipSub()
    nodes[0].parameters.maxMediumPriorityQueueLen = 2

    startAndDeferStop(nodes)
    await connectStar(nodes)
    subscribeAllNodes(nodes, topic, voidTopicHandler)
    waitSubscribeStar(nodes, topic)

    let peerId = nodes[1].switch.peerInfo.peerId
    checkUntilTimeout:
      nodes[0].mesh.hasPeerId(topic, peerId)

    let peer = nodes[0].getPeerByPeerId(topic, peerId)
    let mock = peer.stallSendStream()
    defer:
      await mock.close()
    let penaltyBefore = peer.slowPeerPenalty

    # A pending high message keeps the high-priority queue non-empty, so the
    # medium messages are queued rather than sent at once.
    check peer.sendEncoded(message(9), MessagePriority.High).finished

    # maxMedium = 2: the first two are queued, the third overflows and is dropped.
    for i in 0 ..< 3:
      check peer.sendEncoded(message(byte(i)), MessagePriority.Medium).finished

    check:
      # Only the high message was written; the medium messages were queued or dropped.
      mock.writes.len == 1
      peer.slowPeerPenalty == penaltyBefore + 1.0 # one message dropped
      peer.connected
      nodes[0].switch.isConnected(peerId)
      nodes[0].mesh.hasPeerId(topic, peerId)

  asyncTest "Low-priority queue overflow drops the message but keeps the peer":
    let nodes = generateNodes(2, gossip = true).toGossipSub()
    nodes[0].parameters.maxLowPriorityQueueLen = 2

    startAndDeferStop(nodes)
    await connectStar(nodes)
    subscribeAllNodes(nodes, topic, voidTopicHandler)
    waitSubscribeStar(nodes, topic)

    let peerId = nodes[1].switch.peerInfo.peerId
    checkUntilTimeout:
      nodes[0].mesh.hasPeerId(topic, peerId)

    let peer = nodes[0].getPeerByPeerId(topic, peerId)
    let mock = peer.stallSendStream()
    defer:
      await mock.close()
    let penaltyBefore = peer.slowPeerPenalty

    # A pending high message keeps the high-priority queue non-empty, so the
    # low messages are queued rather than sent at once.
    check peer.sendEncoded(message(9), MessagePriority.High).finished

    # maxLow = 2: the first two are queued, the third overflows and is dropped.
    for i in 0 ..< 3:
      check peer.sendEncoded(message(byte(i)), MessagePriority.Low).finished

    check:
      # Only the high message was written; the low messages were queued or dropped.
      mock.writes.len == 1
      peer.slowPeerPenalty == penaltyBefore + 1.0 # one message dropped
      peer.connected
      nodes[0].switch.isConnected(peerId)
      nodes[0].mesh.hasPeerId(topic, peerId)

  asyncTest "Messages are sent in priority order: high, then medium, then low":
    let nodes = generateNodes(2, gossip = true).toGossipSub()
    # Caps high enough that nothing overflows, only ordering is tested.
    nodes[0].parameters.maxMediumPriorityQueueLen = 4
    nodes[0].parameters.maxLowPriorityQueueLen = 4

    startAndDeferStop(nodes)
    await connectStar(nodes)
    subscribeAllNodes(nodes, topic, voidTopicHandler)
    waitSubscribeStar(nodes, topic)

    let peerId = nodes[1].switch.peerInfo.peerId
    checkUntilTimeout:
      nodes[0].mesh.hasPeerId(topic, peerId)

    let peer = nodes[0].getPeerByPeerId(topic, peerId)
    let mock = peer.stallSendStream(stallCount = 1)
    defer:
      await mock.close()

    let highMsgs = @[message(0), message(1)]
    let mediumMsgs = @[message(10), message(11)]
    let lowMsgs = @[message(20), message(21)]

    # A pending high message keeps the high-priority queue non-empty, so the
    # medium and low messages are queued rather than sent at once.
    var highMsg0 = highMsgs[0]
    check peer.sendEncoded(move(highMsg0), MessagePriority.High).finished

    check mock.writes == @[highMsgs[0]]

    # Interleave the sends so the order proves priority precedence, not send order.
    var
      mediumMsg0 = mediumMsgs[0]
      lowMsg0 = lowMsgs[0]
      mediumMsg1 = mediumMsgs[1]
      lowMsg1 = lowMsgs[1]
    check:
      peer.sendEncoded(move(mediumMsg0), MessagePriority.Medium).finished
      peer.sendEncoded(move(lowMsg0), MessagePriority.Low).finished
      peer.sendEncoded(move(mediumMsg1), MessagePriority.Medium).finished
      peer.sendEncoded(move(lowMsg1), MessagePriority.Low).finished

    # A further high message is written ahead of the queued medium and low messages.
    var highMsg1 = highMsgs[1]
    check peer.sendEncoded(move(highMsg1), MessagePriority.High).finished

    check mock.writes == highMsgs

    # Releasing the high message lets the queues drain: all medium, then all low.
    mock.releasePendingWrites()

    checkUntilTimeout:
      mock.writes == highMsgs & mediumMsgs & lowMsgs

  asyncTest "A copy from the peer cancels the relay still queued for it":
    # Anonymous, so the cancel cannot lean on the `fromPeer` exclusion.
    let nodes = generateNodes(
        3, gossip = true, sign = false, verifySignature = false, anonymize = true
      )
      .toGossipSub()
    nodes[0].parameters.maxLowPriorityQueueLen = 4

    startAndDeferStop(nodes)
    await connectStar(nodes)
    subscribeAllNodes(nodes, topic, voidTopicHandler)
    waitSubscribeStar(nodes, topic)

    let peerId = nodes[2].switch.peerInfo.peerId
    checkUntilTimeout:
      nodes[0].mesh.hasPeerId(topic, peerId)
      nodes[2].mesh.hasPeerId(topic, nodes[0].switch.peerInfo.peerId)

    let peer = nodes[0].getPeerByPeerId(topic, peerId)
    let mock = peer.stallSendStream(stallCount = 1)
    defer:
      await mock.close()

    # A pending high message keeps the queue non-empty, so the relay is queued.
    check peer.sendEncoded(message(9), MessagePriority.High).finished

    let msgData = "relay me once".toBytes()
    var copiesAtNode0 = 0
    nodes[0].addOnRecvObserver(
      proc(p: PubSubPeer, msgs: var RPCMsg) {.gcsafe, raises: [].} =
        for m in msgs.messages:
          if m.data == msgData:
            copiesAtNode0.inc()
    )

    tryPublish await nodes[1].publish(topic, msgData), 2

    # Node 1 publishes to both peers, so node 2 sends its copy on to node 0.
    checkUntilTimeout:
      copiesAtNode0 == 2

    # Queued behind the relay, so its write proves the queue drained past it.
    let sentinel = message(7)
    check peer.sendEncoded(sentinel, MessagePriority.Low).finished

    mock.releasePendingWrites()

    checkUntilTimeout:
      sentinel in mock.writes
    check not mock.writes.carries(msgData)

  asyncTest "Persistently slow peer is penalized and pruned":
    let nodes =
      generateNodes(2, gossip = true, decayInterval = 20.milliseconds).toGossipSub()
    # Aggressive slow-peer scoring so any penalty drives the score negative.
    for node in nodes:
      node.parameters.slowPeerPenaltyWeight = -10.0
      node.parameters.slowPeerPenaltyThreshold = 0.0
      node.parameters.slowPeerPenaltyDecay = 0.9
    # Small cap so the medium queue overflows quickly.
    nodes[0].parameters.maxMediumPriorityQueueLen = 2

    startAndDeferStop(nodes)
    await connectStar(nodes)
    subscribeAllNodes(nodes, topic, voidTopicHandler)
    waitSubscribeStar(nodes, topic)

    let peerId = nodes[1].switch.peerInfo.peerId
    # The peer must be in the mesh first, so the later prune is a real removal.
    checkUntilTimeout:
      nodes[0].mesh.hasPeerId(topic, peerId)

    let peer = nodes[0].getPeerByPeerId(topic, peerId)
    let mock = peer.stallSendStream()
    defer:
      await mock.close()

    # A pending high message keeps the high-priority queue non-empty,
    # so the medium messages are queued rather than sent at once.
    check peer.sendEncoded(message(9), MessagePriority.High).finished

    # the first two are queued, the next three are dropped
    for i in 0 ..< 5:
      check peer.sendEncoded(message(byte(i)), MessagePriority.Medium).finished
    check peer.slowPeerPenalty == 3.0

    # The penalty makes the peer's score negative, so it is pruned from the mesh.
    checkUntilTimeout:
      nodes[0].getPeerScore(peerId) < 0.0
      not nodes[0].mesh.hasPeerId(topic, peerId)

  asyncTest "Transiently slow peer recovers and is not pruned":
    let nodes =
      generateNodes(2, gossip = true, decayInterval = 20.milliseconds).toGossipSub()
    for node in nodes:
      node.parameters.slowPeerPenaltyWeight = -10.0
      # Threshold above the transient penalty, so it never affects the score.
      node.parameters.slowPeerPenaltyThreshold = 2.0
      node.parameters.slowPeerPenaltyDecay = 0.5
    nodes[0].parameters.maxMediumPriorityQueueLen = 2

    startAndDeferStop(nodes)
    await connectStar(nodes)
    subscribeAllNodes(nodes, topic, voidTopicHandler)
    waitSubscribeStar(nodes, topic)

    let peerId = nodes[1].switch.peerInfo.peerId

    let peer = nodes[0].getPeerByPeerId(topic, peerId)
    let mock = peer.stallSendStream()
    defer:
      await mock.close()

    # A pending high message keeps the high-priority queue non-empty,
    # so the medium messages are queued rather than sent at once.
    check peer.sendEncoded(message(9), MessagePriority.High).finished

    # the first two are queued, the third is dropped
    for i in 0 ..< 3:
      check peer.sendEncoded(message(byte(i)), MessagePriority.Medium).finished
    check peer.slowPeerPenalty == 1.0

    # The penalty stays below the threshold, so it never affects the score, and
    # decay returns it to zero over heartbeats. The peer is never pruned.
    checkUntilTimeout:
      peer.slowPeerPenalty == 0.0
    check nodes[0].mesh.hasPeerId(topic, peerId)

  asyncTest "Slow-peer penalty with zero weight never prunes the peer":
    let nodes =
      generateNodes(2, gossip = true, decayInterval = 20.milliseconds).toGossipSub()
    # Same as the pruning test, but with zero weight the penalty never affects
    # the score.
    for node in nodes:
      node.parameters.slowPeerPenaltyWeight = 0.0
      node.parameters.slowPeerPenaltyThreshold = 0.0
      node.parameters.slowPeerPenaltyDecay = 0.9
    nodes[0].parameters.maxMediumPriorityQueueLen = 2

    startAndDeferStop(nodes)
    await connectStar(nodes)
    subscribeAllNodes(nodes, topic, voidTopicHandler)
    waitSubscribeStar(nodes, topic)

    let peerId = nodes[1].switch.peerInfo.peerId
    checkUntilTimeout:
      nodes[0].mesh.hasPeerId(topic, peerId)

    let peer = nodes[0].getPeerByPeerId(topic, peerId)
    let mock = peer.stallSendStream()
    defer:
      await mock.close()

    # A pending high message keeps the high-priority queue non-empty,
    # so the medium messages are queued rather than sent at once.
    check peer.sendEncoded(message(9), MessagePriority.High).finished

    # the first two are queued, the next three are dropped
    for i in 0 ..< 5:
      check peer.sendEncoded(message(byte(i)), MessagePriority.Medium).finished
    check peer.slowPeerPenalty == 3.0

    # Recompute the score over several scoring heartbeats, then run a mesh
    # heartbeat that would prune a low-scoring peer.
    await nodes[0].waitForScoringHeartbeatByEvent(3)
    await nodes[0].waitForNextHeartbeat()

    check:
      # The penalty stays above the threshold, but with zero weight it never
      # affects the score, so the score stays non-negative and the peer is not
      # pruned.
      peer.slowPeerPenalty > nodes[0].parameters.slowPeerPenaltyThreshold
      nodes[0].getPeerScore(peerId) >= 0.0
      nodes[0].mesh.hasPeerId(topic, peerId)

  asyncTest "Mixed-size messages cross real streams with finite byte budgets":
    let nodes = generateNodes(2, gossip = true).toGossipSub()
    for node in nodes:
      node.parameters.maxOutboundQueueBytes = 128 * 1024
    startAndDeferStop(nodes)
    await connectStar(nodes)

    var received: seq[seq[byte]]
    proc handler(topic: string, data: seq[byte]) {.async.} =
      received.add(data)

    nodes[0].subscribe(topic, voidTopicHandler)
    nodes[1].subscribe(topic, handler)
    waitSubscribeStar(nodes, topic)
    let peerId = nodes[1].switch.peerInfo.peerId
    checkUntilTimeout:
      nodes[0].mesh.hasPeerId(topic, peerId)

    var messages: seq[seq[byte]]
    for size in [1, 1024, 65536, 17, 8192]:
      var data = newSeq[byte](size)
      data[0] = byte(messages.len)
      messages.add(data)
      check (await nodes[0].publish(topic, data)) == 1
    checkUntilTimeout:
      received == messages
    let peer = nodes[0].getPeerByPeerId(topic, peerId)
    checkUntilTimeout:
      peer.queuedBytes(MessagePriority.High) == 0
      peer.queuedBytes(MessagePriority.Medium) == 0
      peer.queuedBytes(MessagePriority.Low) == 0
    check peer.slowPeerPenalty == 0.0

  asyncTest "Configured byte limits preserve overflow behavior on connected peers":
    proc checkPriority(priority: MessagePriority) {.async.} =
      let nodes = generateNodes(2, gossip = true).toGossipSub()
      startAndDeferStop(nodes)
      await connectStar(nodes)
      subscribeAllNodes(nodes, topic, voidTopicHandler)
      waitSubscribeStar(nodes, topic)
      let peerId = nodes[1].switch.peerInfo.peerId
      checkUntilTimeout:
        nodes[0].mesh.hasPeerId(topic, peerId)

      # Apply tiny budgets after subscription/control traffic has settled.
      nodes[0].parameters.maxOutboundQueueBytes =
        if priority == MessagePriority.High: 6 else: 9
      let peer = nodes[0].getOrCreatePeer(peerId, @[GossipSubCodec_12])
      check peer.maxOutboundQueueBytes ==
        (if priority == MessagePriority.High: 6 else: 9)
      let mock = peer.stallSendStream()
      defer:
        await mock.close()
      if priority != MessagePriority.High:
        await peer.sendEncoded(message(9), MessagePriority.High)
      await peer.sendEncoded(message(1), priority)
      await peer.sendEncoded(message(2), priority)
      check peer.queuedBytes(priority) == 6
      await peer.sendEncoded(message(3), priority)
      if priority == MessagePriority.High:
        checkUntilTimeout:
          not nodes[0].switch.isConnected(peerId)
        check peer.slowPeerPenalty == 0.0
      else:
        check:
          peer.slowPeerPenalty == 1.0
          peer.queuedBytes(priority) == 6
          nodes[0].switch.isConnected(peerId)
          mock.writes.len == 1
      await peer.stopTasks()
      for p in MessagePriority:
        check peer.queuedBytes(p) == 0

    for priority in [MessagePriority.High, MessagePriority.Medium, MessagePriority.Low]:
      await checkPriority(priority)

  asyncTest "Publishing through GossipSub over a byte budget drops the excess and keeps the peer connected":
    let nodes = generateNodes(2, gossip = true).toGossipSub()
    let messages = toSeq(1 .. 5).mapIt(message(byte(it)))
    # every message has the same length, so every publish encodes to the same size
    let size = nodes[0].messageSize(topic, messages[0])
    nodes[0].parameters.maxOutboundQueueBytes = 3 * size

    startAndDeferStop(nodes)
    await connectStar(nodes)
    subscribeAllNodes(nodes, topic, voidTopicHandler)
    waitSubscribeStar(nodes, topic)

    let peerId = nodes[1].switch.peerInfo.peerId
    await nodes[0].waitForNextHeartbeat()
    check nodes[0].mesh.hasPeerId(topic, peerId)
    let peer = nodes[0].getPeerByPeerId(topic, peerId)
    # wait for the subscription and GRAFT writes to end, so the first publish finds nothing retained
    checkUntilTimeout:
      peer.queuedBytes() == 0

    let mock = peer.stallSendStream()
    defer:
      await mock.close()

    # publish counts nodes[1] whether its copy is kept or dropped
    for data in messages:
      check (await nodes[0].publish(topic, data)) == 1

    check:
      # the first publish found nothing retained, so it was written at once and charged to High
      peer.queuedBytes(MessagePriority.High) == size
      # the next two wait behind its pending write
      peer.queuedBytes(MessagePriority.Medium) == 2 * size
      # the last two do not fit the budget, and each drop adds a penalty
      peer.slowPeerPenalty == 2.0
      # a dropped publish does not disconnect the peer
      nodes[0].switch.isConnected(peerId)

  asyncTest "Subscribing through GossipSub over a byte budget evicts the oldest queued publish":
    const otherTopic = "othertopic"
    let nodes = generateNodes(2, gossip = true).toGossipSub()
    let messages = toSeq(1 .. 3).mapIt(("message " & $it).toBytes())
    # every message has the same length, so every publish encodes to the same size
    let size = nodes[0].messageSize(topic, messages[0])
    nodes[0].parameters.maxOutboundQueueBytes = 3 * size

    startAndDeferStop(nodes)
    await connectStar(nodes)
    subscribeAllNodes(nodes, topic, voidTopicHandler)
    waitSubscribeStar(nodes, topic)

    let peerId = nodes[1].switch.peerInfo.peerId
    await nodes[0].waitForNextHeartbeat()
    check nodes[0].mesh.hasPeerId(topic, peerId)
    let peer = nodes[0].getPeerByPeerId(topic, peerId)
    # wait for the subscription and GRAFT writes to end, so the first publish finds nothing retained
    checkUntilTimeout:
      peer.queuedBytes() == 0

    let mock = peer.stallSendStream(stallCount = 1)
    defer:
      await mock.close()

    # the first publish is written at once, and the next two wait behind its pending write and fill the budget
    for data in messages:
      discard await nodes[0].publish(topic, data)

    nodes[0].subscribe(otherTopic, voidTopicHandler)

    check:
      # the subscription is sent at High, so it is written at once
      mock.writes.carries(otherTopic.toBytes())
      # the subscription made room by evicting the oldest queued publish
      peer.queuedBytes(MessagePriority.Medium) == size
      # an eviction adds no penalty
      peer.slowPeerPenalty == 0.0
      # the subscription found room, so the peer stays connected
      nodes[0].switch.isConnected(peerId)

    # the queue drains past the evicted publish
    mock.releasePendingWrites()
    await mock.waitForWrite(messages[2])
    check not mock.writes.carries(messages[1])

  asyncTest "Publishing through GossipSub over a byte budget evicts the oldest queued relay":
    let nodes = generateNodes(3, gossip = true).toGossipSub()
    let messages = toSeq(1 .. 4).mapIt(("message " & $it).toBytes())
    # every node has an Ed25519 key and every message has the same length,
    # so the relays of nodes[0]'s messages and nodes[1]'s publish encode to the same size
    let size = nodes[1].messageSize(topic, messages[0])
    nodes[1].parameters.maxOutboundQueueBytes = 3 * size

    let received = newAsyncQueue[seq[byte]]()
    proc handler(topic: string, data: seq[byte]) {.async.} =
      await received.put(data)

    startAndDeferStop(nodes)
    await connectChain(nodes)
    nodes[0].subscribe(topic, voidTopicHandler)
    nodes[1].subscribe(topic, handler)
    nodes[2].subscribe(topic, voidTopicHandler)
    waitSubscribeChain(nodes, topic)

    let peerId = nodes[2].switch.peerInfo.peerId
    await nodes[1].waitForNextHeartbeat()
    check nodes[1].mesh.hasPeerId(topic, peerId)
    let peer = nodes[1].getPeerByPeerId(topic, peerId)
    # wait for the subscription and GRAFT writes to end, so the first relay finds nothing retained
    checkUntilTimeout:
      peer.queuedBytes() == 0

    # only the first write stalls, so the queue drains at once after the release
    let mock = peer.stallSendStream(stallCount = 1)
    defer:
      await mock.close()

    # nodes[1] relays the first three messages to nodes[2]
    for data in messages[0 .. 2]:
      discard await nodes[0].publish(topic, data)
    # wait for nodes[1]'s handler, which runs only after nodes[1] queues the relay
    for data in messages[0 .. 2]:
      check (await received.popFirst()) == data
    # the first relay is written at once, and the next two wait behind its pending write and fill the budget
    check peer.queuedBytes(MessagePriority.Low) == 2 * size

    discard await nodes[1].publish(topic, messages[3])

    check:
      # nodes[1]'s own publish is sent at Medium, so it made room by evicting the oldest queued relay
      peer.queuedBytes(MessagePriority.Low) == size
      # the publish waits behind the first relay's pending write
      peer.queuedBytes(MessagePriority.Medium) == size
      # an eviction adds no penalty
      peer.slowPeerPenalty == 0.0

    # the queue drains past the evicted relay
    mock.releasePendingWrites()
    await mock.waitForWrite(messages[2])
    check not mock.writes.carries(messages[1])
