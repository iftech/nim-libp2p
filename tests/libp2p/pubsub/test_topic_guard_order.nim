# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

# A message on a topic we do not subscribe to is dropped without penalty. The
# drop must come before the message id is computed: msgIdProvider may decode
# the whole data (eth2 snappy-decodes up to 10 MiB), and the dropped message
# never reaches the seen cache, so it can be resent at will.

import chronos, results, stew/byteutils
import
  ../../../libp2p/protocols/pubsub/[
    floodsub, gossipsub, pubsubpeer, rpc/message, rpc/messages, rpc/protobuf, timedcache
  ]
import ../../tools/[crypto, unittest]
import utils

var msgIdCalls = 0

func countingMsgIdProvider(m: Message): Result[MessageId, ValidationResult] =
  {.cast(noSideEffect).}:
    inc msgIdCalls
  ok(@[byte(m.data.len and 0xff)] & m.topic.toBytes())

func failingMsgIdProvider(m: Message): Result[MessageId, ValidationResult] =
  {.cast(noSideEffect).}:
    inc msgIdCalls
  err(ValidationResult.Reject)

proc anonMsg(topic: string, data = "bar"): Message =
  # eth2 / StrictNoSign shape: no from, no seqno, no signature
  Message(topic: topic, data: data.toBytes())

suite "GossipSub topic guard before message id":
  const
    topic = "foobar"
    other = "other"

  setup:
    msgIdCalls = 0

  teardown:
    checkTrackers()

  asyncTest "unsubscribed topic: message id not computed, no penalty":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false
    gossipSub.msgIdProvider = countingMsgIdProvider
    let peer = peers[0]

    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(anonMsg(other)).encode(false))

    check:
      msgIdCalls == 0
      gossipSub.seen.len == 0
      gossipSub.mcache.msgs.len == 0
      gossipSub.getPeerTopicInfo(peer.peerId, other).invalidMessageDeliveries == 0.0

  asyncTest "unsubscribed topic, id would fail: not computed, no penalty":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false
    gossipSub.msgIdProvider = failingMsgIdProvider
    let peer = peers[0]

    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(anonMsg(other)).encode(false))

    check:
      msgIdCalls == 0
      gossipSub.getPeerTopicInfo(peer.peerId, other).invalidMessageDeliveries == 0.0
      gossipSub.getPeerTopicInfo(peer.peerId, topic).invalidMessageDeliveries == 0.0

  asyncTest "empty topic: rejected when decoding, as before":
    # an empty topic is not encoded, and the required field is then missing
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false
    gossipSub.msgIdProvider = countingMsgIdProvider

    expect PeerMessageDecodeError:
      await gossipSub.rpcHandler(
        peers[0], RPCMsg.withMessages(anonMsg("")).encode(false)
      )

    check:
      msgIdCalls == 0
      gossipSub.seen.len == 0

  asyncTest "subscribed topic: message id computed once and message seen":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false
    gossipSub.msgIdProvider = countingMsgIdProvider
    let msg = anonMsg(topic)

    await gossipSub.rpcHandler(peers[0], RPCMsg.withMessages(msg).encode(false))

    check:
      msgIdCalls == 1
      gossipSub.salt(countingMsgIdProvider(msg).get()) in gossipSub.seen

  asyncTest "subscribed topic, id fails: peer still punished":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false
    gossipSub.msgIdProvider = failingMsgIdProvider
    let peer = peers[0]

    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(anonMsg(topic)).encode(false))

    check:
      msgIdCalls == 1
      gossipSub.seen.len == 0
      gossipSub.getPeerTopicInfo(peer.peerId, topic).invalidMessageDeliveries == 1.0

  asyncTest "mixed RPC: ids computed only for subscribed topics":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false
    gossipSub.msgIdProvider = countingMsgIdProvider
    let msgs = @[
      anonMsg(other & "1"),
      anonMsg(topic, "a"),
      anonMsg(other & "2"),
      anonMsg(topic, "bb"),
      anonMsg(other & "3"),
    ]

    await gossipSub.rpcHandler(peers[0], RPCMsg.withMessages(msgs).encode(false))

    check:
      msgIdCalls == 2
      gossipSub.seen.len == 2

suite "FloodSub topic guard before message id":
  const
    topic = "foobar"
    other = "other"

  setup:
    msgIdCalls = 0

  proc floodSubWithPeer(): (FloodSub, PubSubPeer) =
    let node = generateNodes(1, msgIdProvider = countingMsgIdProvider).toFloodSub()[0]
    node.verifySignature = false
    node.subscribe(topic, voidTopicHandler)
    let peerId = PeerId.random()
    proc getStream(): Future[Stream] {.
        async: (raises: [CancelledError, GetStreamDialError])
    .} =
      raise (ref GetStreamDialError)(msg: "unused")

    let peer = PubSubPeer.new(
      peerId, getStream, nil, FloodSubCodec, 1024 * 1024, voidPeerHandler
    )
    node.peers[peerId] = peer
    (node, peer)

  asyncTest "unsubscribed topic: message id not computed":
    let (node, peer) = floodSubWithPeer()

    await node.rpcHandler(peer, RPCMsg.withMessages(anonMsg(other)).encode(false))

    check:
      msgIdCalls == 0
      node.seen.len == 0

  asyncTest "subscribed topic: message id computed once and message seen":
    let (node, peer) = floodSubWithPeer()
    let msg = anonMsg(topic)

    await node.rpcHandler(peer, RPCMsg.withMessages(msg).encode(false))

    check:
      msgIdCalls == 1
      node.salt(countingMsgIdProvider(msg).get()) in node.seen
