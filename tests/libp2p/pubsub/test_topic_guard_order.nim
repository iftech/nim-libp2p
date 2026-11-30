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

const
  topic = "foobar"
  other = "other"

type MsgIdCounter = ref object
  calls: int

func testMsgId(m: Message): MessageId =
  @[byte(m.data.len and 0xff)] & m.topic.toBytes()

proc provider(counter: MsgIdCounter, fail = false): MsgIdProvider =
  result = proc(
      m: Message
  ): Result[MessageId, ValidationResult] {.noSideEffect, raises: [], gcsafe.} =
    {.cast(noSideEffect).}:
      inc counter.calls
    if fail:
      err(ValidationResult.Reject)
    else:
      ok(testMsgId(m))

proc anonMsg(topic: string, data = "bar"): Message =
  # eth2 / StrictNoSign shape: no from, no seqno, no signature
  Message(topic: topic, data: data.toBytes())

suite "GossipSub topic guard before message id":
  teardown:
    checkTrackers()

  asyncTest "unsubscribed topic: message id not computed, no penalty":
    let counter = MsgIdCounter()
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false
    gossipSub.msgIdProvider = counter.provider()
    let peer = peers[0]

    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(anonMsg(other)).encode(false))

    check:
      counter.calls == 0
      gossipSub.seen.len == 0
      gossipSub.mcache.msgs.len == 0
      gossipSub.getPeerTopicInfo(peer.peerId, other).invalidMessageDeliveries == 0.0

  asyncTest "unsubscribed topic, id would fail: not computed, no penalty":
    let counter = MsgIdCounter()
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false
    gossipSub.msgIdProvider = counter.provider(fail = true)
    let peer = peers[0]

    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(anonMsg(other)).encode(false))

    check:
      counter.calls == 0
      gossipSub.getPeerTopicInfo(peer.peerId, other).invalidMessageDeliveries == 0.0
      gossipSub.getPeerTopicInfo(peer.peerId, topic).invalidMessageDeliveries == 0.0

  asyncTest "empty topic: rejected when decoding, as before":
    let counter = MsgIdCounter()
    # an empty topic is not encoded, and the required field is then missing
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false
    gossipSub.msgIdProvider = counter.provider()

    expect PeerMessageDecodeError:
      await gossipSub.rpcHandler(
        peers[0], RPCMsg.withMessages(anonMsg("")).encode(false)
      )

    check:
      counter.calls == 0
      gossipSub.seen.len == 0

  asyncTest "subscribed topic: message id computed once and message seen":
    let counter = MsgIdCounter()
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false
    gossipSub.msgIdProvider = counter.provider()
    let msg = anonMsg(topic)

    await gossipSub.rpcHandler(peers[0], RPCMsg.withMessages(msg).encode(false))

    check:
      counter.calls == 1
      gossipSub.salt(testMsgId(msg)) in gossipSub.seen

  asyncTest "subscribed topic, id fails: peer still punished":
    let counter = MsgIdCounter()
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false
    gossipSub.msgIdProvider = counter.provider(fail = true)
    let peer = peers[0]

    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(anonMsg(topic)).encode(false))

    check:
      counter.calls == 1
      gossipSub.seen.len == 0
      gossipSub.getPeerTopicInfo(peer.peerId, topic).invalidMessageDeliveries == 1.0

  asyncTest "mixed RPC: ids computed only for subscribed topics":
    let counter = MsgIdCounter()
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false
    gossipSub.msgIdProvider = counter.provider()
    let msgs = @[
      anonMsg(other & "1"),
      anonMsg(topic, "a"),
      anonMsg(other & "2"),
      anonMsg(topic, "bb"),
      anonMsg(other & "3"),
    ]

    await gossipSub.rpcHandler(peers[0], RPCMsg.withMessages(msgs).encode(false))

    check:
      counter.calls == 2
      gossipSub.seen.len == 2

suite "FloodSub topic guard before message id":
  proc floodSubWithPeer(counter: MsgIdCounter): (FloodSub, PubSubPeer) =
    let node = generateNodes(1, msgIdProvider = counter.provider()).toFloodSub()[0]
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
    let counter = MsgIdCounter()
    let (node, peer) = floodSubWithPeer(counter)

    await node.rpcHandler(peer, RPCMsg.withMessages(anonMsg(other)).encode(false))

    check:
      counter.calls == 0
      node.seen.len == 0

  asyncTest "subscribed topic: message id computed once and message seen":
    let counter = MsgIdCounter()
    let (node, peer) = floodSubWithPeer(counter)
    let msg = anonMsg(topic)

    await node.rpcHandler(peer, RPCMsg.withMessages(msg).encode(false))

    check:
      counter.calls == 1
      node.salt(testMsgId(msg)) in node.seen
