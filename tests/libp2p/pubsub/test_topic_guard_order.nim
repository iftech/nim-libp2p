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
import ../../tools/[crypto, metrics_utils, unittest]
import utils

const
  topic = "foobar"
  other = "other"

type MsgIdCounter = ref object
  calls: int

func testMsgId(m: Message): MessageId =
  @[byte(m.data.len and 0xff)] & m.topic.toBytes()

proc provider(counter: MsgIdCounter, fail = false): MsgIdProvider =
  return proc(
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

    let dropped =
      metricValue(libp2p_gossipsub_received_messages_dropped, ["unsubscribed"])
    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(anonMsg(other)).encode(false))

    check:
      metricValue(libp2p_gossipsub_received_messages_dropped, ["unsubscribed"]) ==
        dropped + 1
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

    let dropped =
      metricValue(libp2p_gossipsub_received_messages_dropped, ["message_id"])
    await gossipSub.rpcHandler(peer, RPCMsg.withMessages(anonMsg(topic)).encode(false))

    check:
      metricValue(libp2p_gossipsub_received_messages_dropped, ["message_id"]) ==
        dropped + 1
      counter.calls == 1
      gossipSub.seen.len == 0
      gossipSub.getPeerTopicInfo(peer.peerId, topic).invalidMessageDeliveries == 1.0

  asyncTest "invalid signature and sequence number are counted separately":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false
    gossipSub.msgIdProvider = MsgIdCounter().provider()
    let
      signature = metricValue(libp2p_gossipsub_received_messages_dropped, ["signature"])
      sequence =
        metricValue(libp2p_gossipsub_received_messages_dropped, ["sequence_number"])
    var badSignature = anonMsg(topic)
    badSignature.signature = @[1.byte]
    var badSequence = anonMsg(topic)
    badSequence.seqno = @[1.byte]

    await gossipSub.rpcHandler(
      peers[0], RPCMsg.withMessages(badSignature).encode(false)
    )
    await gossipSub.rpcHandler(peers[0], RPCMsg.withMessages(badSequence).encode(false))

    check:
      metricValue(libp2p_gossipsub_received_messages_dropped, ["signature"]) ==
        signature + 1
      metricValue(libp2p_gossipsub_received_messages_dropped, ["sequence_number"]) ==
        sequence + 1

  asyncTest "duplicates are counted per message":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.verifySignature = false
    gossipSub.msgIdProvider = MsgIdCounter().provider()
    let
      msg = anonMsg(topic)
      dropped = metricValue(libp2p_gossipsub_received_messages_dropped, ["duplicate"])
    await gossipSub.rpcHandler(peers[0], RPCMsg.withMessages(msg).encode(false))
    await gossipSub.rpcHandler(peers[0], RPCMsg.withMessages(@[msg, msg]).encode(false))
    check:
      metricValue(libp2p_gossipsub_received_messages_dropped, ["duplicate"]) ==
        dropped + 2

  asyncTest "validation outcomes use their own drop reasons":
    for outcome in [ValidationResult.Reject, ValidationResult.Ignore]:
      let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, topic)
      gossipSub.verifySignature = false
      gossipSub.msgIdProvider = MsgIdCounter().provider()
      let selectedOutcome = outcome
      proc validator(topic: string, msg: Message): Future[ValidationResult] {.async.} =
        return selectedOutcome

      gossipSub.addValidator(topic, validator)
      let
        reason =
          if outcome == ValidationResult.Reject:
            "validation_reject"
          else:
            "validation_ignore"
        dropped = metricValue(libp2p_gossipsub_received_messages_dropped, [reason])
        sequence =
          metricValue(libp2p_gossipsub_received_messages_dropped, ["sequence_number"])
      await gossipSub.rpcHandler(
        peers[0], RPCMsg.withMessages(anonMsg(topic)).encode(false)
      )
      checkUntilTimeout:
        metricValue(libp2p_gossipsub_received_messages_dropped, [reason]) == dropped + 1
      check:
        metricValue(libp2p_gossipsub_received_messages_dropped, ["sequence_number"]) ==
          sequence
      await teardownGossipSub(gossipSub, conns)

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

    let dropped =
      metricValue(libp2p_gossipsub_received_messages_dropped, ["unsubscribed"])
    await gossipSub.rpcHandler(peers[0], RPCMsg.withMessages(msgs).encode(false))

    check:
      metricValue(libp2p_gossipsub_received_messages_dropped, ["unsubscribed"]) ==
        dropped + 3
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
