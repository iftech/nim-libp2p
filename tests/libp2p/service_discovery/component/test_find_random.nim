# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos, sequtils
import ../../../../libp2p/[extended_peer_record, peerid, utils/future]
import ../../../../libp2p/protocols/[kademlia, protocol, service_discovery]
import ../../../../libp2p/stream/connection
import ../../../tools/[lifecycle, metrics_utils, topology, unittest]
import ../../kademlia/utils as kad_utils
import ../utils

proc foreignXpr(): Value =
  Value.fromBytes(makeAdvertisement().encode())

suite "Service Discovery - XPR key binding":
  test "replyXpr rejects a reply whose record key is not the queried key":
    let ad = makeAdvertisement()
    let ownKey = ad.data.peerId.toKey()
    let reply = Message(
      record: Opt.some(
        Record(key: Opt.some(ownKey), value: Opt.some(Value.fromBytes(ad.encode())))
      )
    )

    check:
      replyXpr(ownKey, reply).isSome()
      replyXpr(PeerId.random().toKey(), reply).isNone()

  test "replyXpr rejects a reply with no record or a record with no value":
    let key = PeerId.random().toKey()
    check:
      replyXpr(key, Message()).isNone()
      replyXpr(key, Message(record: Opt.some(Record(key: Opt.some(key))))).isNone()

  asyncTest "lookupRandom drops a record whose subject is not the queried peer":
    let discos = setupServiceDiscoveryNodes(3, xprPublishing = false)
    startAndDeferStop(discos)
    await connectStar(discos)

    let servedKey = discos[2].switch.peerId
    check discos[2].seedLocalValue(servedKey, foreignXpr())

    check (await discos[1].lookupRandom()).len == 0

  asyncTest "lookupRandom finds a caller-supplied XPR under its signer's key":
    let discos = setupServiceDiscoveryNodes(3, xprPublishing = false)
    startAndDeferStop(discos)
    await connectStar(discos)

    let signer = discos[2].switch.peerInfo
    let service = makeServiceInfo()
    let advert = makeAdvertisement(
      service.id, discos[2].switch.localPeerInfo.privateKey, signer.addrs
    )
    check discos[0].startAdvertising(service, Opt.some(advert.encode())).isOk()

    checkUntilTimeout:
      discos[2].localValue(signer.peerId).isSome()

    let records = await discos[1].lookupRandom()
    check records.mapIt(it.peerId) == @[signer.peerId]

suite "Service Discovery Component - Find Random":
  teardown:
    checkTrackers()

  asyncTest "Simple find random node":
    let discos = setupServiceDiscoveryNodes(5)
    startAndDeferStop(discos)

    await connectStar(discos)

    let records = await discos[1].lookupRandom()

    check records.len == 4
    let peerIds = discos.mapIt(it.switch.peerId)
    for record in records:
      check record.peerId in peerIds

  asyncTest "lookupRandom completes when there are no peers to query":
    # With an empty routing table the shortlist is empty, so the lookup returns
    # immediately and lookupRandom must complete rather than hang.
    let discos = setupServiceDiscoveryNodes(1)
    startAndDeferStop(discos)

    discard await discos[0].lookupRandom()

  asyncTest "lookupRandom can be cancelled while the lookup is in flight":
    # Hold the peer's FIND_NODE request open. This is a synchronization point,
    # so cancellation always happens while lookupRandom owns an active RPC stream.
    let discos = setupServiceDiscoveryNodes(2)
    let requestReceived = newFuture[void]("find-random-request-received")
    let handlerFinished = newFuture[void]("find-random-handler-finished")
    discos[1].handler = proc(
        stream: Stream, proto: ProtoCodec
    ) {.async: (raises: [CancelledError]).} =
      defer:
        handlerFinished.completeOnce()
        await stream.close()
      try:
        discard await stream.readLp(ServiceDiscoveryMaxMsgSize)
        requestReceived.completeOnce()
        await stream.join()
      except LPStreamError as e:
        raiseAssert e.msg

    startAndDeferStop(discos)
    await connectStar(discos)

    let fut = discos[0].lookupRandom()
    await requestReceived
    await fut.cancelAndWait()
    await handlerFinished

  asyncTest "lookupRandom cancellation cleans up concurrent requests":
    # Keep the scheduler-sensitive case as a stress regression: on a slow
    # runner, the lookup can have several FIND_NODE and GET_VALUE requests in
    # flight when cancellation arrives.
    let discos = setupServiceDiscoveryNodes(9)
    startAndDeferStop(discos)
    await connectStar(discos)

    let fut = discos[0].lookupRandom()
    await sleepAsync(1.millis)
    await fut.cancelAndWait()

  asyncTest "a disco node answers a ping on its own codec":
    let discos = setupServiceDiscoveryNodes(2)
    startAndDeferStop(discos)

    check (await discos[0].ping(discos[1].switch.peerInfo)).isOk()

  asyncTest "a disco node does not count a GET_VALUE it receives":
    # TODO: iftech/nim-libp2p#3776
    let discos = setupServiceDiscoveryNodes(2)
    startAndDeferStop(discos)
    await connect(discos[0], discos[1])

    let getValueLabel = $MessageType.getValue
    let sentBefore = metricValue(kad_messages_sent, [getValueLabel])
    let receivedBefore = metricValue(kad_messages_received, [getValueLabel])
    let bytesReceivedBefore = metricValue(kad_message_received_bytes, [getValueLabel])

    # discos[1] receives a GET_VALUE for its own peer ID and answers it.
    let peerId = discos[1].switch.peerId
    let reply =
      (await discos[0].dispatchGetVal(peerId, peerId)).expect("GET_VALUE reply")

    check:
      # discos[0] counts the GET_VALUE it sends.
      metricValue(kad_messages_sent, [getValueLabel]) == sentBefore + 1.0
      # discos[1] does not count the GET_VALUE it receives.
      metricValue(kad_messages_received, [getValueLabel]) == receivedBefore
      # Both nodes share this counter: discos[0] adds the reply's bytes, and discos[1]
      # adds nothing for the request.
      metricValue(kad_message_received_bytes, [getValueLabel]) ==
        bytesReceivedBefore + float64(len(reply.encode()))
