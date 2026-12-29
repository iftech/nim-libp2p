# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
{.used.}

import std/strutils
import chronos, results
import
  ../../../../libp2p/[
    multiaddress,
    protocols/kademlia,
    protocols/service_discovery/connection,
    protocols/service_discovery/dial_backoff,
    protocols/service_discovery/discoverer,
    protocols/service_discovery/routing_table_manager,
    protocols/service_discovery/service_discovery_metrics,
    protocols/service_discovery/types,
    stream/bufferstream,
    stream/connection,
    switch,
    varint,
  ]
import ../../../../libp2p/protocols/kademlia/protobuf as kad_protobuf
import
  ../../../tools/[
    bufferstream, fault_stream, lifecycle, metrics_utils, multiaddress, switch_builder,
    unittest,
  ]
import ../utils
import ../../kademlia/utils as kad_utils

type TypedReplyCase = object
  replyType: Opt[kad_protobuf.MessageType]
  adCount: int
  dialFailures: int

type MistypedRegisterCase = object
  replyType: Opt[kad_protobuf.MessageType]
  expectedError: string

proc encodedReply(msg: kad_protobuf.Message): seq[byte] =
  ## The message with the length prefix that readLp reads.
  let encoded = msg.encode()
  @(PB.toBytes(uint64(len(encoded))).toOpenArray()) & encoded

proc sendOver(
    stream: FaultStream,
    msgType = kad_protobuf.MessageType.getAds,
    clientNode = setupServiceDiscoveryNode(),
): Future[LPResult[kad_protobuf.Message]] {.async: (raises: [CancelledError, LPError]).} =
  clientNode.switch = FaultSwitch.new(clientNode.switch, stream)
  let peerId = PeerId.random()
  clientNode.switch.peerStore[AddressBook][peerId] = @[makeMultiAddress("127.0.0.1")]
  await clientNode.send(
    peerId,
    kad_protobuf.Message(msgType: Opt.some(msgType), key: Opt.some(makeServiceId())),
  )

proc lookupOver(
    stream: FaultStream,
    serviceName: string,
    timeout = InfiniteDuration,
    node = setupServiceDiscoveryNode(),
    peerId = PeerId.random(),
): Future[LPResult[seq[Advertisement]]] {.async: (raises: [CancelledError, LPError]).} =
  ## Lookup whose only peer answers every query on `stream`.
  node.switch = FaultSwitch.new(node.switch, stream)
  check node.registerInterest(serviceName)
  node.switch.peerStore[AddressBook][peerId] = @[makeMultiAddress("127.0.0.1")]
  check node.rtManager.getTable(serviceName.hashServiceId()).get().insert(peerId)
  await node.lookup(serviceName.hashServiceId(), timeout)

suite "Service Discovery Component - Fault Stream":
  teardown:
    checkTrackers()

  asyncTest "cancelling an RPC interrupts writing and resets the stream":
    let stream = FaultStream.new(onWrite = Fault.Hang)
    defer:
      await stream.close()

    let pending = sendOver(stream)
    await stream.hung.wait()
    await pending.cancelAndWait()
    check:
      pending.cancelled()
      stream.cancels == 1
      stream.wasResetLocally()
      stream.reads == 0

  asyncTest "an RPC whose stream fails names the failed step":
    let failedWrite = FaultStream.new(onWrite = Fault.Fail)
    let eofRead = FaultStream.new()
    let junkReply = FaultStream.new(reply = @[3'u8, 0xFF, 0xFF, 0xFF])
    defer:
      for stream in [failedWrite, eofRead, junkReply]:
        await stream.close()

    check:
      $(await sendOver(failedWrite)).error() ==
        "connection writing failed: fault stream write failed"
      ($(await sendOver(eofRead)).error()).startsWith("connection reading failed")
      ($(await sendOver(junkReply)).error()).startsWith(
        "failed to decode message response"
      )
      not junkReply.wasResetLocally()

  asyncTest "send records duration and message counters under the bare type":
    const replyDelay = 25.milliseconds
    let clientNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[clientNode])

    let reply = kad_protobuf.Message(msgType: Opt.some(kad_protobuf.MessageType.getAds))
    let replyBytes = reply.encode()

    proc slowHandler(
        stream: Connection, proto: ProtoCodec
    ) {.async: (raises: [CancelledError]).} =
      defer:
        await stream.close()
      try:
        discard await stream.readLp(ServiceDiscoveryMaxMsgSize)
        # Delay the reply so the round trip has a known lower bound.
        await sleepAsync(replyDelay)
        await stream.writeLp(replyBytes)
      except LPStreamError as e:
        raiseAssert "unexpected error: " & e.msg

    let server = makeStandardSwitch(TcpAutoAddress)
    server.mount(LPProtocol.new(@[clientNode.codec], slowHandler))
    startAndDeferStop(@[server])

    let msgType = kad_protobuf.MessageType.getAds
    let label = $msgType
    let countBefore = metricValueByName(
      cd_message_duration_seconds, "cd_message_duration_seconds_count", [label]
    )
    let sumBefore = metricValueByName(
      cd_message_duration_seconds, "cd_message_duration_seconds_sum", [label]
    )
    let sentBefore = metricValue(cd_messages_sent, [label])
    let receivedBefore = metricValue(cd_messages_received, [label])
    let bytesSentBefore = metricValue(cd_message_sent_bytes, [label])
    let bytesReceivedBefore = metricValue(cd_message_received_bytes, [label])

    let request = kad_protobuf.Message(msgType: Opt.some(msgType), key: makeServiceId())
    clientNode.switch.peerStore[AddressBook][server.peerId] = server.peerAddrs
    let res = await clientNode.send(server.peerId, request)
    check res.isOk()

    let countAfter = metricValueByName(
      cd_message_duration_seconds, "cd_message_duration_seconds_count", [label]
    )
    let sumAfter = metricValueByName(
      cd_message_duration_seconds, "cd_message_duration_seconds_sum", [label]
    )
    let observedSeconds = sumAfter - sumBefore
    check:
      countAfter == countBefore + 1.0
      observedSeconds >= replyDelay.nanoseconds.float64 / 1_000_000_000.0
      observedSeconds < 5.0
      metricValue(cd_messages_sent, [label]) == sentBefore + 1.0
      metricValue(cd_messages_received, [label]) == receivedBefore + 1.0
      metricValue(cd_message_sent_bytes, [label]) ==
        bytesSentBefore + float64(len(request.encode()))
      metricValue(cd_message_received_bytes, [label]) ==
        bytesReceivedBefore + float64(len(replyBytes))

  asyncTest "answering a REGISTER or GET_ADS labels the metrics with the bare type":
    let node = setupServiceDiscoveryNode()
    for msgType in [kad_protobuf.MessageType.register, kad_protobuf.MessageType.getAds]:
      let label = $msgType
      checkpoint label
      let receivedBefore = metricValue(cd_messages_received, [label])
      let sentBefore = metricValue(cd_messages_sent, [label])
      let bytesSentBefore = metricValue(cd_message_sent_bytes, [label])

      let stream = RecordingStream.new()
      defer:
        await stream.close()
      stream.peerId = PeerId.random()
      await node.handleMessage(
        stream, kad_protobuf.Message(msgType: Opt.some(msgType), key: makeServiceId())
      )

      check len(stream.writes) == 1
      let payload = getMessage(stream.writes[0]).tryGet()
      check:
        metricValue(cd_messages_received, [label]) == receivedBefore + 1.0
        metricValue(cd_messages_sent, [label]) == sentBefore + 1.0
        metricValue(cd_message_sent_bytes, [label]) ==
          bytesSentBefore + float64(len(payload))

  asyncTest "only the received Kademlia types raise the kad message counters":
    const DiscoTypes =
      [kad_protobuf.MessageType.register, kad_protobuf.MessageType.getAds]
    const KadTypes = [
      kad_protobuf.MessageType.findNode, kad_protobuf.MessageType.putValue,
      kad_protobuf.MessageType.getValue, kad_protobuf.MessageType.addProvider,
      kad_protobuf.MessageType.getProviders, kad_protobuf.MessageType.ping,
    ]
    let node = setupServiceDiscoveryNode()
    node.started = true

    for msgType in @KadTypes & @DiscoTypes:
      let label = $msgType
      checkpoint label
      let receivedBefore = metricValue(kad_messages_received, [label])
      let bytesBefore = metricValue(kad_message_received_bytes, [label])

      let request =
        kad_protobuf.Message(msgType: Opt.some(msgType), key: makeServiceId())
      let stream = RecordingStream.new()
      defer:
        await stream.close()
      stream.peerId = PeerId.random()
      # The stream queues one item, so the handler must read while the test pushes.
      let serving = node.handler(stream, node.codec)
      await stream.pushData(encodedReply(request))
      await stream.pushEof()
      await serving

      let counted = if msgType in KadTypes: 1.0 else: 0.0
      check:
        metricValue(kad_messages_received, [label]) == receivedBefore + counted
        metricValue(kad_message_received_bytes, [label]) ==
          bytesBefore + counted * float64(len(request.encode()))

  asyncTest "a lookup that ends cancels its queries":
    const LookupTimeout = 100.millis
    let atTimeout = FaultStream.new(onWrite = Fault.Hang)
    let cancelled = FaultStream.new(onWrite = Fault.Hang)
    defer:
      for stream in [atTimeout, cancelled]:
        await stream.close()

    checkpoint "timeout"
    let node = setupServiceDiscoveryNode()
    let peerId = PeerId.random()
    let found =
      await lookupOver(atTimeout, "timeout-service", LookupTimeout, node, peerId)
    check:
      len(found.get()) == 0
      not node.dialBackedOff(peerId, node.switch.peerStore[AddressBook][peerId])
      atTimeout.cancels == 1
      atTimeout.wasResetLocally()

    checkpoint "zero timeout"
    let atZero = FaultStream.new(onWrite = Fault.Hang)
    defer:
      await atZero.close()
    let started = Moment.now()
    let empty = await lookupOver(atZero, "zero-timeout-service", ZeroDuration)
    check:
      len(empty.get()) == 0
      Moment.now() - started < Default_LookupBucketWait
      atZero.cancels == 1
      atZero.wasResetLocally()

    checkpoint "cancel"
    let pending = lookupOver(cancelled, "cancelled-service")
    await cancelled.hung.wait()
    await pending.cancelAndWait()
    check:
      pending.cancelled()
      cancelled.cancels == 1
      cancelled.wasResetLocally()

  asyncTest "a GET_ADS that times out resets its stream":
    const QueryTimeout = 100.millis
    # The GET_ADS goes out and its reply never arrives.
    let stream = FaultStream.new(onRead = Fault.Hang)
    defer:
      await stream.close()
    # GET_ADS requests give up after QueryTimeout.
    let kadConfig =
      KadDHTConfig.new(timeout = QueryTimeout, disableBootstrapping = true)
    let node = setupServiceDiscoveryNode(kadConfig = kadConfig)

    let found = await lookupOver(stream, "silent-service", node = node)
    check:
      found.get().len == 0
      # node waited for the reply.
      stream.reads == 1
      # The timeout cancelled that wait.
      stream.cancels == 1
      stream.wasResetLocally()

  asyncTest "lookup keeps a GET_ADS reply only when its type is GET_ADS":
    let serviceName = "typed-reply-service"
    let ad = makeAdvertisement(serviceName).encode().get()
    let cases = [
      TypedReplyCase(
        replyType: Opt.some(kad_protobuf.MessageType.getAds),
        adCount: 1,
        dialFailures: 0,
      ),
      TypedReplyCase(
        replyType: Opt.none(kad_protobuf.MessageType), adCount: 0, dialFailures: 1
      ),
      TypedReplyCase(
        replyType: Opt.some(kad_protobuf.MessageType.register),
        adCount: 0,
        dialFailures: 1,
      ),
    ]
    for tc in cases:
      checkpoint "reply type " & $tc.replyType
      let stream = FaultStream.new(
        reply = encodedReply(
          kad_protobuf.Message(
            msgType: tc.replyType,
            getAds: Opt.some(kad_protobuf.GetAdsMessage(advertisements: @[ad])),
          )
        )
      )
      defer:
        await stream.close()
      let node = setupServiceDiscoveryNode()

      let found = await lookupOver(stream, serviceName, node = node)
      check:
        len(found.get()) == tc.adCount
        len(node.dialFailures) == tc.dialFailures

  asyncTest "a REGISTER request fails and backs the peer off when the reply type is not REGISTER":
    let cases = [
      MistypedRegisterCase(
        replyType: Opt.none(kad_protobuf.MessageType),
        expectedError:
          "reply type does not match the request (got none(), want register)",
      ),
      MistypedRegisterCase(
        replyType: Opt.some(kad_protobuf.MessageType.getAds),
        expectedError:
          "reply type does not match the request (got ok(getAds), want register)",
      ),
    ]
    for tc in cases:
      checkpoint "reply type " & $tc.replyType
      let stream = FaultStream.new(
        reply = encodedReply(kad_protobuf.Message(msgType: tc.replyType))
      )
      defer:
        await stream.close()
      let node = setupServiceDiscoveryNode()

      let res = await sendOver(stream, kad_protobuf.MessageType.register, node)
      check:
        res.isErr()
        $res.error() == tc.expectedError
        len(node.dialFailures) == 1

  asyncTest "a REGISTER request backs the peer off when its stream ends without a reply":
    # The peer's stream takes the REGISTER and ends before any reply.
    let stream = FaultStream.new()
    defer:
      await stream.close()
    let node = setupServiceDiscoveryNode()

    # The read of the reply fails.
    discard await sendOver(stream, kad_protobuf.MessageType.register, node)

    # The failed read put the peer in dial backoff.
    check node.dialFailures.len == 1
