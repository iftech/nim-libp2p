# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
{.used.}

from std/times import getTime, toUnix
import chronos, results, std/sequtils
import
  ../../../../libp2p/[
    extended_peer_record,
    multiaddress,
    peerstore,
    protocols/kademlia/put,
    protocols/protocol,
    protocols/service_discovery/advertiser,
    protocols/service_discovery/connection,
    protocols/service_discovery/dial_backoff,
    protocols/service_discovery/types,
    muxers/mplex/lpchannel,
    stream/connection,
    switch,
  ]
import ../../../../libp2p/protocols/kademlia/protobuf as kad_protobuf
import ../../../tools/[lifecycle, stall_server, unittest]
import ../../kademlia/utils as kad_utils
import ../utils

proc sendRawMessage(
    clientSwitch: Switch, registrarNode: ServiceDiscovery, msgBytes: seq[byte]
): Future[seq[byte]] {.async.} =
  let conn =
    await clientSwitch.dial(registrarNode.switch, ExtendedServiceDiscoveryCodec)
  defer:
    await conn.close()

  await conn.writeLp(msgBytes)

  return await conn.readLp(ServiceDiscoveryMaxMsgSize)

proc sendMessage(
    clientNode, registrarNode: ServiceDiscovery, msg: kad_protobuf.Message
): Future[kad_protobuf.Message] {.async.} =
  let responseBytes =
    await clientNode.switch.sendRawMessage(registrarNode, msg.encode())
  let response = kad_protobuf.Message.decode(responseBytes)
  check response.isOk()
  return response.get()

suite "Service Discovery Component - Error Handling":
  teardown:
    checkTrackers()

  asyncTest "send without a message type fails before dialing":
    let clientNode = setupServiceDiscoveryNode()
    let res = await clientNode.send(PeerId.random(), kad_protobuf.Message())
    check:
      res.isErr()
      res.error() == "outbound RPC without a message type"

  asyncTest "cancelling an RPC interrupts dialing":
    let stall = startStallServer()
    let clientNode = setupServiceDiscoveryNode()
    await clientNode.switch.start()
    defer:
      await stall.stop()
      await clientNode.switch.stop()

    let peerId = PeerId.random()
    clientNode.switch.peerStore[AddressBook][peerId] = @[stall.address]
    let pending = clientNode.send(
      peerId,
      kad_protobuf.Message(
        msgType: kad_protobuf.MessageType.getAds, key: makeServiceId()
      ),
    )
    await stall.waitAccepted()
    await pending.cancelAndWait()
    check pending.cancelled()

  asyncTest "cancelling an RPC propagates cancellation":
    let registrarNode = setupServiceDiscoveryNode()
    let clientNode = setupServiceDiscoveryNode()
    let received =
      Future[void].Raising([CancelledError]).init("service discovery request received")
    registrarNode.handler = proc(
        stream: Stream, proto: ProtoCodec
    ) {.async: (raises: [CancelledError]).} =
      try:
        discard await stream.readLp(ServiceDiscoveryMaxMsgSize)
        received.complete()
        discard await stream.readLp(ServiceDiscoveryMaxMsgSize)
      except LPStreamError:
        discard
      finally:
        await noCancel stream.close()

    startAndDeferStop(@[registrarNode, clientNode])
    await connect(registrarNode, clientNode)
    let pending = clientNode.send(
      registrarNode.switch.peerId,
      kad_protobuf.Message(
        msgType: kad_protobuf.MessageType.getAds, key: makeServiceId()
      ),
    )
    await received
    await pending.cancelAndWait()
    check pending.cancelled()

  asyncTest "message with unknown MessageType gets no reply and its stream stays open":
    let registrarNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode])

    let clientSwitch = createSwitch()
    await clientSwitch.start()
    defer:
      await clientSwitch.stop()

    # msgType = 99 is outside the MessageType enum, so the decoder leaves msgType unset.
    let invalidMsg = @[8'u8, 99]

    let reply = clientSwitch.sendRawMessage(registrarNode, invalidMsg)
    # The handler reads an unset msgType as PUT_VALUE, and a PUT_VALUE without a record gets no reply.
    check await reply.isBlockedAfter(2.seconds, cancel = true)

  asyncTest "a registrar answers a REGISTER and a GET_ADS on one stream":
    let registrarNode = setupServiceDiscoveryNode(
      discoConfig = ServiceDiscoveryConfig.new(safetyParam = 0.0)
    )
    let clientNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, clientNode])

    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let adBytes = makeAdvertisement(
        serviceName, clientNode.switch.localPeerInfo.privateKey
      )
      .encode()
      .get()
    let registerMsg = kad_protobuf.Message(
      msgType: kad_protobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kad_protobuf.RegisterMessage(
          advertisement: adBytes,
          status: Opt.none(kad_protobuf.RegistrationStatus),
          ticket: Opt.none(kad_protobuf.Ticket),
        )
      ),
    )
    let getAdsMsg =
      kad_protobuf.Message(msgType: kad_protobuf.MessageType.getAds, key: serviceId)

    # clientNode sends both requests on one stream.
    let stream =
      await clientNode.switch.dial(registrarNode.switch, ExtendedServiceDiscoveryCodec)
    defer:
      await stream.close()

    await stream.writeLp(registerMsg.encode())
    let registerReply =
      kad_protobuf.Message.decode(await stream.readLp(ServiceDiscoveryMaxMsgSize))

    # A Confirmed REGISTER puts the ad in registrarNode's cache.
    check registerReply.get().register.get().status ==
      kad_protobuf.RegistrationStatus.Confirmed

    await stream.writeLp(getAdsMsg.encode())
    let getAdsReply =
      kad_protobuf.Message.decode(await stream.readLp(ServiceDiscoveryMaxMsgSize))

    check:
      getAdsReply.get().msgType == kad_protobuf.MessageType.getAds
      getAdsReply.get().getAds.isSome()
      # The second reply returns the ad that the first request registered.
      getAdsReply.get().getAds.get().advertisements == @[adBytes]

  asyncTest "REGISTER without register body returns Rejected":
    let registrarNode = setupServiceDiscoveryNode()
    let clientNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, clientNode])
    await connect(registrarNode, clientNode)

    let serviceId = makeServiceId()
    let msg = kad_protobuf.Message(
      msgType: kad_protobuf.MessageType.register,
      key: serviceId,
      register: Opt.none(kad_protobuf.RegisterMessage),
    )

    let response = await clientNode.sendMessage(registrarNode, msg)
    check:
      response.register.get().status == kad_protobuf.RegistrationStatus.Rejected
      registrarNode.countAdsInCache(serviceId) == 0

  asyncTest "REGISTER with empty advertisement returns Rejected":
    let registrarNode = setupServiceDiscoveryNode()
    let clientNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, clientNode])
    await connect(registrarNode, clientNode)

    let serviceId = makeServiceId()
    let msg = kad_protobuf.Message(
      msgType: kad_protobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kad_protobuf.RegisterMessage(
          advertisement: @[],
          status: Opt.none(kad_protobuf.RegistrationStatus),
          ticket: Opt.none(kad_protobuf.Ticket),
        )
      ),
    )

    let response = await clientNode.sendMessage(registrarNode, msg)
    check:
      response.register.get().status == kad_protobuf.RegistrationStatus.Rejected
      registrarNode.countAdsInCache(serviceId) == 0

  asyncTest "REGISTER with malformed advertisement bytes returns Rejected":
    let registrarNode = setupServiceDiscoveryNode()
    let advertiserNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, advertiserNode])
    await connect(registrarNode, advertiserNode)

    let serviceId = makeServiceId()
    let adBytes = @[1'u8, 2, 3, 4]

    let regResp =
      await advertiserNode.sendRegister(registrarNode.switch.peerId, serviceId, adBytes)
    require regResp.isOk()
    check:
      regResp.get().status == kad_protobuf.RegistrationStatus.Rejected
      registrarNode.countAdsInCache(serviceId) == 0

  asyncTest "REGISTER with advertisement for another service returns Rejected":
    let registrarNode = setupServiceDiscoveryNode()
    let clientNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, clientNode])
    await connect(registrarNode, clientNode)

    let serviceId = "service".hashServiceId()
    let adBytes = makeAdvertisement(
        "other-service", clientNode.switch.localPeerInfo.privateKey
      )
      .encode()
      .get()
    let msg = kad_protobuf.Message(
      msgType: kad_protobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kad_protobuf.RegisterMessage(
          advertisement: adBytes,
          status: Opt.none(kad_protobuf.RegistrationStatus),
          ticket: Opt.none(kad_protobuf.Ticket),
        )
      ),
    )

    let response = await clientNode.sendMessage(registrarNode, msg)
    check:
      response.register.get().status == kad_protobuf.RegistrationStatus.Rejected
      registrarNode.countAdsInCache(serviceId) == 0

  asyncTest "oversized message is rejected without a reply":
    let registrarNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode])

    let clientSwitch = createSwitch()
    await clientSwitch.start()
    defer:
      await clientSwitch.stop()

    # The request decodes and earns a reply, so only the read limit can refuse it.
    let oversizedMsg = kad_protobuf.Message(
      msgType: kad_protobuf.MessageType.register,
      key: Key.fromBytes(newSeq[byte](ServiceDiscoveryMaxMsgSize)),
    ).encode()
    check:
      len(oversizedMsg) > ServiceDiscoveryMaxMsgSize
      kad_protobuf.Message.decode(oversizedMsg).isOk()

    expect LPStreamError:
      discard await clientSwitch.sendRawMessage(registrarNode, oversizedMsg)

  asyncTest "registrar closes the stream on an undecodable request":
    let registrarNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode])

    let clientSwitch = createSwitch()
    await clientSwitch.start()
    defer:
      await clientSwitch.stop()

    let registerMsg = kad_protobuf.Message(
      msgType: kad_protobuf.MessageType.register, key: makeServiceId()
    )
    # The key is the last field, so the cut falls inside it.
    let truncatedMsg = registerMsg.encode()[0 ..< ^1]
    check kad_protobuf.Message.decode(truncatedMsg).isErr()

    expect LPStreamRemoteClosedError:
      discard await clientSwitch.sendRawMessage(registrarNode, truncatedMsg)

  asyncTest "reply above the read limit fails the send without a dial failure":
    let disco = setupServiceDiscoveryNode()
    let registrar = createSwitch()
    let oversizedReply = newSeq[byte](ServiceDiscoveryMaxMsgSize + 1)

    proc handle(
        stream: Stream, proto: ProtoCodec
    ) {.async: (raises: [CancelledError]).} =
      defer:
        await stream.close()
      try:
        discard await stream.readLp(ServiceDiscoveryMaxMsgSize)
        await stream.writeLp(oversizedReply)
      except LPStreamError:
        # The client resets the stream once it rejects the length prefix.
        discard

    registrar.mount(LPProtocol.new(@[ExtendedServiceDiscoveryCodec], handle))
    startAndDeferStop(@[disco])
    await registrar.start()
    defer:
      await registrar.stop()

    let registrarId = registrar.peerId
    disco.switch.peerStore[AddressBook].set(
      registrarId, registrar.peerAddrs, AddressConfidence.Low
    )

    let reply = await disco.send(
      registrarId, kad_protobuf.Message(msgType: kad_protobuf.MessageType.getAds)
    )

    check:
      reply.isErr()
      disco.dialFailures.len == 0
      not disco.dialBackedOff(registrarId, registrar.peerAddrs)

  asyncTest "successful send frees the mplex client channel before the retire timeout":
    const
      ClientAndServerChannels = 2'u64
      DeadlineMargin = 1.seconds
      ChannelFreeDeadline = StreamRetireTimeout - DeadlineMargin
    let disco = setupServiceDiscoveryNode()
    let registrar = createSwitch()
    let reply = kad_protobuf.Message(msgType: kad_protobuf.MessageType.getAds)

    proc handle(
        stream: Stream, proto: ProtoCodec
    ) {.async: (raises: [CancelledError]).} =
      defer:
        await stream.closeWithEOF()
      try:
        discard await stream.readLp(ServiceDiscoveryMaxMsgSize)
        await stream.writeLp(reply.encode())
      except LPStreamError as e:
        raiseAssert "unexpected stream error: " & e.msg

    registrar.mount(LPProtocol.new(@[ExtendedServiceDiscoveryCodec], handle))
    startAndDeferStop(@[disco])
    await registrar.start()
    defer:
      await registrar.stop()

    let registrarId = registrar.peerId
    disco.switch.peerStore[AddressBook].set(
      registrarId, registrar.peerAddrs, AddressConfidence.Low
    )

    let response = await disco.send(
      registrarId, kad_protobuf.Message(msgType: kad_protobuf.MessageType.getAds)
    )
    check response.isOk()

    # The deadline is below the reset fallback, so only the EOF path passes.
    checkUntilTimeoutCustom(ChannelFreeDeadline, 50.milliseconds):
      getTrackerCounter(LPChannelTrackerName).opened >= ClientAndServerChannels
      getTrackerCounter(LPChannelTrackerName).opened ==
        getTrackerCounter(LPChannelTrackerName).closed

  asyncTest "send returns and stop waits when the peer leaves its stream open":
    let disco = setupServiceDiscoveryNode()
    let registrar = createSwitch()
    let reply = kad_protobuf.Message(msgType: kad_protobuf.MessageType.getAds)

    proc handle(
        stream: Stream, proto: ProtoCodec
    ) {.async: (raises: [CancelledError]).} =
      defer:
        await stream.reset()
      try:
        discard await stream.readLp(ServiceDiscoveryMaxMsgSize)
        await stream.writeLp(reply.encode())
        await sleepAsync(StreamRetireTimeout * 2)
      except LPStreamError as e:
        raiseAssert "unexpected stream error: " & e.msg

    registrar.mount(LPProtocol.new(@[ExtendedServiceDiscoveryCodec], handle))
    await disco.start()
    await registrar.start()
    defer:
      await registrar.stop()

    let registrarId = registrar.peerId
    disco.switch.peerStore[AddressBook].set(
      registrarId, registrar.peerAddrs, AddressConfidence.Low
    )

    let started = Moment.now()
    let response = await disco.send(
      registrarId, kad_protobuf.Message(msgType: kad_protobuf.MessageType.getAds)
    )
    check:
      response.isOk()
      Moment.now() - started < StreamRetireTimeout
      disco.cleanups.len == 1

    let cleanups = disco.cleanups
    await disco.stop()
    check cleanups.allIt(it.finished())

  asyncTest "REGISTER with non-32-byte key returns Rejected":
    # Spec calls for rejection on bad key length.
    # The handler rejects the key on its length, before seating the sender.
    let registrarNode = setupServiceDiscoveryNode()
    let clientNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, clientNode])
    await connect(registrarNode, clientNode)

    let adBytes = makeAdvertisement(
        "service", clientNode.switch.localPeerInfo.privateKey
      )
      .encode()
      .get()

    for keyLen in [0, 31, 33, 64]:
      let key = newSeq[byte](keyLen)

      let msg = kad_protobuf.Message(
        msgType: kad_protobuf.MessageType.register,
        key: Key.fromBytes(key),
        register: Opt.some(
          kad_protobuf.RegisterMessage(
            advertisement: adBytes,
            status: Opt.none(kad_protobuf.RegistrationStatus),
            ticket: Opt.none(kad_protobuf.Ticket),
          )
        ),
      )

      let response = await clientNode.sendMessage(registrarNode, msg)
      check:
        response.register.get().status == kad_protobuf.RegistrationStatus.Rejected
        registrarNode.countAdsInCache(Key.fromBytes(key)) == 0

  asyncTest "REGISTER with ticket that has mismatched advertisement returns Rejected":
    # A ticket whose embedded advertisement does not match the registration's
    # advertisement must be rejected (prevents tInit poisoning via unsigned tickets).
    let registrarNode = setupServiceDiscoveryNode()
    let clientNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, clientNode])
    await connect(registrarNode, clientNode)

    let serviceId = "service".hashServiceId()
    let adBytes = makeAdvertisement(
        "service", clientNode.switch.localPeerInfo.privateKey
      )
      .encode()
      .get()
    let otherAdBytes = makeAdvertisement(
        "other", clientNode.switch.localPeerInfo.privateKey
      )
      .encode()
      .get()

    var badTicket = kad_protobuf.Ticket(
      advertisement: otherAdBytes,
      tInit: getTime().toUnix() - 10,
      tMod: getTime().toUnix() - 5,
      tWaitFor: 1.secs,
      signature: Opt.none(seq[byte]),
    )
    check badTicket.sign(registrarNode.switch.localPeerInfo.privateKey).isOk()

    let msg = kad_protobuf.Message(
      msgType: kad_protobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kad_protobuf.RegisterMessage(
          advertisement: adBytes,
          status: Opt.none(kad_protobuf.RegistrationStatus),
          ticket: Opt.some(badTicket),
        )
      ),
    )

    let response = await clientNode.sendMessage(registrarNode, msg)
    check:
      response.register.get().status == kad_protobuf.RegistrationStatus.Rejected
      registrarNode.countAdsInCache(serviceId) == 0

  asyncTest "REGISTER with ticket that has invalid signature returns Rejected":
    # A ticket that fails signature verification (wrong key or tampered) must
    # produce Rejected; its time values must never be trusted or copied.
    let registrarNode = setupServiceDiscoveryNode()
    let clientNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, clientNode])
    await connect(registrarNode, clientNode)

    let serviceId = "service".hashServiceId()
    let adBytes = makeAdvertisement(
        "service", clientNode.switch.localPeerInfo.privateKey
      )
      .encode()
      .get()

    # Sign with a different node's key
    let otherNode = setupServiceDiscoveryNode()
    var badTicket = kad_protobuf.Ticket(
      advertisement: adBytes,
      tInit: getTime().toUnix() - 1000,
      tMod: getTime().toUnix() - 500,
      tWaitFor: 10.secs,
      signature: Opt.none(seq[byte]),
    )
    check badTicket.sign(otherNode.switch.localPeerInfo.privateKey).isOk()

    let msg = kad_protobuf.Message(
      msgType: kad_protobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kad_protobuf.RegisterMessage(
          advertisement: adBytes,
          status: Opt.none(kad_protobuf.RegistrationStatus),
          ticket: Opt.some(badTicket),
        )
      ),
    )

    let response = await clientNode.sendMessage(registrarNode, msg)
    check:
      response.register.get().status == kad_protobuf.RegistrationStatus.Rejected
      registrarNode.countAdsInCache(serviceId) == 0

  asyncTest "GET_ADS with non-32-byte key returns empty response":
    # Spec calls for rejection on bad key length.
    # The handler returns an empty response before the cache lookup.
    let registrarNode = setupServiceDiscoveryNode()
    let clientNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, clientNode])
    await connect(registrarNode, clientNode)

    for keyLen in [0, 31, 33, 64]:
      let key = newSeq[byte](keyLen)

      let msg = kad_protobuf.Message(
        msgType: kad_protobuf.MessageType.getAds, key: Key.fromBytes(key)
      )

      let response = await clientNode.sendMessage(registrarNode, msg)
      check:
        response.msgType == kad_protobuf.MessageType.getAds
        response.getAds.isSome()
        response.getAds.get().advertisements.len == 0

  asyncTest "PUT_VALUE signed by another peer is rejected with a default validator config":
    let kadConfig = KadDHTConfig.new(timeout = 1.seconds, disableBootstrapping = true)
    let storeNode =
      setupServiceDiscoveryNode(xprPublishing = false, kadConfig = kadConfig)
    let clientNode =
      setupServiceDiscoveryNode(xprPublishing = false, kadConfig = kadConfig)
    startAndDeferStop(@[storeNode, clientNode])
    await connect(storeNode, clientNode)

    let storePeerId = storeNode.switch.peerId
    let value = Value.fromBytes(makeAdvertisement().encode())
    discard await clientNode.dispatchPutVal(storePeerId, storePeerId, value)

    check storeNode.localValue(storePeerId).isNone()
