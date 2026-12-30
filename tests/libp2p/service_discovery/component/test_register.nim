# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
{.used.}

from std/times import getTime, toUnix
import chronos, results
import
  ../../../../libp2p/[
    protocols/service_discovery/advertiser,
    protocols/service_discovery/types,
    stream/connection,
    switch,
  ]
import ../../../../libp2p/protocols/kademlia/protobuf as kad_protobuf
import ../../../tools/[lifecycle, unittest]
import ../utils

type RegisterLog = ref object
  times: seq[Moment]
  second: Future[void]

proc answerWait(registrar: ServiceDiscovery, ticket: Ticket): RegisterLog =
  let log = RegisterLog(second: newFuture[void]("second REGISTER"))
  registrar.handler = proc(
      stream: Stream, proto: ProtoCodec
  ) {.async: (raises: [CancelledError]).} =
    let reply = kad_protobuf.Message(
      msgType: Opt.some(kad_protobuf.MessageType.register),
      register: Opt.some(
        RegisterMessage(
          status: Opt.some(kad_protobuf.RegistrationStatus.Wait),
          ticket: Opt.some(ticket),
        )
      ),
    )
    try:
      discard await stream.readLp(ServiceDiscoveryMaxMsgSize)
      log.times.add(Moment.now())
      if log.times.len == 2:
        log.second.complete()
      await stream.writeLp(reply.encode())
    except LPStreamError as e:
      raiseAssert "registrar stream failed: " & e.msg
    finally:
      await noCancel stream.close()
  log

proc retryGap(log: RegisterLog): Future[Duration] {.async.} =
  await log.second
  log.times[1] - log.times[0]

proc startAdvertising(
    advertiser, registrar: ServiceDiscovery
): Future[void].Raising([CancelledError]) =
  let serviceName = "wait-ticket-service"
  let serviceId = serviceName.hashServiceId()
  doAssert advertiser.rtManager.addService(
    serviceId, advertiser.rtable, advertiser.config.replication,
    advertiser.discoConfig.bucketsCount, Provided,
  )

  let adBytes = makeAdvertisement(
      serviceName, advertiser.switch.localPeerInfo.privateKey
    )
    .encode()
    .get()

  advertiser.advertiseToRegistrar(
    serviceId, registrar.switch.peerId, Opt.none(Ticket), adBytes
  )

suite "Service Discovery Component - Register":
  teardown:
    checkTrackers()

  asyncTest "first REGISTER with no ticket returns Wait and a ticket at defaults":
    let registrarNode = setupServiceDiscoveryNode()
    let advertiserNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, advertiserNode])
    await connect(registrarNode, advertiserNode)

    let serviceName = "test-register-service"
    let serviceId = serviceName.hashServiceId()
    let adBytes = makeAdvertisement(serviceName).encode().get()

    let regResp =
      await advertiserNode.sendRegister(registrarNode.switch.peerId, serviceId, adBytes)
    check regResp.isOk()
    check regResp.get().status == kad_protobuf.RegistrationStatus.Wait
    check regResp.get().ticket.isSome()
    check regResp.get().ticket.get().tWaitFor == Opt.some(Second)
    check registrarNode.countAdsInCache(serviceId) == 0

  asyncTest "REGISTER with out-of-window ticket ignores ticket and returns Rejected":
    let registrarNode = setupServiceDiscoveryNode()
    let advertiserNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, advertiserNode])
    await connect(registrarNode, advertiserNode)

    let serviceName = "out-of-window-service"
    let serviceId = serviceName.hashServiceId()
    let adBytes = makeAdvertisement(
        serviceName, advertiserNode.switch.localPeerInfo.privateKey
      )
      .encode()
      .get()
    let registrarKey = registrarNode.switch.localPeerInfo.privateKey
    let now = getTime().toUnix()
    var ticket = Ticket(
      advertisement: adBytes,
      tInit: now - 10000000,
      tMod: now - 10000000,
      tWaitFor: 0.secs,
      signature: Opt.none(seq[byte]),
    )
    check ticket.sign(registrarKey).isOk()

    let regResp = await advertiserNode.sendRegister(
      registrarNode.switch.peerId, serviceId, adBytes, Opt.some(ticket)
    )
    check regResp.isOk()
    check regResp.get().status == kad_protobuf.RegistrationStatus.Rejected

    let advertExpiry = registrarNode.discoConfig.advertExpiry
    # The registration window opens after advertExpiry, so this retry is too early.
    var earlyTicket = Ticket(
      advertisement: adBytes,
      tInit: now - advertExpiry.seconds,
      tMod: now,
      tWaitFor: advertExpiry,
      signature: Opt.none(seq[byte]),
    )
    check earlyTicket.sign(registrarKey).isOk()

    let earlyRegResp = await advertiserNode.sendRegister(
      registrarNode.switch.peerId, serviceId, adBytes, Opt.some(earlyTicket)
    )
    check:
      earlyRegResp.isOk()
      earlyRegResp.get().status == kad_protobuf.RegistrationStatus.Rejected
      registrarNode.countAdsInCache(serviceId) == 0

  asyncTest "back-to-back REGISTERs return identical waits":
    # Anti-grinding: tMod + tWaitFor (eligibility moment) must never move earlier across retries.
    # Seed another advertiser's ad so occupancy forces Wait for a first-time registration.
    let registrarNode = setupServiceDiscoveryNode(
      discoConfig = ServiceDiscoveryConfig.new(safetyParam = 0.0)
    )
    let advertiserNode = setupServiceDiscoveryNode()
    let seederNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, advertiserNode, seederNode])
    await connect(registrarNode, advertiserNode)
    await connect(registrarNode, seederNode)

    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let advertiserKey = advertiserNode.switch.localPeerInfo.privateKey
    let seedAdBytes = makeAdvertisement(
        serviceName, seederNode.switch.localPeerInfo.privateKey
      )
      .encode()
      .get()
    let adBytes =
      makeAdvertisement(serviceName, advertiserKey, seqNo = 1).encode().get()
    let registrarPeerId = registrarNode.switch.peerId

    let seedResponse: RegistrationResponse =
      (await seederNode.sendRegister(registrarPeerId, serviceId, seedAdBytes)).get()
    check seedResponse.status == kad_protobuf.RegistrationStatus.Confirmed

    proc requestTicket(): Future[Ticket] {.async.} =
      let response: RegistrationResponse =
        (await advertiserNode.sendRegister(registrarPeerId, serviceId, adBytes)).get()
      check response.status == kad_protobuf.RegistrationStatus.Wait
      check response.ticket.isSome()
      return response.ticket.get()

    let second = await requestTicket()
    let third = await requestTicket()
    check:
      third.tWaitFor == second.tWaitFor
      third.tMod.get() >= second.tMod.get()

  asyncTest "REGISTER replaces ad for the same advertiser":
    # A sub-second expiry would prune the ad between REGISTERs, so the cap gives the zero wait.
    let conf = ServiceDiscoveryConfig.new(
      advertExpiry = 1.secs,
      advertCacheCap = ZeroWaitCacheCap,
      safetyParam = 0.0,
      ipSimCoefficient = 0.0,
    )
    let registrarNode = setupServiceDiscoveryNode(discoConfig = conf)
    let advertiserNode = setupServiceDiscoveryNode(discoConfig = conf)

    startAndDeferStop(@[registrarNode, advertiserNode])
    await connect(registrarNode, advertiserNode)

    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let registrarPeerId = registrarNode.switch.peerId
    let advertiserKey = advertiserNode.switch.localPeerInfo.privateKey
    let addrA = makeMultiAddress("10.0.0.1")
    let addrB = makeMultiAddress("10.0.0.2")
    let addrC = makeMultiAddress("10.0.0.3")

    let originalAd =
      makeAdvertisement(serviceName, advertiserKey, addrs = @[addrA], seqNo = 1)
    let duplicateSameSeqAd =
      makeAdvertisement(serviceName, advertiserKey, addrs = @[addrB], seqNo = 1)
    let newerSeqAd =
      makeAdvertisement(serviceName, advertiserKey, addrs = @[addrB], seqNo = 2)
    let staleLowerSeqAd =
      makeAdvertisement(serviceName, advertiserKey, addrs = @[addrC], seqNo = 0)

    # First REGISTER stores the advertiser's initial ad.
    var registerResponse = await advertiserNode.sendRegister(
      registrarPeerId, serviceId, originalAd.encode().get()
    )
    check registerResponse.get().status == kad_protobuf.RegistrationStatus.Confirmed
    check registrarNode.countAdsInCache(serviceId) == 1
    check registrarNode.getAdsInCache(serviceId)[0].data.addresses[0].address == addrA

    # Identical ad re-registration replaces (refreshes) the same slot.
    registerResponse = await advertiserNode.sendRegister(
      registrarPeerId, serviceId, originalAd.encode().get()
    )
    check registerResponse.get().status == kad_protobuf.RegistrationStatus.Confirmed
    check registrarNode.countAdsInCache(serviceId) == 1
    check registrarNode.getAdsInCache(serviceId)[0].envelope.signature.data ==
      originalAd.envelope.signature.data

    # Same peer/seqNo with different payload replaces the slot.
    registerResponse = await advertiserNode.sendRegister(
      registrarPeerId, serviceId, duplicateSameSeqAd.encode().get()
    )
    check registerResponse.get().status == kad_protobuf.RegistrationStatus.Confirmed
    check registrarNode.countAdsInCache(serviceId) == 1
    check registrarNode.getAdsInCache(serviceId)[0].envelope.signature.data ==
      duplicateSameSeqAd.envelope.signature.data

    # Higher seqNo replaces.
    registerResponse = await advertiserNode.sendRegister(
      registrarPeerId, serviceId, newerSeqAd.encode().get()
    )
    check registerResponse.get().status == kad_protobuf.RegistrationStatus.Confirmed
    check registrarNode.countAdsInCache(serviceId) == 1
    check registrarNode.getAdsInCache(serviceId)[0].data.seqNo == 2

    # Lower seqNo is rejected; the newer payload stays.
    registerResponse = await advertiserNode.sendRegister(
      registrarPeerId, serviceId, staleLowerSeqAd.encode().get()
    )
    check registerResponse.get().status == kad_protobuf.RegistrationStatus.Rejected
    check registrarNode.countAdsInCache(serviceId) == 1
    check registrarNode.getAdsInCache(serviceId)[0].data.seqNo == 2

  asyncTest "REGISTER with invalid-signature ticket is rejected":
    let conf = ServiceDiscoveryConfig.new(
      advertCacheCap = 10, registrationWindow = 5.secs, safetyParam = 0.0
    )
    let registrarNode = setupServiceDiscoveryNode(discoConfig = conf)
    let maloryNode = setupServiceDiscoveryNode(discoConfig = conf)
    let legitimateNode = setupServiceDiscoveryNode(discoConfig = conf)
    startAndDeferStop(@[registrarNode, maloryNode, legitimateNode])
    await connect(registrarNode, maloryNode)
    await connect(registrarNode, legitimateNode)

    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let registrarPeerId = registrarNode.switch.peerId

    let maloryAdBytes = makeAdvertisement(
        serviceName, maloryNode.switch.localPeerInfo.privateKey
      )
      .encode()
      .get()
    let legitimateAdBytes = makeAdvertisement(
        serviceName, legitimateNode.switch.localPeerInfo.privateKey
      )
      .encode()
      .get()

    let oldTInit = getTime().toUnix() - 3600
    var invalidTicket = Ticket(
      advertisement: maloryAdBytes,
      tInit: oldTInit,
      tMod: getTime().toUnix(),
      tWaitFor: 0.secs,
      signature: Opt.none(seq[byte]),
    )
    check invalidTicket.sign(maloryNode.switch.localPeerInfo.privateKey).isOk()

    let maliciousResp = await maloryNode.sendRegister(
      registrarPeerId, serviceId, maloryAdBytes, Opt.some(invalidTicket)
    )
    check:
      maliciousResp.isOk()
      maliciousResp.get().status == kad_protobuf.RegistrationStatus.Rejected
      maliciousResp.get().ticket.isNone()
    check registrarNode.countAdsInCache(serviceId) == 0

    let maloryResp =
      await maloryNode.sendRegister(registrarPeerId, serviceId, maloryAdBytes)
    check maloryResp.isOk()
    check maloryResp.get().status == kad_protobuf.RegistrationStatus.Confirmed

    let legitimateResp =
      await legitimateNode.sendRegister(registrarPeerId, serviceId, legitimateAdBytes)
    check legitimateResp.isOk()
    check legitimateResp.get().status == kad_protobuf.RegistrationStatus.Wait

  asyncTest "self-registration refresh after Wait-Confirmed does not present a stale ticket":
    ## Regression: after Wait → Confirmed, `currentTicket` must be cleared. If the
    ## next refresh reuses that ticket past its eligibility window
    ## [tMod + tWaitFor, tMod + tWaitFor + registrationWindow], the registrar
    ## rejects it as "ticket outside valid time window" and the local task exits.
    let conf = ServiceDiscoveryConfig.new(
      # empty-cache wait ≈ advertExpiry * safetyParam = 2s → first REGISTER is Wait
      advertExpiry = 2.secs,
      safetyParam = 1.0,
      registrationWindow = 1.secs,
    )
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    startAndDeferStop(@[disco])

    let serviceName = "self-stale-ticket"
    let serviceId = serviceName.hashServiceId()
    check disco.rtManager.addService(
      serviceId, disco.rtable, disco.config.replication, disco.discoConfig.bucketsCount,
      Provided,
    )

    let adBytes = makeAdvertisement(serviceName, disco.switch.localPeerInfo.privateKey)
      .encode()
      .get()
    let selfPeer = disco.switch.peerId

    let fut = disco.advertiseToRegistrar(serviceId, selfPeer, Opt.none(Ticket), adBytes)

    let minTaskTime = conf.advertExpiry * 3
    # Timeline with this config:
    #   ~0s: Wait (tWaitFor ≈ 2s)
    #   ~2s: retry with ticket → Confirmed (ticket cleared)
    #   ~4s: sleep advertExpiry done; re-register with no ticket
    # Task must still be running after the refresh.
    check await fut.isBlockedAfter(minTaskTime, cancel = true)

  asyncTest "a self-registration refresh is confirmed while the self-ad is cached":
    let disco = setupServiceDiscoveryNode(
      discoConfig = ServiceDiscoveryConfig.new(safetyParam = 0.0)
    )
    startAndDeferStop(@[disco])

    let serviceName = "self-refresh-service"
    let serviceId = serviceName.hashServiceId()
    let adBytes = makeAdvertisement(serviceName, disco.switch.localPeerInfo.privateKey)
      .encode()
      .get()
    let selfPeer = disco.switch.peerInfo.peerId

    let firstResponse: RegistrationResponse =
      (await disco.sendRegister(selfPeer, serviceId, adBytes)).get()
    # localRegistrationLoop resends this REGISTER after waiting for advertExpiry.
    let refreshResponse: RegistrationResponse =
      (await disco.sendRegister(selfPeer, serviceId, adBytes)).get()

    check:
      firstResponse.status == kad_protobuf.RegistrationStatus.Confirmed
      refreshResponse.status == kad_protobuf.RegistrationStatus.Confirmed
      disco.countAdsInCache(serviceId) == 1

  asyncTest "a Wait ticket without tWaitFor ends the task":
    let registrarNode = setupServiceDiscoveryNode()
    let advertiserNode = setupServiceDiscoveryNode()
    let log = registrarNode.answerWait(Ticket(advertisement: Opt.some(@[1'u8])))
    startAndDeferStop(@[registrarNode, advertiserNode])
    await connect(registrarNode, advertiserNode)

    await advertiserNode.startAdvertising(registrarNode)
    check log.times.len == 1

  asyncTest "a zero wait does not re-send REGISTER at once":
    let registrarNode = setupServiceDiscoveryNode()
    let advertiserNode = setupServiceDiscoveryNode()
    let log = registrarNode.answerWait(
      Ticket(advertisement: Opt.some(@[1'u8]), tWaitFor: Opt.some(ZeroDuration))
    )
    startAndDeferStop(@[registrarNode, advertiserNode])
    await connect(registrarNode, advertiserNode)

    # the registrar always answers Wait, so the task retries until cancelled
    let fut = advertiserNode.startAdvertising(registrarNode)
    check (await log.retryGap()) >= ticketWait(advertiserNode.discoConfig, ZeroDuration)

    await fut.cancelAndWait()

  asyncTest "a short registration window lowers the wait floor":
    let config = ServiceDiscoveryConfig.new(registrationWindow = 200.milliseconds)
    let floor = ticketWait(config, ZeroDuration)
    check floor == config.registrationWindow

    let registrarNode = setupServiceDiscoveryNode()
    let advertiserNode = setupServiceDiscoveryNode(config)
    let log = registrarNode.answerWait(
      Ticket(advertisement: Opt.some(@[1'u8]), tWaitFor: Opt.some(ZeroDuration))
    )
    startAndDeferStop(@[registrarNode, advertiserNode])
    await connect(registrarNode, advertiserNode)

    # the registrar always answers Wait, so the task retries until cancelled
    let fut = advertiserNode.startAdvertising(registrarNode)
    let gap = await log.retryGap()
    check gap >= floor
    check gap < MinTicketWait

    await fut.cancelAndWait()

  test "ticketWait is tWaitFor, capped at advertExpiry":
    let config = ServiceDiscoveryConfig.new(advertExpiry = 10.secs)
    check:
      # A tWaitFor between MinTicketWait and advertExpiry is kept.
      ticketWait(config, 3.secs) == 3.secs
      # A longer tWaitFor is cut to advertExpiry.
      ticketWait(config, 11.secs) == 10.secs
