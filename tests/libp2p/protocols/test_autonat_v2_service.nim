# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos
import
  ../../../libp2p/[
    builders,
    switch,
    address_manager,
    services/hpservice,
    services/autorelayservice,
    protocols/connectivity/relay/relay,
    protocols/connectivity/relay/client,
    protocols/connectivity/autonatv2/types,
    protocols/connectivity/autonatv2/service,
    protocols/connectivity/autonatv2/mockclient,
    utils/future,
  ]
import ../../tools/[unittest, futures, crypto, multiaddress]

const VerifyInterval = 50.milliseconds

proc createSwitch(minCount = DefaultObservedAddrMinCount, relay: Relay = nil): Switch =
  return SwitchBuilder
    .new()
    .withRng(rng())
    .withAddresses(@[TcpWildcardAddress])
    .withWildcardResolver(false)
    .withTcpTransport()
    .withYamux()
    .withNoise()
    .withAddressManager(
      AddressManagerConfig(verifyInterval: VerifyInterval, minCount: minCount)
    )
    .withCircuitRelay(relay)
    .withAutonatV2Server()
    .build()

proc startAutonatSwitch(switch: Switch, service: AutonatV2Service) {.async.} =
  await switch.start()
  await service.start(switch)

proc stopAutonatSwitch(switch: Switch, service: AutonatV2Service) {.async.} =
  try:
    await service.stop(switch)
  finally:
    await switch.stop()

proc mockResponse(reachability: NetworkReachability): AutonatV2Response =
  let dialStatus =
    if reachability == Reachable: DialStatus.Ok else: DialStatus.EDialError
  AutonatV2Response(
    reachability: reachability,
    dialResp: DialResponse(
      status: ResponseStatus.Ok,
      dialStatus: Opt.some(dialStatus),
      addrIdx: Opt.some(0.AddrIdx),
    ),
  )

type DelayedClientMock = ref object of AutonatV2ClientMock
  delay: Duration

method sendDialRequest(
    self: DelayedClientMock, pid: PeerId, testAddrs: seq[MultiAddress]
): Future[AutonatV2Response] {.
    async: (raises: [AutonatV2Error, CancelledError, DialFailedError, LPStreamError])
.} =
  await sleepAsync(self.delay)
  await procCall AutonatV2ClientMock(self).sendDialRequest(pid, testAddrs)

proc newService(
    reachability: NetworkReachability,
    expectedDials = 1,
    config: AutonatV2ServiceConfig = AutonatV2ServiceConfig.new(),
): (AutonatV2Service, AutonatV2ClientMock) =
  let client =
    AutonatV2ClientMock.new(mockResponse(reachability), expectedDials = expectedDials)
  (AutonatV2Service.new(client = client, config = config), client)

proc awaitReachability(
    service: AutonatV2Service, expected: NetworkReachability
): Future[void] =
  let fut = newFuture[void]()
  discard service.reachabilityObservers.add(
    proc(
        reachability: NetworkReachability,
        confidence: Opt[float],
        dialBackAddr: Opt[MultiAddress],
    ) {.async: (raises: [CancelledError]).} =
      if reachability == expected:
        fut.completeOnce()
  )
  fut

suite "AutonatV2 Service":
  var observerAddress: ObserverAddress
  teardown:
    checkTrackers()

  asyncTest "reachability is unknown before the switch starts":
    let (service, _) = newService(Reachable)
    discard createSwitch()
    check service.networkReachability == NetworkReachability.Unknown

  asyncTest "a confirmed candidate makes the node reachable and notifies every subscriber":
    let
      (service, _) = newService(Reachable)
      switch = createSwitch()
      peer = createSwitch()
      first = service.awaitReachability(Reachable)
      second = service.awaitReachability(Reachable)

    await allFuturesRaising(startAutonatSwitch(switch, service), peer.start())
    defer:
      await allFuturesRaising(stopAutonatSwitch(switch, service), peer.stop())
    await switch.connect(peer)

    await first
    await second

    check:
      service.networkReachability == Reachable
      switch.addressManager.confirmedAddrs().len > 0

  asyncTest "v2 dial-back results withdraw and restore a live relay reservation":
    let reservationAvailable = newAsyncEvent()
    proc onReservation(addresses: seq[MultiAddress]) =
      if addresses.len > 0:
        reservationAvailable.fire()

    let
      (service, client) = newService(
        NotReachable, config = AutonatV2ServiceConfig.new(negativeQuorum = 1)
      )
      relayClient = RelayClient.new()
      node = createSwitch(relay = relayClient)
      peer = createSwitch(relay = Relay.new())
      autoRelay = AutoRelayService.new(1, relayClient, onReservation, rng())
      hp = HPService.withObservers(service.reachabilityObservers, autoRelay)
    await allFuturesRaising(startAutonatSwitch(node, service), peer.start())
    defer:
      await hp.stop(node)
      await allFuturesRaising(stopAutonatSwitch(node, service), peer.stop())
    let negative = service.awaitReachability(NotReachable)
    await node.connect(peer)
    await negative

    # A subscriber joining after the verdict must act without another probe.
    await hp.start(node)
    await hp.start(node)
    await reservationAvailable.wait().wait(5.seconds)
    check autoRelay.getAddresses()[0] in node.peerAddrs
    let circuit = autoRelay.getAddresses()[0]
    reservationAvailable.clear()
    client.response = mockResponse(Reachable)
    checkUntilTimeout:
      service.networkReachability == Reachable
      not autoRelay.isRunning()
      circuit notin node.peerAddrs

    client.response = mockResponse(NotReachable)
    await reservationAvailable.wait().wait(5.seconds)
    check:
      service.networkReachability == NotReachable
      autoRelay.isRunning()
      circuit in node.peerAddrs
    await hp.stop(node)
    check circuit notin node.peerAddrs
    await service.reachabilityObservers.notify(NotReachable, Opt.none(float))
    check not autoRelay.isRunning()

  asyncTest "three negative servers drop the public address and keep the LAN ones":
    let
      (service, _) = newService(NotReachable)
      switch = createSwitch()
      peer1 = createSwitch()
      peer2 = createSwitch()
      peer3 = createSwitch()
      notified = service.awaitReachability(NotReachable)
      publicAddr = ma("/ip4/1.2.3.4/tcp/4040")

    await allFuturesRaising(
      startAutonatSwitch(switch, service), peer1.start(), peer2.start(), peer3.start()
    )
    defer:
      await allFuturesRaising(
        stopAutonatSwitch(switch, service), peer1.stop(), peer2.stop(), peer3.stop()
      )
    switch.addressManager.add(publicAddr, AddrSource.Upnp)
    await switch.connect(peer1)
    await switch.connect(peer2)
    await switch.connect(peer3)

    await notified

    checkUntilTimeout:
      service.networkReachability == NotReachable
      switch.addressManager.confirmedAddrs().len == 0
      publicAddr notin switch.peerAddrs
      switch.peerAddrs.len > 0

  asyncTest "a configured quorum of one allows one server to mark addresses unreachable":
    let
      (service, _) = newService(
        NotReachable, config = AutonatV2ServiceConfig.new(negativeQuorum = 1)
      )
      switch = createSwitch()
      peer = createSwitch()
      notified = service.awaitReachability(NotReachable)
      publicAddr = ma("/ip4/1.2.3.4/tcp/4040")

    await allFuturesRaising(startAutonatSwitch(switch, service), peer.start())
    defer:
      await allFuturesRaising(stopAutonatSwitch(switch, service), peer.stop())
    switch.addressManager.add(publicAddr, AddrSource.Upnp)
    await switch.connect(peer)
    await notified

    checkUntilTimeout:
      service.networkReachability == NotReachable
      publicAddr notin switch.peerAddrs

  asyncTest "one negative server cannot withdraw a confirmed public address":
    let
      (service, client) = newService(Reachable)
      switch = createSwitch()
      peer = createSwitch()
      publicAddr = ma("/ip4/1.2.3.4/tcp/4040")

    await allFuturesRaising(startAutonatSwitch(switch, service), peer.start())
    defer:
      await allFuturesRaising(stopAutonatSwitch(switch, service), peer.stop())
    switch.addressManager.add(publicAddr, AddrSource.Upnp)
    await switch.connect(peer)

    checkUntilTimeout:
      publicAddr in switch.addressManager.confirmedAddrs()
      publicAddr in switch.peerAddrs

    let previousDials = client.dials
    client.response = mockResponse(NotReachable)
    checkUntilTimeout:
      client.dials >= previousDials + 3 * switch.addressManager.candidates().len

    await switch.refreshAddresses()
    check:
      service.networkReachability == Reachable
      publicAddr in switch.addressManager.confirmedAddrs()
      publicAddr in switch.peerAddrs

  asyncTest "an unknown verdict changes nothing and notifies nobody":
    let
      (service, _) = newService(Unknown)
      switch = createSwitch()
      peer = createSwitch()

    discard service.reachabilityObservers.add(
      proc(
          reachability: NetworkReachability,
          confidence: Opt[float],
          dialBackAddr: Opt[MultiAddress],
      ) {.async: (raises: [CancelledError]).} =
        fail()
    )

    await allFuturesRaising(startAutonatSwitch(switch, service), peer.start())
    defer:
      await allFuturesRaising(stopAutonatSwitch(switch, service), peer.stop())
    await switch.connect(peer)

    await sleepAsync(VerifyInterval * 4)
    check service.networkReachability == NetworkReachability.Unknown

  asyncTest "a node which becomes reachable later notifies both changes":
    let
      (service, client) = newService(NotReachable, expectedDials = 2)
      switch = createSwitch()
      peer = createSwitch()
      peer2 = createSwitch()
      peer3 = createSwitch()
      notReachable = service.awaitReachability(NotReachable)
      reachable = service.awaitReachability(Reachable)

    await allFuturesRaising(
      startAutonatSwitch(switch, service), peer.start(), peer2.start(), peer3.start()
    )
    defer:
      await allFuturesRaising(
        stopAutonatSwitch(switch, service), peer.stop(), peer2.stop(), peer3.stop()
      )
    await switch.connect(peer)
    await switch.connect(peer2)
    await switch.connect(peer3)

    await notReachable
    client.response = mockResponse(Reachable)
    await reachable

    check service.networkReachability == Reachable

  asyncTest "an observed address becomes a verified candidate when derivation is on":
    let
      (service, _) = newService(
        Reachable, config = AutonatV2ServiceConfig.new(enableDialableCandidates = true)
      )
      switch = createSwitch(minCount = 3)
      peer = createSwitch()
      notified = service.awaitReachability(Reachable)

    await allFuturesRaising(startAutonatSwitch(switch, service), peer.start())
    defer:
      await allFuturesRaising(stopAutonatSwitch(switch, service), peer.stop())
    await switch.connect(peer)

    let observedAddr = ma("/ip4/8.8.8.8/tcp/4040")
    for _ in 0 ..< 3:
      check switch.addressManager.addObservation(
        PeerId.random(), observedAddr, observerAddress.observerAddr()
      )

    await notified

    checkUntilTimeout:
      observedAddr in switch.addressManager.confirmedAddrs()

  asyncTest "no candidate is derived from observations by default":
    let
      (service, _) = newService(Reachable)
      switch = createSwitch(minCount = 3)
      peer = createSwitch()
      notified = service.awaitReachability(Reachable)

    await allFuturesRaising(startAutonatSwitch(switch, service), peer.start())
    defer:
      await allFuturesRaising(stopAutonatSwitch(switch, service), peer.stop())
    await switch.connect(peer)

    let observedAddr = ma("/ip4/8.8.8.8/tcp/4040")
    for _ in 0 ..< 3:
      check switch.addressManager.addObservation(
        PeerId.random(), observedAddr, observerAddress.observerAddr()
      )

    await notified
    await sleepAsync(VerifyInterval * 4)

    check observedAddr notin switch.addressManager.confirmedAddrs()

  asyncTest "the schedule interval does not cancel a valid dial request":
    let
      interval = 10.milliseconds
      client = DelayedClientMock(
        delay: interval * 4,
        response: mockResponse(Reachable),
        finished: newFuture[void](),
      )
      service = AutonatV2Service.new(
        client = client,
        config = AutonatV2ServiceConfig.new(scheduleInterval = Opt.some(interval)),
      )
      switch = createSwitch()
      peer = createSwitch()

    await allFuturesRaising(startAutonatSwitch(switch, service), peer.start())
    defer:
      await allFuturesRaising(stopAutonatSwitch(switch, service), peer.stop())
    await switch.connect(peer)

    checkUntilTimeout:
      service.networkReachability == Reachable

  asyncTest "a peer which dialed us triggers no verification":
    let
      (service, client) = newService(Reachable)
      switch = createSwitch()
      peer = createSwitch()

    await allFuturesRaising(startAutonatSwitch(switch, service), peer.start())
    defer:
      await allFuturesRaising(stopAutonatSwitch(switch, service), peer.stop())
    await peer.connect(switch)

    await sleepAsync(VerifyInterval * 4)

    check:
      client.dials == 0
      service.networkReachability == NetworkReachability.Unknown
