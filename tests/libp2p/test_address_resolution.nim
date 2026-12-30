# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos, results
import
  ../../libp2p/
    [address_manager, peerinfo, switch, protocols/protocol, stream/connection]
import ../tools/[unittest, switch_builder, multiaddress, lifecycle]

type AddressConsumerProtocol = ref object of LPProtocol
  localPeerInfo: LocalPeerInfo
  observed: seq[MultiAddress]

method start*(self: AddressConsumerProtocol) {.async: (raises: [CancelledError]).} =
  self.observed = self.localPeerInfo.current().addrs
  await procCall start(LPProtocol(self))

type MappingService = ref object of Service
  mapper: AddressMapper
  calls: int
  released: bool
  fail: bool
  preview: bool
  previewWasStale: bool
  gate: AsyncEvent
  entered: AsyncEvent

method start*(
    self: MappingService, switch: Switch
) {.async: (raises: [CancelledError, LPError]).} =
  switch.addressManager.addMapper(self.mapper, AddrSource.PortMapped)
  await switch.refreshAddresses()
  if self.preview:
    await stepsAsync(1)
    var bound: seq[MultiAddress]
    for transport in switch.transports:
      if transport.running:
        bound &= transport.addrs
    switch.addressManager.setBoundAddrs(bound)
    self.previewWasStale = (await switch.addressManager.resolve()).stale
  if not self.entered.isNil():
    self.entered.fire()
    await self.gate.wait()
  if self.fail:
    raise newException(LPError, "test service startup failed")

method stop*(
    self: MappingService, switch: Switch
) {.async: (raises: [CancelledError]).} =
  switch.addressManager.removeMapper(self.mapper)
  await switch.refreshAddresses()
  self.released = true

proc mappingService(address: MultiAddress): MappingService =
  let service = MappingService()
  service.mapper = proc(
      input: seq[MultiAddress]
  ): Future[seq[MultiAddress]] {.async: (raises: [CancelledError]).} =
    inc service.calls
    input & @[address]
  service

suite "Explicit address resolution":
  teardown:
    checkTrackers()

  test "Switch publishes addresses to registered observers":
    let switch = makeStandardSwitch(ma("/memorytransport/*"))
    let first = @[ma("/ip4/1.2.3.4/tcp/4")]
    let second = @[ma("/ip4/5.6.7.8/tcp/8")]
    var observed: seq[seq[MultiAddress]]
    let observer: PeerInfoObserver = proc(peer: PeerInfo, kind: PeerInfoChangeKind) =
      if kind == PeerInfoChangeKind.AddressesChanged:
        observed.add(peer.addrs)

    switch.addPeerInfoObserver(observer)
    check switch.publishAddresses(first).get()
    check not switch.publishAddresses(first).get()
    check observed == @[first]
    switch.removePeerInfoObserver(observer)
    check switch.publishAddresses(second).get()
    check switch.peerAddrs == second
    check observed == @[first]

  asyncTest "input changes discard suspended passes without derived state":
    let manager = AddressManager.new()
    startAndDeferStop(manager)
    let gate = newAsyncEvent()
    let mapper: AddressMapper = proc(
        input: seq[MultiAddress]
    ): Future[seq[MultiAddress]] {.async: (raises: [CancelledError]).} =
      await gate.wait()
      input & @[ma("/ip4/1.2.3.4/tcp/4")]
    manager.setBoundAddrs(@[ma("/ip4/127.0.0.1/tcp/1")])
    manager.addMapper(mapper, AddrSource.Upnp)
    let revision = manager.revision
    let pending = manager.resolve()
    manager.setAnnouncedAddrs(@[ma("/ip4/5.6.7.8/tcp/8")])
    gate.fire()
    let stale = await pending
    check:
      stale.stale
      stale.revision == revision
      manager.candidates().len == 0
    let current = await manager.resolve()
    check:
      not current.stale
      current.addrs == manager.announcedAddrs

  asyncTest "mapper passes are serialized even for unpublished resolutions":
    let manager = AddressManager.new()
    startAndDeferStop(manager)
    let entered = newAsyncEvent()
    let gate = newAsyncEvent()
    var active, maxActive: int
    manager.addMapper(
      proc(
          input: seq[MultiAddress]
      ): Future[seq[MultiAddress]] {.async: (raises: [CancelledError]).} =
        inc active
        maxActive = max(maxActive, active)
        entered.fire()
        await gate.wait()
        dec active
        input,
      AddrSource.Upnp,
    )
    let first = manager.resolve()
    await entered.wait()
    let second = manager.resolve()
    check:
      active == 1
      not second.finished()
    gate.fire()
    check not (await first).stale
    check not (await second).stale
    check maxActive == 1

  asyncTest "shutdown invalidates active and queued passes and suppresses notifications":
    let manager = AddressManager.new()
    startAndDeferStop(manager)
    let gate = newAsyncEvent()
    var calls, notifications: int
    manager.onReachabilityChange = proc(
        value: NetworkReachability
    ) {.async: (raises: [CancelledError]).} =
      inc notifications
    manager.addMapper(
      proc(
          input: seq[MultiAddress]
      ): Future[seq[MultiAddress]] {.async: (raises: [CancelledError]).} =
        inc calls
        await gate.wait()
        input,
      AddrSource.Upnp,
    )
    let first = manager.resolve()
    let queued = manager.resolve()
    let revision = manager.revision
    manager.beginShutdown()
    manager.setAnnouncedAddrs(@[ma("/ip4/5.6.7.8/tcp/8")])
    gate.fire()
    check (await first).stale
    check (await queued).stale
    check (await manager.resolve()).stale
    check:
      manager.revision > revision
      calls == 1
      notifications == 0
      manager.candidates().len == 0

  asyncTest "Switch publishes one initial snapshot and none during teardown":
    let switch = makeStandardSwitch(ma("/memorytransport/*"))
    let first = mappingService(ma("/ip4/1.2.3.4/tcp/4"))
    let second = mappingService(ma("/ip4/5.6.7.8/tcp/8"))
    switch.services.add(first)
    switch.services.add(second)
    var publications: int
    switch.addPeerInfoObserver(
      proc(peer: PeerInfo, kind: PeerInfoChangeKind) =
        if kind == PeerInfoChangeKind.AddressesChanged:
          inc publications
    )
    await switch.start()
    check:
      publications == 1
      first.calls == 1
      second.calls == 1
      switch.peerAddrs.len == switch.addressManager.boundAddrs.len + 2
    let revision = switch.addressManager.revision
    await switch.stop()
    check:
      publications == 1
      first.released
      second.released
    await switch.start()
    check switch.addressManager.revision > revision
    await switch.stop()

  asyncTest "failed startup publishes no partial snapshot and releases resources":
    let switch = makeStandardSwitch(ma("/memorytransport/*"))
    let service = mappingService(ma("/ip4/1.2.3.4/tcp/4"))
    service.fail = true
    switch.services.add(service)
    var publications: int
    switch.addPeerInfoObserver(
      proc(peer: PeerInfo, kind: PeerInfoChangeKind) =
        if kind == PeerInfoChangeKind.AddressesChanged:
          inc publications
    )
    expect LPError:
      await switch.start()
    check:
      publications == 0
      service.released
      service.calls == 0
      switch.addressManager.shuttingDown

  asyncTest "startup dependencies can resolve without publishing an intermediate snapshot":
    let switch = makeStandardSwitch(ma("/memorytransport/*"))
    let service = mappingService(ma("/ip4/1.2.3.4/tcp/4"))
    service.preview = true
    service.entered = newAsyncEvent()
    service.gate = newAsyncEvent()
    switch.services.add(service)
    var publications: int
    switch.addPeerInfoObserver(
      proc(peer: PeerInfo, kind: PeerInfoChangeKind) =
        if kind == PeerInfoChangeKind.AddressesChanged:
          inc publications
    )
    let pending = switch.start()
    await service.entered.wait()
    check:
      publications == 0
      service.calls == 1
      not service.previewWasStale
    service.gate.fire()
    await pending
    check:
      publications == 1
      service.calls == 2
    await switch.stop()

  asyncTest "cancelled startup releases resources and permits retry without publication":
    let switch = makeStandardSwitch(ma("/memorytransport/*"))
    let service = mappingService(ma("/ip4/1.2.3.4/tcp/4"))
    service.entered = newAsyncEvent()
    service.gate = newAsyncEvent()
    switch.services.add(service)
    var publications: int
    switch.addPeerInfoObserver(
      proc(peer: PeerInfo, kind: PeerInfoChangeKind) =
        if kind == PeerInfoChangeKind.AddressesChanged:
          inc publications
    )
    let pending = switch.start()
    await service.entered.wait()
    await pending.cancelAndWait()
    check:
      publications == 0
      service.released
      switch.addressManager.shuttingDown
    service.gate.fire()
    startAndDeferStop(@[switch])
    check publications == 1

  asyncTest "announcements override mapped output and still pass through address policy":
    let manager = AddressManager.new()
    startAndDeferStop(manager)
    let publicAddr = ma("/ip4/8.8.8.8/tcp/8")
    let privateAddr = ma("/ip4/192.168.1.2/tcp/8")
    let service = mappingService(ma("/ip4/1.2.3.4/tcp/4"))
    manager.setBoundAddrs(@[ma("/ip4/127.0.0.1/tcp/1")])
    manager.setAnnouncedAddrs(@[publicAddr, privateAddr])
    manager.addMapper(service.mapper, AddrSource.Upnp)
    manager.setAddressPolicy(publicRoutableAddressPolicy)
    let resolution = await manager.resolve()
    check:
      resolution.addrs == @[publicAddr]
      service.calls == 1

  asyncTest "all input categories invalidate a suspended mapper":
    for mutation in 0 .. 7:
      let manager = AddressManager.new()
      startAndDeferStop(manager)
      let gate = newAsyncEvent()
      let listenAddr = ma("/ip4/127.0.0.1/tcp/1")
      let mappedAddr = ma("/ip4/1.2.3.4/tcp/4")
      manager.setBoundAddrs(@[listenAddr])
      manager.add(listenAddr, AddrSource.Listen)
      let mapper: AddressMapper = proc(
          input: seq[MultiAddress]
      ): Future[seq[MultiAddress]] {.async: (raises: [CancelledError]).} =
        await gate.wait()
        @[mappedAddr]
      manager.addMapper(mapper, AddrSource.Upnp)
      let revision = manager.revision
      let pending = manager.resolve()
      case mutation
      of 0:
        manager.setListenAddrs(@[mappedAddr])
      of 1:
        manager.setBoundAddrs(@[mappedAddr])
      of 2:
        manager.setAnnouncedAddrs(@[mappedAddr])
      of 3:
        manager.setAddressPolicy(publicRoutableAddressPolicy)
      of 4:
        manager.addMapper(mapper, AddrSource.NatPmp)
      of 5:
        manager.removeMapper(mapper)
      of 6:
        manager.networkInterfaceProvider = nil
      else:
        manager.invalidate()
      gate.fire()
      let resolution = await pending
      check:
        resolution.stale
        resolution.revision == revision
        manager.revision > revision
      for candidate in manager.candidates():
        check candidate.address != mappedAddr

  asyncTest "startup resolution defers reachability notifications":
    let manager = AddressManager.new()
    manager.start(deferReachability = true)
    defer:
      manager.stop()
    var notifications: int
    manager.onReachabilityChange = proc(
        value: NetworkReachability
    ) {.async: (raises: [CancelledError]).} =
      inc notifications
    let address = ma("/ip4/8.8.8.8/tcp/8")
    manager.add(address, AddrSource.Listen)
    manager.update(address, AddrState.Confirmed)
    check not (await manager.resolve()).stale
    check notifications == 0
    manager.enableReachabilityNotifications()
    check notifications == 1

  asyncTest "a queued refresh does not repeat a completed stale-result retry":
    let switch = makeStandardSwitch(ma("/memorytransport/*"))
    startAndDeferStop(@[switch])
    let gate = newAsyncEvent()
    let entered = newAsyncEvent()
    var calls: int
    switch.addressManager.addMapper(
      proc(
          input: seq[MultiAddress]
      ): Future[seq[MultiAddress]] {.async: (raises: [CancelledError]).} =
        inc calls
        entered.fire()
        await gate.wait()
        input,
      AddrSource.Upnp,
    )
    let pending = switch.refreshAddresses()
    await entered.wait()
    switch.addressManager.setAnnouncedAddrs(@[ma("/ip4/1.2.3.4/tcp/4")])
    gate.fire()
    await pending
    check calls == 2

  asyncTest "candidate changes during refresh publish before a follow-up pass":
    let switch = makeStandardSwitch(ma("/memorytransport/*"))
    startAndDeferStop(@[switch])
    let
      gate = newAsyncEvent()
      entered = newAsyncEvent()
      candidate = ma("/ip4/8.8.8.8/tcp/1234")
    var calls: int
    switch.addressManager.addMapper(
      proc(
          input: seq[MultiAddress]
      ): Future[seq[MultiAddress]] {.async: (raises: [CancelledError]).} =
        inc calls
        entered.fire()
        await gate.wait()
        input,
      AddrSource.Upnp,
    )
    let pending = switch.refreshAddresses()
    await entered.wait()
    entered.clear()
    switch.addressManager.add(candidate, AddrSource.Listen)
    # release only the first pass, so the second pass blocks on the gate
    gate.fire()
    gate.clear()
    await entered.wait()
    check calls == 2
    check candidate in switch.peerAddrs
    gate.fire()
    await pending
    checkUntilTimeout:
      switch.localPeerInfo.addressRevision == switch.addressManager.revision

  asyncTest "explicit refresh sees external mapper changes":
    let switch = makeStandardSwitch(ma("/memorytransport/*"))
    startAndDeferStop(@[switch])
    let extra = ma("/ip4/8.8.8.8/tcp/99")
    var includeExtra = false
    switch.addressManager.addMapper(
      proc(
          input: seq[MultiAddress]
      ): Future[seq[MultiAddress]] {.async: (raises: [CancelledError]).} =
        if includeExtra:
          input & @[extra]
        else:
          input,
      AddrSource.PortMapped,
    )
    await switch.refreshAddresses()
    check extra notin switch.peerAddrs
    includeExtra = true
    await switch.refreshAddresses()
    check extra in switch.peerAddrs

  asyncTest "cancelling a refresh caller leaves the shared worker running":
    let switch = makeStandardSwitch(ma("/memorytransport/*"))
    startAndDeferStop(@[switch])
    let
      entered = newAsyncEvent()
      gate = newAsyncEvent()
      extra = ma("/ip4/8.8.8.8/tcp/98")
    switch.addressManager.addMapper(
      proc(
          input: seq[MultiAddress]
      ): Future[seq[MultiAddress]] {.async: (raises: [CancelledError]).} =
        entered.fire()
        await gate.wait()
        input & @[extra],
      AddrSource.PortMapped,
    )
    let pending = switch.refreshAddresses()
    await entered.wait()
    let other = switch.refreshAddresses()
    await pending.cancelAndWait()
    check pending.cancelled()
    check not other.finished()
    gate.fire()
    await other
    check extra in switch.peerAddrs

  asyncTest "an unpublished resolution does not consume a pending publication":
    let switch = makeStandardSwitch(ma("/memorytransport/*"))
    startAndDeferStop(@[switch])
    let announced = @[ma("/ip4/1.2.3.4/tcp/4")]
    switch.addressManager.setAnnouncedAddrs(announced)
    check not (await switch.addressManager.resolve()).stale
    checkUntilTimeout:
      switch.peerAddrs == announced
      switch.localPeerInfo.addressRevision == switch.addressManager.revision

  asyncTest "refresh before startup defers publication":
    let switch = makeStandardSwitch(ma("/memorytransport/*"))
    await switch.refreshAddresses()
    check:
      switch.peerAddrs.len == 0
      switch.localPeerInfo.addressRevision < switch.addressManager.revision
      not switch.addressManager.isRunning

  asyncTest "protocol startup sees the final initial publication":
    let switch = makeStandardSwitch(ma("/memorytransport/*"))
    let protocol = AddressConsumerProtocol(localPeerInfo: switch.localPeerInfo)
    protocol.codec = ProtoCodec("/test/address-consumer/1.0.0")
    protocol.handler = proc(
        stream: Stream, proto: ProtoCodec
    ) {.async: (raises: [CancelledError]).} =
      discard

    switch.mount(protocol)
    startAndDeferStop(@[switch])

    check:
      protocol.observed.len > 0
      protocol.observed == switch.peerAddrs
      protocol.observed == switch.addressManager.boundAddrs
