# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## The switch is the core of libp2p, which brings together the
## transports, the connection manager, the upgrader and other
## parts to allow programs to use libp2p

{.push raises: [].}

import std/[options, tables, sequtils, sets]
import chronos, chronicles, metrics

import
  stream/connection,
  transports/transport,
  upgrademngrs/upgrade,
  multistream,
  multiaddress,
  protocols/protocol,
  protocols/identify,
  peerinfo,
  local_peer_info,
  connmanager,
  upgrademngrs/muxedupgrade,
  nameresolving/nameresolver,
  peerid,
  peerstore,
  errors,
  results,
  dialer,
  address_manager,
  observedaddrmanager,
  utils/future,
  crypto/[crypto, rng]

export
  connmanager, upgrade, dialer, peerstore, address_manager, observedaddrmanager,
  local_peer_info

logScope:
  topics = "libp2p switch"

const
  ConcurrentUpgrades* = 32
  MaxRejectedConnectionCloses = ConcurrentUpgrades
  UpgradeTimeout* = 30.seconds
  IncomingUpgradeTimeout* = 10.seconds
  MaxPendingUpgradesPerSource = 8

when defined(libp2p_testing):
  export MaxPendingUpgradesPerSource

# a Switch built field by field, as TorSwitch and SwitchStub do, must copy it
const MissingAddressManager = "switch has no AddressManager"

type
  Switch* = ref object of Dial
    localPeerInfo*: LocalPeerInfo
    connManager*: ConnManager
    transports*: seq[Transport]
    muxedUpgrade*: MuxedUpgrade
    ms*: MultistreamSelect
    startFuts: seq[Future[void]]
    acceptFuts: seq[Future[void]]
    upgradeFuts: seq[Future[void]]
    pendingUpgrades: int
    pendingUpgradesBySource: Table[string, int]
    rejectedConnCloseFuts: seq[Future[void]]
    dialer*: Dialer
    peerStore*: PeerStore
    nameResolver*: NameResolver
    addressManager*: AddressManager
    forgetObservationHandler: PeerEventHandler
    addressRefreshFut: Future[void]
    startingAddresses: bool
    started: bool
    stopping: bool
    services*: seq[Service]
    rng*: Rng

  UpgradeError* = object of LPError

  Service* = ref object of RootObj
    ## Service is internal component of Switch. Service is automatically started and stopped
    ## when the Switch starts and stops.

method start*(
    self: Service, switch: Switch
) {.base, async: (raises: [CancelledError, LPError]).} =
  raiseAssert "[Service.start] abstract method not implemented!"

method stop*(
    self: Service, switch: Switch
) {.base, async: (raises: [CancelledError]).} =
  raiseAssert "[Service.stop] abstract method not implemented!"

proc peerInfo*(s: Switch): PeerInfo =
  s.localPeerInfo.current()

proc peerId*(s: Switch): PeerId =
  s.localPeerInfo.peerId()

proc publicKey*(s: Switch): PublicKey =
  s.localPeerInfo.publicKey()

proc privateKey*(s: Switch): PrivateKey =
  s.localPeerInfo.privateKey()

proc peerAddrs*(s: Switch): seq[MultiAddress] =
  s.localPeerInfo.peerAddrs()

proc publishAddresses*(s: Switch, addrs: seq[MultiAddress]): LPResult[bool] =
  ## Replace the currently published addresses. A later address resolution
  ## can replace them again.
  s.localPeerInfo.publishAddresses(
    AddressResolution(revision: s.localPeerInfo.addressRevision, addrs: addrs)
  )

proc addPeerInfoObserver*(s: Switch, observer: PeerInfoObserver) =
  s.localPeerInfo.addObserver(observer)

proc removePeerInfoObserver*(s: Switch, observer: PeerInfoObserver) =
  s.localPeerInfo.removeObserver(observer)

proc observedAddrManager*(
    s: Switch
): AddressManager {.deprecated: "use switch.addressManager".} =
  s.addressManager

proc addConnEventHandler*(s: Switch, handler: ConnEventHandler, kind: ConnEventKind) =
  ## Adds a ConnEventHandler, which will be triggered when
  ## a connection to a peer is created or dropped.
  ## There may be multiple connections per peer.
  ##
  ## The handler should not raise.
  s.connManager.addConnEventHandler(handler, kind)

proc removeConnEventHandler*(
    s: Switch, handler: ConnEventHandler, kind: ConnEventKind
) =
  s.connManager.removeConnEventHandler(handler, kind)

proc addPeerEventHandler*(s: Switch, handler: PeerEventHandler, kind: PeerEventKind) =
  ## Adds a PeerEventHandler, which will be triggered when
  ## a peer connects or disconnects from us.
  ##
  ## The handler should not raise.
  s.connManager.addPeerEventHandler(handler, kind)

proc removePeerEventHandler*(
    s: Switch, handler: PeerEventHandler, kind: PeerEventKind
) =
  s.connManager.removePeerEventHandler(handler, kind)

method addTransport*(s: Switch, t: Transport) =
  s.transports &= t
  s.dialer.addTransport(t)

proc connectedPeers*(s: Switch, dir: Direction): seq[PeerId] =
  s.connManager.connectedPeers(dir)

proc connectedPeers*(s: Switch): seq[PeerId] =
  ## Peers with at least one connection, in either direction.
  s.connManager.connectedPeers()

proc isConnected*(s: Switch, peerId: PeerId): bool =
  ## returns true if the peer has one or more
  ## associated connections
  ##

  peerId in s.connManager

proc isConnected*(s: Switch, peerInfo: PeerInfo): bool =
  ## Returns true if `peerInfo` has one or more associated connections.

  s.isConnected(peerInfo.peerId)

proc isConnected*(s, other: Switch): bool =
  ## Returns true if `other` has one or more associated connections.

  s.isConnected(other.peerInfo)

proc disconnect*(s: Switch, peerId: PeerId) {.async: (raises: [CancelledError]).} =
  ## Disconnect from a peer, waiting for the connection(s) to be dropped
  await s.connManager.dropPeer(peerId)

proc disconnect*(s: Switch, peerInfo: PeerInfo) {.async: (raises: [CancelledError]).} =
  ## Disconnect from a peer described by `peerInfo`.

  await s.disconnect(peerInfo.peerId)

proc disconnect*(s, other: Switch) {.async: (raises: [CancelledError]).} =
  ## Disconnect from another switch.

  await s.disconnect(other.peerInfo)

method connect*(
    s: Switch,
    peerId: PeerId,
    addrs: seq[MultiAddress],
    forceDial = false,
    reuseConnection = true,
    dir = Direction.Out,
    bypassBackoff = false,
): Future[void] {.async: (raises: [DialFailedError, CancelledError], raw: true).} =
  ## Connects to a peer without opening a stream to it

  s.dialer.connect(peerId, addrs, forceDial, reuseConnection, dir, bypassBackoff)

method connect*(
    s: Switch,
    peerInfo: PeerInfo,
    forceDial = false,
    reuseConnection = true,
    dir = Direction.Out,
): Future[void] {.base, async: (raises: [DialFailedError, CancelledError], raw: true).} =
  ## Connects to a peer described by `peerInfo` without opening a stream to it

  s.connect(peerInfo.peerId, peerInfo.addrs, forceDial, reuseConnection, dir)

method connect*(
    s, other: Switch, forceDial = false, reuseConnection = true, dir = Direction.Out
): Future[void] {.base, async: (raises: [DialFailedError, CancelledError], raw: true).} =
  ## Connects to another switch without opening a stream to it

  s.connect(other.peerInfo, forceDial, reuseConnection, dir)

method connect*(
    s: Switch, address: MultiAddress, allowUnknownPeerId = false
): Future[PeerId] {.async: (raises: [DialFailedError, CancelledError], raw: true).} =
  ## Connects to a peer and retrieve its PeerId
  ##
  ## If the P2P part is missing from the MA and `allowUnknownPeerId` is set
  ## to true, this will discover the PeerId while connecting. This exposes
  ## you to MiTM attacks, so it shouldn't be used without care!

  s.dialer.connect(address, allowUnknownPeerId)

method dial*(
    s: Switch, peerId: PeerId, protos: seq[ProtoCodec]
): Future[Stream] {.async: (raises: [DialFailedError, CancelledError], raw: true).} =
  ## Open a stream to a connected peer with the specified `protos`

  s.dialer.dial(peerId, protos)

proc dial*(
    s: Switch, peerId: PeerId, proto: ProtoCodec
): Future[Stream] {.async: (raises: [DialFailedError, CancelledError], raw: true).} =
  ## Open a stream to a connected peer with the specified `proto`

  dial(s, peerId, @[proto])

method dial*(
    s: Switch,
    peerId: PeerId,
    addrs: seq[MultiAddress],
    protos: seq[ProtoCodec],
    forceDial = false,
): Future[Stream] {.async: (raises: [DialFailedError, CancelledError], raw: true).} =
  ## Connected to a peer and open a stream
  ## with the specified `protos`

  s.dialer.dial(peerId, addrs, protos, forceDial)

method dial*(
    s: Switch, peerInfo: PeerInfo, protos: seq[ProtoCodec], forceDial = false
): Future[Stream] {.
    base, async: (raises: [DialFailedError, CancelledError], raw: true)
.} =
  ## Connects to a peer described by `peerInfo` and opens a stream with `protos`

  s.dial(peerInfo.peerId, peerInfo.addrs, protos, forceDial)

method dial*(
    s, other: Switch, protos: seq[ProtoCodec], forceDial = false
): Future[Stream] {.
    base, async: (raises: [DialFailedError, CancelledError], raw: true)
.} =
  ## Connects to another switch and opens a stream with the specified `protos`

  s.dial(other.peerInfo, protos, forceDial)

proc dial*(
    s: Switch, peerId: PeerId, addrs: seq[MultiAddress], proto: ProtoCodec
): Future[Stream] {.async: (raises: [DialFailedError, CancelledError], raw: true).} =
  ## Connected to a peer and open a stream
  ## with the specified `proto`

  dial(s, peerId, addrs, @[proto])

proc dial*(
    s: Switch, peerInfo: PeerInfo, proto: ProtoCodec, forceDial = false
): Future[Stream] {.async: (raises: [DialFailedError, CancelledError], raw: true).} =
  ## Connects to a peer described by `peerInfo` and opens a stream with `proto`

  dial(s, peerInfo.peerId, peerInfo.addrs, @[proto], forceDial)

proc dial*(
    s, other: Switch, proto: ProtoCodec, forceDial = false
): Future[Stream] {.async: (raises: [DialFailedError, CancelledError], raw: true).} =
  ## Connects to another switch and opens a stream with the specified `proto`

  dial(s, other.peerInfo, proto, forceDial)

proc dial*(
    s: Switch, peerId: PeerId, proto: string
): Future[Stream] {.
    deprecated: "use ProtoCodec for protocol IDs",
    async: (raises: [DialFailedError, CancelledError], raw: true)
.} =
  s.dial(peerId, ProtoCodec(proto))

proc dial*(
    s: Switch, peerId: PeerId, protos: seq[string]
): Future[Stream] {.
    deprecated: "use seq[ProtoCodec] for protocol IDs",
    async: (raises: [DialFailedError, CancelledError], raw: true)
.} =
  let codecs = toProtoCodecSeq(protos)
  s.dial(peerId, codecs)

proc dial*(
    s: Switch,
    peerId: PeerId,
    addrs: seq[MultiAddress],
    protos: seq[string],
    forceDial = false,
): Future[Stream] {.
    deprecated: "use seq[ProtoCodec] for protocol IDs",
    async: (raises: [DialFailedError, CancelledError], raw: true)
.} =
  let codecs = toProtoCodecSeq(protos)
  s.dial(peerId, addrs, codecs, forceDial)

proc dial*(
    s: Switch, peerId: PeerId, addrs: seq[MultiAddress], proto: string
): Future[Stream] {.
    deprecated: "use ProtoCodec for protocol IDs",
    async: (raises: [DialFailedError, CancelledError], raw: true)
.} =
  s.dial(peerId, addrs, ProtoCodec(proto))

proc dial*(
    s: Switch, peerInfo: PeerInfo, proto: string, forceDial = false
): Future[Stream] {.
    deprecated: "use ProtoCodec for protocol IDs",
    async: (raises: [DialFailedError, CancelledError], raw: true)
.} =
  s.dial(peerInfo, ProtoCodec(proto), forceDial)

proc dial*(
    s: Switch, peerInfo: PeerInfo, protos: seq[string], forceDial = false
): Future[Stream] {.
    deprecated: "use seq[ProtoCodec] for protocol IDs",
    async: (raises: [DialFailedError, CancelledError], raw: true)
.} =
  let codecs = toProtoCodecSeq(protos)
  s.dial(peerInfo, codecs, forceDial)

proc dial*(
    s, other: Switch, proto: string, forceDial = false
): Future[Stream] {.
    deprecated: "use ProtoCodec for protocol IDs",
    async: (raises: [DialFailedError, CancelledError], raw: true)
.} =
  s.dial(other, ProtoCodec(proto), forceDial)

proc dial*(
    s, other: Switch, protos: seq[string], forceDial = false
): Future[Stream] {.
    deprecated: "use seq[ProtoCodec] for protocol IDs",
    async: (raises: [DialFailedError, CancelledError], raw: true)
.} =
  let codecs = toProtoCodecSeq(protos)
  s.dial(other, codecs, forceDial)

const
  MissingHandlerCause* = "Protocol has to define a handle method or proc"
  MissingCodecCause* = "Protocol has to define a codec string"

proc tryMount*[T: LPProtocol](
    s: Switch, proto: T, matcher: Matcher = nil
): LPResult[void] {.gcsafe, raises: [].} =
  ## mount a protocol to the switch, or return why the protocol is invalid

  if proto.handler.isNil:
    return err(LPResultError.init(MissingHandlerCause))

  if proto.codecs.len == 0 or proto.codec.len == 0:
    return err(LPResultError.init(MissingCodecCause))

  if s.started and not proto.started:
    return err(
      LPResultError.init("Protocol needs to be started when mounting to started Switch")
    )

  s.ms.addHandler(proto, matcher)
  if not proto.unadvertised:
    s.localPeerInfo.addProtocols(proto.codecs)
  ok()

proc mount*[T: LPProtocol](
    s: Switch, proto: T, matcher: Matcher = nil
) {.gcsafe, raises: [LPError].} =
  ## mount a protocol to the switch
  s.tryMount(proto, matcher).onErrorRaise(LPError)

proc codecsToWithdraw(ms: MultistreamSelect, proto: LPProtocol): seq[ProtoCodec] =
  var withdrawn = proto.codecs
  for handler in ms.handlers:
    if not handler.protocol.unadvertised:
      withdrawn.keepItIf(it notin handler.protos)
  return withdrawn

proc unmount*(s: Switch, proto: LPProtocol): bool =
  ## Unregister a protocol handler and withdraw codecs no other handler advertises.
  if not s.ms.removeHandler(proto):
    return false

  s.localPeerInfo.removeProtocols(s.ms.codecsToWithdraw(proto))
  true

proc setAdvertised*(s: Switch, codec: ProtoCodec, advertised: bool) =
  ## Add or drop `codec` in the protocol list that identify sends.
  if (codec in s.peerInfo.protocols) == advertised:
    return

  if advertised:
    s.localPeerInfo.addProtocol(codec)
  else:
    s.localPeerInfo.removeProtocol(codec)

proc setAdvertised*(
    s: Switch, codec: string, advertised: bool
) {.deprecated: "use ProtoCodec for protocol IDs".} =
  s.setAdvertised(ProtoCodec(codec), advertised)

proc upgrader(
    switch: Switch, trans: Transport, conn: RawConn, observer: string
) {.async: (raises: [CancelledError, UpgradeError]).} =
  try:
    let muxed = await trans.upgrade(conn, Opt.none(PeerId)).wait(IncomingUpgradeTimeout)
    (await switch.connManager.storeMuxer(muxed)).onErrorRaise(UpgradeError)
    await switch.peerStore.identify(muxed, conn.transportDir)
    await switch.connManager.triggerPeerEvents(
      muxed.connection.peerId,
      PeerEvent(kind: PeerEventKind.Identified, initiator: false),
    )
  except CancelledError as e:
    raise e
  except CatchableError as e:
    raise newException(UpgradeError, "catchable error upgrader: " & e.msg, e)
  finally:
    # Identify and application callbacks must remain within the pending budget.
    switch.pendingUpgrades.dec()
    if observer.len > 0:
      switch.pendingUpgradesBySource.withValue(observer, pending):
        pending[].dec()
        if pending[] == 0:
          switch.pendingUpgradesBySource.del(observer)

proc upgradeMonitor(
    switch: Switch, trans: Transport, conn: RawConn, observer: string
) {.async: (raises: []).} =
  var upgradeSuccessful = false
  let deadlineFut = sleepAsync(UpgradeTimeout)
  try:
    await switch.upgrader(trans, conn, observer).wait(deadlineFut)
    trace "Incoming connection upgrade completed", conn
    upgradeSuccessful = true
  except CancelledError:
    trace "Incoming connection upgrade canceled", conn
  except AsyncTimeoutError:
    trace "Incoming connection upgrade timed out", conn
    libp2p_failed_upgrades_incoming.inc()
  except UpgradeError as e:
    trace "Incoming connection upgrade failed", err = e.msg, conn
    libp2p_failed_upgrades_incoming.inc()
  finally:
    deadlineFut.cancelSoon()
    if (not upgradeSuccessful) and (not isNil(conn)):
      await conn.close()

proc accept(s: Switch, transport: Transport) {.async: (raises: []).} =
  ## switch accept loop, ran for every transport
  ##
  # Keep pending handshakes below inbound capacity when the cap allows it.
  let pendingLimit =
    min(ConcurrentUpgrades, max(1, s.connManager.maxConnections(Direction.In) div 2))

  info "Transport connection acceptance started", addresses = transport.addrs

  while transport.running:
    var conn: RawConn
    try:
      conn = await transport.accept()

      var observer = ""
      conn.observedAddr.ifValue(address):
        address.getIp().ifValue(ip):
          case ip.family
          of IpAddressFamily.IPv4:
            observer = $ip.address_v4
          of IpAddressFamily.IPv6:
            # Rotating addresses within an IPv6 /56 must not bypass admission.
            observer = $ip.address_v6[0 .. 6]
      # Without an IP, only the global pending budget applies.
      let slot =
        if s.pendingUpgrades >= pendingLimit or (
          observer.len > 0 and
          s.pendingUpgradesBySource.getOrDefault(observer) >= MaxPendingUpgradesPerSource
        ):
          Opt.none(ConnectionSlot)
        else:
          s.connManager.tryGetIncomingSlot()
      if slot.isNone:
        debug "Incoming connection or pending upgrade limit reached", conn
        s.rejectedConnCloseFuts.trackFut(conn.close())
        s.connManager.triggerTrim()
        if s.rejectedConnCloseFuts.len >= MaxRejectedConnectionCloses:
          discard await race(s.rejectedConnCloseFuts)
        continue

      slot.get().trackConnection(conn)
      s.pendingUpgrades.inc()
      if observer.len > 0:
        s.pendingUpgradesBySource.mgetOrPut(observer, 0).inc()

      # set the direction of this bottom level transport
      # in order to be able to consume this information in gossipsub if required
      # gossipsub gives priority to connections we make
      conn.transportDir = Direction.In

      trace "Transport connection accepted", conn
      s.upgradeFuts.trackFut(s.upgradeMonitor(transport, conn, observer))
    except CancelledError:
      return
    except CatchableError as exc:
      error "Accept loop stopped", err = exc.msg, errType = exc.name
      if not isNil(conn):
        await conn.close()
      return

proc isStopping*(s: Switch): bool =
  ## True from the beginning of shutdown until the next start.
  s.stopping

proc requestAddressRefresh(s: Switch) =
  if not s.addressRefreshFut.isNil and not s.addressRefreshFut.finished:
    return

  proc refresh() {.async: (raises: [CancelledError]).} =
    # Do not run mappers inside a synchronous manager setter.
    await sleepAsync(0.milliseconds)
    while not s.stopping and s.addressManager.isRunning and
        s.localPeerInfo.addressRevision < s.addressManager.revision:
      let resolution = await s.addressManager.resolve()
      if s.stopping or not s.addressManager.isRunning:
        return
      if resolution.stale:
        continue
      discard s.localPeerInfo.publishAddresses(resolution).valueOr:
        error "Publishing addresses failed", error = error
        return

  s.addressRefreshFut = refresh()

proc refreshAddresses*(s: Switch) {.async: (raises: [CancelledError]).} =
  ## Refresh even when mapper inputs changed without a manager setter.
  if s.stopping or s.startingAddresses or not s.addressManager.isRunning:
    return
  s.addressManager.invalidate()
  s.requestAddressRefresh()
  # Each caller can cancel its wait independently of the shared worker.
  discard await race(s.addressRefreshFut)

proc stop*(s: Switch) {.async: (raises: [CancelledError]).} =
  ## Stop listening on every transport, and
  ## close every active connections

  info "Stopping switch"

  s.started = false
  s.stopping = true
  s.addressManager.beginShutdown()
  await s.startFuts.cancelAndWait()
  if not s.addressRefreshFut.isNil():
    await s.addressRefreshFut.cancelAndWait()
    s.addressRefreshFut = nil

  try:
    # Stop accepting incoming connections
    await s.acceptFuts.cancelAndWait().wait(1.seconds)
  except CancelledError as exc:
    raise exc
  except CatchableError as exc:
    warn "Accept loop cancellation failed",
      err = exc.msg,
      errType = exc.name,
      pendingAccepts = s.acceptFuts.countIt(not it.finished())

  await s.upgradeFuts.cancelAndWait()
  s.upgradeFuts = @[]

  await noCancel allFutures(s.rejectedConnCloseFuts)
  s.rejectedConnCloseFuts = @[]

  for service in s.services:
    await service.stop(s)

  # Drain incoming work and services before protocols, keeping established connections.
  await s.ms.stop()

  # close and cleanup all connections
  await s.connManager.stop()

  for transp in s.transports:
    try:
      await transp.stop()
    except CancelledError as exc:
      raise exc
    except CatchableError as exc:
      warn "Transport cleanup failed", err = exc.msg

  # stopped last, after every component which can still feed an address
  doAssert not s.addressManager.isNil(), MissingAddressManager
  s.addressManager.stop()

  s.peerStore.close()

  info "Switch stopped"

proc start*(s: Switch) {.async: (raises: [CancelledError, LPError]).} =
  ## Start listening on every transport
  if s.started:
    warn "Switch has already been started"
    return

  info "Starting switch for peer", peerInfo = s.peerInfo
  s.stopping = false

  if not s.connManager.isRunning():
    s.connManager.start()

  if s.forgetObservationHandler.isNil():
    s.forgetObservationHandler = proc(
        peerId: PeerId, event: PeerEvent
    ) {.async: (raises: [CancelledError]).} =
      await s.addressManager.forgetObserver(peerId)
    s.connManager.addPeerEventHandler(s.forgetObservationHandler, PeerEventKind.Left)

  if not s.peerStore.identify.isNil():
    s.peerStore.identify.observerConnected = proc(peerId: PeerId): bool =
      peerId in s.connManager

  # started first, so that it owns the mapper chain before any service adds one
  doAssert not s.addressManager.isNil(), MissingAddressManager
  s.startingAddresses = true
  s.addressManager.start(deferReachability = true)

  # start services and transports without await to prevent any
  # issues when one needs another to start first.
  try:
    # Partition configured addresses locally; retries retain the original configuration.
    var remainingAddrs = s.addressManager.listenAddrs
    for service in s.services:
      s.startFuts.add(service.start(s))

    for t in s.transports:
      let addrs = remainingAddrs.filterIt(t.handles(it))
      remainingAddrs.keepItIf(it notin addrs)
      s.startFuts.add(t.start(addrs))

    await allFutures(s.startFuts)

    if s.stopping:
      raise newException(LPError, "switch stopped during startup")
    for fut in s.startFuts:
      if fut.failed:
        raise newException(
          LPError,
          "starting services and transports failed: " & $fut.error.msg,
          fut.error,
        )

    if s.stopping:
      raise newException(LPError, "switch stopped during startup")
    var boundAddrs: seq[MultiAddress]
    for t in s.transports:
      s.acceptFuts.add(s.accept(t))
      boundAddrs &= t.addrs

    if s.stopping or s.addressManager.shuttingDown:
      raise newException(LPError, "switch stopped during startup")
    s.addressManager.setBoundAddrs(boundAddrs)
    var initial = await s.addressManager.resolve()
    while initial.stale:
      if s.stopping or s.addressManager.shuttingDown:
        raise newException(LPError, "switch stopped during startup")
      initial = await s.addressManager.resolve()
    discard s.localPeerInfo.publishAddresses(initial).valueOr:
      raise newException(LPError, "initial address publication failed: " & $error)
    s.addressManager.onAddressChange = proc() =
      s.requestAddressRefresh()
    s.startingAddresses = false
    s.addressManager.enableReachabilityNotifications()
    if s.localPeerInfo.addressRevision < s.addressManager.revision:
      s.requestAddressRefresh()
    # Protocol startup may immediately publish records using PeerInfo.
    await s.ms.start()
    if s.stopping or s.addressManager.shuttingDown:
      raise newException(LPError, "switch stopped during startup")
    s.started = true
    # Services registered verifiers before the initial candidates existed.
    s.addressManager.triggerVerification()
  except CancelledError as e:
    s.addressManager.beginShutdown()
    await noCancel s.startFuts.cancelAndWait()
    if not s.stopping:
      await noCancel s.stop()
    raise e
  except LPError as e:
    if not s.stopping:
      s.addressManager.beginShutdown()
      await noCancel s.stop()
    raise e
  finally:
    s.startingAddresses = false
    s.startFuts = @[]

  s.peerStore.startAddressPruning()

  info "Libp2p node started",
    peerId = s.peerInfo.peerId,
    listenAddresses = s.addressManager.boundAddrs,
    announcedAddresses = s.peerInfo.addrs,
    protocols = s.peerInfo.protocols,
    transports = s.transports.len,
    services = s.services.len
