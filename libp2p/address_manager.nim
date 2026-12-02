# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## The `AddressManager` owns the addresses a node announces: one candidate per
## address, and the complete address mapper chain. The wildcard
## resolver, the NAT port mapper, AutoNAT, AutoRelay and the explicit announce
## list all feed it.

{.push raises: [].}

import std/[sequtils, sets, tables]
import chronos, chronos/transports/[osnet, ipnet]
import
  multiaddress,
  address_types,
  multicodec,
  peerid,
  peeraddrpolicy,
  wire,
  utils/[future, heartbeat, lock]
import protocols/connectivity/autonat/types

export NetworkReachability, peeraddrpolicy, address_types

logScope:
  topics = "libp2p address-manager"

const
  Ip4Codec = multiCodec("ip4")
  Ip6Codec = multiCodec("ip6")
  P2pCircuitCodec = multiCodec("p2p-circuit")
  DefaultObservedAddrMaxSize* = 10
  DefaultObservedAddrMinCount* = 4
  DefaultVerifyInterval* = 5.minutes
  DefaultVerifyTimeout* = 2.minutes
  RefutedGuessRuns = 12
    ## The runs a refuted guess stays out. A wrong refutation heals after them.

type
  AddressChangeHandler* = proc() {.gcsafe, raises: [].}

  NetworkInterfaceProvider* =
    proc(addrFamily: AddressFamily): seq[InterfaceAddress] {.gcsafe, raises: [].}

  AddrSource* {.pure.} = enum
    Autonat
    Identify ## guessed from the addresses which identify peers observed
    Upnp
    NatPmp
    PortMapped ## a port mapper answered and did not report which protocol it used
    ExplicitIp
    Circuit
    Listen
    Announced

  AddrState* {.pure.} = enum
    Unverified
    Confirmed
    Unreachable

  AddrCandidate* = object
    address*: MultiAddress
    sources*: set[AddrSource]
    state*: AddrState

  Verifier* = ref object of RootObj
    ## Tells the manager whether a remote peer reaches one candidate.

  ReachabilityChangeHandler* = proc(reachability: NetworkReachability): Future[void] {.
    gcsafe, async: (raises: [CancelledError])
  .}

  AddressManagerConfig* = object
    maxSize*: int = DefaultObservedAddrMaxSize
    minCount*: int = DefaultObservedAddrMinCount ## The observer IPs which must agree.
    verifyInterval*: Duration = DefaultVerifyInterval ## The time between two runs.
    verifyTimeout*: Duration = DefaultVerifyTimeout
      ## The time one run gets; it keeps the verdicts it already collected.

  SourcedMapper = object
    mapper: AddressMapper
    source: AddrSource

  InterfaceAddressCache = object
    addresses: array[AddressFamily, seq[InterfaceAddress]]
    loadedFamilies: set[AddressFamily]

  RefutedGuess = object
    address: MultiAddress
    runsLeft: int

  Observation = object
    observer: PeerId
    group: string ## the observer's network; see `observerGroup`
    address: MultiAddress

  ObservationOutput = object
    ip4, ip6: Opt[MultiAddress]
    addresses: seq[MultiAddress]

  AddressManager* = ref object of RootObj
    observations: seq[Observation]
    candidates: OrderedTable[MultiAddress, AddrCandidate]
    mappers: seq[SourcedMapper]
    chainAddrs: Table[MultiAddress, set[AddrSource]]
    configuredAddrs: seq[MultiAddress]
    actualAddrs: seq[MultiAddress]
    explicitAddrs: seq[MultiAddress]
    policy: PeerAddressPolicy
    hasBoundAddrs: bool
    revision: uint64
    inputRevision: uint64
    shuttingDown: bool
    batchDepth: int
    resolutionLock: AsyncLock
    onAddressChange: AddressChangeHandler
    networkInterfaceProvider: NetworkInterfaceProvider
    verifier: Verifier
    verifyInterval: Duration
    verifyTimeout: Duration
    verifyFut: Future[void]
    reachabilityNotifyTail: Future[void].Raising([])
    reachabilityNotifyFuts: seq[Future[void].Raising([])]
    onReachabilityChange: ReachabilityChangeHandler
    notifiedReachability: NetworkReachability
    deriveIdentify: bool
    verifying: bool
    refutedGuesses: seq[RefutedGuess]
    maxSize: int
    minCount: int
    started: bool
    lifecycleId: uint64

proc invalidateState(self: AddressManager) =
  inc self.revision
  if self.started and not self.shuttingDown and self.batchDepth == 0 and
      not self.onAddressChange.isNil():
    self.onAddressChange()

proc invalidate*(self: AddressManager) =
  ## Call when external mapper inputs change without a manager setter.
  inc self.inputRevision
  self.invalidateState()

func isRunning*(self: AddressManager): bool =
  self.started and not self.shuttingDown

func revision*(self: AddressManager): uint64 =
  self.revision

func batching*(self: AddressManager): bool =
  self.batchDepth > 0

func shuttingDown*(self: AddressManager): bool =
  self.shuttingDown

func listenAddrs*(self: AddressManager): seq[MultiAddress] =
  self.configuredAddrs

func boundAddrs*(self: AddressManager): seq[MultiAddress] =
  if self.hasBoundAddrs: self.actualAddrs else: self.configuredAddrs

func announcedAddrs*(self: AddressManager): seq[MultiAddress] =
  self.explicitAddrs

proc setListenAddrs*(self: AddressManager, addrs: seq[MultiAddress]) =
  if self.configuredAddrs == addrs:
    return
  self.configuredAddrs = addrs
  self.invalidate()

proc setBoundAddrs*(self: AddressManager, addrs: seq[MultiAddress]) =
  let changed = self.boundAddrs != addrs
  self.actualAddrs = addrs
  self.hasBoundAddrs = true
  if changed:
    self.invalidate()

proc setAnnouncedAddrs*(self: AddressManager, addrs: seq[MultiAddress]) =
  if self.explicitAddrs == addrs:
    return
  self.explicitAddrs = addrs
  self.invalidate()

proc setAddressPolicy*(self: AddressManager, policy: PeerAddressPolicy) =
  if self.policy == policy:
    return
  self.policy = policy
  self.invalidate()

func onAddressChange*(self: AddressManager): AddressChangeHandler =
  self.onAddressChange

proc `onAddressChange=`*(self: AddressManager, handler: AddressChangeHandler) =
  ## A synchronous signal for Switch to enqueue work; suppressed inside batches.
  self.onAddressChange = handler

proc beginBatch*(self: AddressManager) =
  ## Explicit resolve calls remain available, but no change notifications escape.
  inc self.batchDepth

method verify*(
    self: Verifier, address: MultiAddress
): Future[Opt[AddrState]] {.base, async: (raises: [CancelledError]).} =
  ## The state a remote peer proves; `none` keeps the current one and concludes nothing.
  Opt.none(AddrState)

proc isObservableIp(ip: IpAddress): bool =
  ## Loopback and private stay allowed: a peer on the same host or the same LAN
  ## does reach us there, and `PeerAddressPolicy` decides what is announced.
  case ip.family
  of IpAddressFamily.IPv4:
    # 224.0.0.0/4 is multicast, and everything above it is reserved
    ip.address_v4 != AnyAddress.address_v4 and ip.address_v4[0] < 224'u8
  of IpAddressFamily.IPv6:
    # ff00::/8 is multicast
    ip.address_v6 != AnyAddress6.address_v6 and ip.address_v6[0] != 0xff'u8

proc isRelayed(ma: MultiAddress): bool =
  ma.contains(P2pCircuitCodec).get(false)

proc isObservableAddr(ma: MultiAddress): bool =
  if not (ma.hasIp() and ma.hasTransport()) or ma.isRelayed():
    return false
  let ip = ma.getIp().valueOr:
    return false
  ip.isObservableIp()

func observerGroup(observerAddr: MultiAddress): Opt[string] =
  ## The vote of an observer, as in go-libp2p: identities are free and addresses
  ## are not, so one IPv4 address or one IPv6 /56 casts one vote.
  let ip = observerAddr.getIp().valueOr:
    return Opt.none(string)
  case ip.family
  of IpAddressFamily.IPv4:
    Opt.some("ip4/" & $ip.address_v4[0 .. 3])
  of IpAddressFamily.IPv6:
    if ip.address_v6[0 .. 9] == [0'u8, 0, 0, 0, 0, 0, 0, 0, 0, 0] and
        ip.address_v6[10 .. 11] == [0xff'u8, 0xff]:
      Opt.some("ip4/" & $ip.address_v6[12 .. 15])
    else:
      Opt.some("ip6/" & $ip.address_v6[0 .. 6])

func observationOutput(self: AddressManager): ObservationOutput

proc addObservation*(
    self: AddressManager,
    observer: PeerId,
    observedAddr: MultiAddress,
    observerAddr: MultiAddress,
): bool =
  ## Records the address `observer` reports for us over a connection from
  ## `observerAddr`, replacing that peer's previous report and evicting the
  ## oldest observation past `maxSize`. The report lasts until `forgetObserver`.
  if not self.started:
    return false

  # a remote peer picks what it reports: junk would only evict a useful entry
  if not observedAddr.isObservableAddr():
    return false
  # a relayed observer sees the relay's IP, not ours
  if observerAddr.isRelayed():
    return false
  # without an IP (e.g. Tor) the observer would vote for free
  let group = observerGroup(observerAddr).valueOr:
    return false

  let previousOutput = self.observationOutput()
  self.observations.keepItIf(it.observer != observer)
  if self.observations.len >= self.maxSize:
    self.observations.delete(0)
  self.observations.add(
    Observation(observer: observer, group: group, address: observedAddr)
  )
  if self.observationOutput() != previousOutput:
    self.invalidate()
  true

proc forgetObserver*(
    self: AddressManager, observer: PeerId
) {.async: (raises: [CancelledError]).} =
  ## Drops the report of a peer which disconnected: only connected observers vote.
  let previousOutput = self.observationOutput()
  self.observations.keepItIf(it.observer != observer)
  if self.observationOutput() != previousOutput:
    self.invalidate()

func observedAddrs(self: AddressManager): seq[MultiAddress] =
  self.observations.mapIt(it.address)

func firstProtoCode(ma: MultiAddress): MaResult[MultiCodec] =
  ma[0].flatMap(protoCode)

type ObservedWinners = object
  ip4, ip6: Opt[MultiAddress]

func mostObserved(
    self: AddressManager, observations: seq[(MultiAddress, string)]
): ObservedWinners =
  ## Selects both families from one vote table, counting each observer group once.
  var winners: ObservedWinners
  var votes: Table[MultiAddress, HashSet[string]]
  for (address, group) in observations:
    votes.mgetOrPut(address, initHashSet[string]()).incl(group)
  var bestIp4Votes = self.minCount - 1
  var bestIp6Votes = self.minCount - 1
  for address, groups in votes:
    let maCode = address.firstProtoCode().valueOr:
      continue
    if maCode == Ip4Codec and groups.len > bestIp4Votes:
      winners.ip4 = Opt.some(address)
      bestIp4Votes = groups.len
    elif maCode == Ip6Codec and groups.len > bestIp6Votes:
      winners.ip6 = Opt.some(address)
      bestIp6Votes = groups.len
  winners

func mostObservedIps(self: AddressManager): ObservedWinners =
  var ips: seq[(MultiAddress, string)]
  for observation in self.observations:
    let ip = observation.address[0].valueOr:
      continue
    ips.add((ip, observation.group))
  self.mostObserved(ips)

func mostObservedProtosAndPorts*(self: AddressManager): seq[MultiAddress] =
  ## The most observed IP4/Port and IP6/Port addresses, empty below `minCount` votes.
  let winners = self.mostObserved(self.observations.mapIt((it.address, it.group)))
  var addresses: seq[MultiAddress]
  winners.ip4.ifValue(ip4):
    addresses.add(ip4)
  winners.ip6.ifValue(ip6):
    addresses.add(ip6)
  addresses

func observationOutput(self: AddressManager): ObservationOutput =
  let winners = self.mostObservedIps()
  ObservationOutput(
    ip4: winners.ip4,
    ip6: winners.ip6,
    addresses: self.mostObservedProtosAndPorts(),
  )

func externalAddrFor(listenAddr: MultiAddress, winners: ObservedWinners): MultiAddress =
  let
    rest = listenAddr[1 ..^ 1].valueOr:
      return listenAddr
    code = listenAddr.firstProtoCode().valueOr:
      return listenAddr
    winner =
      if code == Ip4Codec:
        winners.ip4
      elif code == Ip6Codec:
        winners.ip6
      else:
        Opt.none(MultiAddress)

  let observed = winner.valueOr:
    return listenAddr

  concat(observed, rest).valueOr:
    listenAddr

func externalAddrFor*(self: AddressManager, listenAddr: MultiAddress): MultiAddress =
  ## Replaces the IP of a local listen address by the most observed IP of the
  ## same protocol, keeping the rest. Returns `listenAddr` while no IP of that
  ## protocol reaches `minCount`.
  externalAddrFor(listenAddr, self.mostObservedIps())

func getMostObservedProtosAndPorts*(
    self: AddressManager
): seq[MultiAddress] {.deprecated: "use mostObservedProtosAndPorts".} =
  self.mostObservedProtosAndPorts()

func guessDialableAddr*(
    self: AddressManager, ma: MultiAddress
): MultiAddress {.deprecated: "use externalAddrFor".} =
  self.externalAddrFor(ma)

proc addSources(
    self: AddressManager, address: MultiAddress, sources: set[AddrSource]
): bool {.discardable.} =
  let
    isNew = address notin self.candidates
    fresh = AddrCandidate(address: address, state: AddrState.Unverified)
  self.candidates.mgetOrPut(address, fresh).sources.incl(sources)
  isNew

proc add*(
    self: AddressManager, address: MultiAddress, source: AddrSource
): bool {.discardable.} =
  ## Adds a candidate, or adds `source` to the producers of the one already under
  ## `address`, keeping the state a verifier assigned. True for a new candidate.
  let previous = self.candidates.getOrDefault(address).sources
  let isNew = self.addSources(address, {source})
  if isNew or previous != self.candidates.getOrDefault(address).sources:
    self.invalidateState()
  return isNew

proc update*(
    self: AddressManager, address: MultiAddress, state: AddrState
): bool {.discardable.} =
  if address notin self.candidates:
    return false
  if self.candidates.getOrDefault(address).state == state:
    return true
  self.candidates.mgetOrPut(address, AddrCandidate()).state = state
  self.invalidateState()
  true

proc remove*(self: AddressManager, address: MultiAddress): bool {.discardable.} =
  if address notin self.candidates:
    return false
  self.candidates.del(address)
  self.invalidateState()
  true

func candidates*(self: AddressManager): seq[AddrCandidate] =
  toSeq(self.candidates.values)

func confirmedAddrs*(self: AddressManager): seq[MultiAddress] =
  ## The addresses a verifier confirmed. Empty while no verifier runs.
  toSeq(self.candidates.values).filterIt(it.state == AddrState.Confirmed).mapIt(
    it.address
  )

func refutedReachability(self: AddressManager): NetworkReachability =
  ## A refuted guess is no candidate any more, and it still proves a failed dial-back.
  if self.refutedGuesses.len > 0:
    NetworkReachability.NotReachable
  else:
    NetworkReachability.Unknown

func reachability*(self: AddressManager): NetworkReachability =
  ## Read-only summary of the per-address states: any Confirmed wins, else any Unreachable.
  var summary = self.refutedReachability()
  for candidate in self.candidates.values:
    case candidate.state
    of AddrState.Confirmed:
      return NetworkReachability.Reachable
    of AddrState.Unreachable:
      summary = NetworkReachability.NotReachable
    of AddrState.Unverified:
      discard
  summary

proc `onReachabilityChange=`*(
    self: AddressManager, handler: ReachabilityChangeHandler
) =
  ## Called when the `reachability` summary changed; one slot. A new handler gets the current one.
  self.onReachabilityChange = handler
  self.notifiedReachability = NetworkReachability.Unknown

proc `deriveIdentifyCandidates=`*(self: AddressManager, enabled: bool) =
  ## Each verification run then turns the identify observations into `Identify` candidates.
  self.deriveIdentify = enabled
  self.invalidateState()

func isChainProduced(self: AddressManager, address: MultiAddress): bool =
  address in self.chainAddrs

proc addMapper*(self: AddressManager, mapper: AddressMapper, source: AddrSource) =
  ## Setters only invalidate resolution; the caller chooses when to resolve.
  if mapper.isNil():
    return
  self.mappers.add(SourcedMapper(mapper: mapper, source: source))
  self.invalidate()

proc removeMapper*(self: AddressManager, mapper: AddressMapper) =
  let previousLen = self.mappers.len
  self.mappers.keepItIf(it.mapper != mapper)
  if previousLen != self.mappers.len:
    self.invalidate()

func mapperSources*(self: AddressManager): seq[AddrSource] =
  ## In the order the chain runs them.
  self.mappers.mapIt(it.source)

proc `networkInterfaceProvider=`*(
    self: AddressManager, provider: NetworkInterfaceProvider
) =
  ## A nil provider announces the wildcard listen addresses as they are.
  self.networkInterfaceProvider = provider
  self.invalidate()

func isLoopbackOrUp(networkInterface: NetworkInterface): bool =
  networkInterface.ifType == IfSoftwareLoopback or networkInterface.state == StatusUp

proc getAddresses*(addrFamily: AddressFamily): seq[InterfaceAddress] =
  ## The addresses of every loopback or running interface of `addrFamily`.
  var addresses: seq[InterfaceAddress]
  for networkInterface in getInterfaces():
    if networkInterface.isLoopbackOrUp():
      for address in networkInterface.addresses:
        if address.host.family == addrFamily:
          addresses.add(address)
  addresses

proc isWildcardIp(ip: IpAddress): bool =
  case ip.family
  of IpAddressFamily.IPv4:
    ip.address_v4 == AnyAddress.address_v4
  of IpAddressFamily.IPv6:
    ip.address_v6 == AnyAddress6.address_v6

proc getAddresses(
    cache: var InterfaceAddressCache,
    family: AddressFamily,
    provider: NetworkInterfaceProvider,
): lent seq[InterfaceAddress] =
  if family notin cache.loadedFamilies:
    cache.addresses[family] = provider(family)
    cache.loadedFamilies.incl(family)
  cache.addresses[family]

proc expandWildcardAddresses*(
    networkInterfaceProvider: NetworkInterfaceProvider, listenAddrs: seq[MultiAddress]
): seq[MultiAddress] =
  ## Expands each bound wildcard address (``0.0.0.0`` / ``::``) into one address
  ## per matching network interface, keeping the port and any suffix (e.g.
  ## ``/quic-v1``, ``/ws``, ``/tls/ws``). The others pass through unchanged.
  var addresses: seq[MultiAddress]
  var interfaceCache: InterfaceAddressCache
  for listenAddr in listenAddrs:
    let listenIp = listenAddr.getIp().valueOr:
      addresses.add(listenAddr)
      continue

    if not isWildcardIp(listenIp):
      addresses.add(listenAddr)
      continue

    let families =
      case listenIp.family
      of IpAddressFamily.IPv4:
        @[AddressFamily.IPv4]
      of IpAddressFamily.IPv6:
        # IPv6 dual stack: also expand to IPv4 interfaces
        @[AddressFamily.IPv6, AddressFamily.IPv4]

    for family in families:
      for ifaddr in interfaceCache.getAddresses(family, networkInterfaceProvider):
        listenAddr.replaceIp(ifaddr.host.toIpAddress()).ifValue(remapped):
          addresses.add(remapped)
  addresses

proc expandWildcards(
    self: AddressManager, listenAddrs: seq[MultiAddress]
): seq[MultiAddress] =
  if self.networkInterfaceProvider.isNil():
    return listenAddrs
  expandWildcardAddresses(self.networkInterfaceProvider, listenAddrs)

proc withdraw(self: AddressManager, produced: Table[MultiAddress, set[AddrSource]]) =
  ## Drops every chain source which no longer produces its address, e.g. an
  ## expired NAT mapping or a lost relay reservation. A candidate goes with its
  ## last source, so one another producer still offers stays.
  for address, sources in self.chainAddrs:
    let gone = sources - produced.getOrDefault(address)
    if gone == {}:
      continue
    var candidate = self.candidates.getOrDefault(address)
    candidate.sources.excl(gone)
    if candidate.sources == {}:
      self.candidates.del(address)
    else:
      self.candidates[address] = candidate

proc track(
    self: AddressManager,
    produced: Table[MultiAddress, set[AddrSource]],
    kept: seq[MultiAddress],
) =
  ## Makes each address the chain still produces a candidate of the sources which
  ## produced it, and withdraws the chain sources of the ones it dropped.
  var chainAddrs: Table[MultiAddress, set[AddrSource]]
  for address in kept:
    let sources = produced.getOrDefault(address)
    self.addSources(address, sources)
    chainAddrs[address] = sources

  self.withdraw(chainAddrs)
  self.chainAddrs = chainAddrs

func isAnnounceable(self: AddressManager, address: MultiAddress): bool =
  ## An observation-derived guess is remote input: it announces only once confirmed.
  let candidate = self.candidates.getOrDefault(address)
  case candidate.state
  of AddrState.Unreachable:
    # a remote peer proves nothing about a LAN address it was never going to reach
    not address.isPublicMA()
  of AddrState.Confirmed:
    true
  of AddrState.Unverified:
    # The AutoNAT mappers rewrite listen addresses to the most observed IP, a
    # guess from observations like Identify. With a verifier it waits for the
    # verdict; without one (AutoNAT v1) nothing would confirm it, so the vote does.
    let guesses =
      if self.verifier.isNil():
        {AddrSource.Identify}
      else:
        {AddrSource.Identify, AddrSource.Autonat}
    candidate.sources.len == 0 or (candidate.sources - guesses).len > 0

func confirmedFamilies(self: AddressManager): set[IpAddressFamily] =
  ## A confirmed private address proves only LAN reachability, so it stays out.
  var families: set[IpAddressFamily]
  for candidate in self.candidates.values:
    if candidate.state != AddrState.Confirmed or candidate.address.isRelayed() or
        not candidate.address.isPublicMA():
      continue
    candidate.address.getIp().ifValue(ip):
      families.incl(ip.family)
  families

func isRedundantRelay(
    self: AddressManager, address: MultiAddress, confirmed: set[IpAddressFamily]
): bool =
  ## A relay address is redundant once a direct address of its IP family is confirmed.
  if not address.isRelayed():
    return false
  let ip = address.getIp().valueOr:
    return false
  ip.family in confirmed

iterator fedAddrs(self: AddressManager): MultiAddress =
  ## The candidates a feeder offers, which no mapper of the chain produces.
  for address in self.candidates.keys:
    if not self.isChainProduced(address):
      yield address

func announceSet(
    self: AddressManager, mappedAddrs: seq[MultiAddress]
): seq[MultiAddress] =
  ## Every confirmed or unverified candidate; unreachable and redundant ones stay out.
  let confirmed = self.confirmedFamilies()
  var res: seq[MultiAddress]
  template addIfAnnounceable(address: MultiAddress) =
    if address notin res and self.isAnnounceable(address) and
        not self.isRedundantRelay(address, confirmed):
      res.add(address)

  for address in mappedAddrs:
    addIfAnnounceable(address)
  for address in self.fedAddrs():
    addIfAnnounceable(address)
  res

proc notifyReachability(self: AddressManager) {.async: (raises: [CancelledError]).} =
  if not self.started or self.shuttingDown or self.batching:
    return
  let
    currentReachability = self.reachability()
    previousReachability = self.notifiedReachability

  if currentReachability == previousReachability:
    return

  info "Network reachability changed",
    previous = previousReachability, current = currentReachability

  self.notifiedReachability = currentReachability

  if not self.onReachabilityChange.isNil():
    await self.onReachabilityChange(currentReachability)

proc queueReachabilityNotification(self: AddressManager): Future[void].Raising([]) =
  ## Each notification waits for its predecessor before observing the summary.
  ## Besides preserving notification order, this keeps handlers from overlapping.
  let previous = self.reachabilityNotifyTail
  let lifecycleId = self.lifecycleId

  proc notify() {.async: (raises: []).} =
    try:
      if not previous.isNil():
        await previous
      if self.lifecycleId == lifecycleId:
        await self.notifyReachability()
    except CancelledError:
      discard

  let current = notify()
  self.reachabilityNotifyTail = current
  # Keep every queued future so stop can cancel both the active handler and
  # notifications still waiting on it.
  self.reachabilityNotifyFuts.trackFut(current)
  current

proc notifyReachabilitySoon(self: AddressManager) =
  ## A handler may request resolution, so never await it under the mapper lock.
  discard self.queueReachabilityNotification()

proc resolve*(
    self: AddressManager
): Future[AddressResolution] {.async: (raises: [CancelledError]).} =
  ## Mapper side effects are serialized. Derived state commits only for current inputs.
  let
    revision = self.revision
    inputRevision = self.inputRevision
    lifecycleId = self.lifecycleId

  template invalidated(): bool =
    not self.started or self.shuttingDown or self.lifecycleId != lifecycleId or
      self.inputRevision != inputRevision

  var res: AddressResolution

  withLock self.resolutionLock:
    if invalidated():
      return AddressResolution(revision: revision, stale: true)

    let
      inputAddrs = self.boundAddrs()
      announced = self.explicitAddrs
      snapshot = self.mappers
      policy = self.policy

    var
      addrs = self.expandWildcards(inputAddrs)
      produced: Table[MultiAddress, set[AddrSource]]
    for address in addrs:
      produced.mgetOrPut(address, {}).incl(AddrSource.Listen)
    for sourced in snapshot:
      let mapped = await sourced.mapper(addrs)
      if invalidated():
        return AddressResolution(revision: revision, stale: true)
      for address in mapped.filterIt(it notin addrs):
        produced.mgetOrPut(address, {}).incl(sourced.source)
      addrs = mapped
    for address in announced:
      produced.mgetOrPut(address, {}).incl(AddrSource.Announced)
    if invalidated():
      return AddressResolution(revision: revision, stale: true)
    self.track(produced, addrs & announced)
    let resolved =
      if announced.len > 0:
        announced
      else:
        self.announceSet(addrs)
    res = AddressResolution(revision: revision, addrs: policy.filterAddrs(resolved))
  # Callbacks may request another resolution, so never invoke them under the lock.
  self.notifyReachabilitySoon()
  res.stale = invalidated()
  res

proc endBatchAndRefresh*(
    self: AddressManager
): Future[AddressResolution] {.async: (raises: [CancelledError]).} =
  ## Only the outermost close resolves. Inner closes return a stale sentinel.
  if self.shuttingDown:
    return AddressResolution(revision: self.revision, stale: true)
  doAssert self.batchDepth > 0, "endBatchAndRefresh without beginBatch"
  dec self.batchDepth
  if self.batching or self.shuttingDown:
    return AddressResolution(revision: self.revision, stale: true)
  try:
    return await self.resolve()
  finally:
    if self.started and not self.shuttingDown and not self.batching and
        not self.onAddressChange.isNil():
      self.onAddressChange()

func identifyGuesses(self: AddressManager): seq[MultiAddress] =
  ## Listen addresses with the most observed IP, and the most observed proto/ports.
  let winners = self.mostObservedIps()
  var guesses: seq[MultiAddress]
  for listenAddr in self.boundAddrs():
    let guessed = externalAddrFor(listenAddr, winners)
    if guessed != listenAddr:
      guesses.add(guessed)
  guesses & self.mostObservedProtosAndPorts()

func isRefuted(self: AddressManager, address: MultiAddress): bool =
  self.refutedGuesses.anyIt(it.address == address)

proc addIdentifyCandidates(self: AddressManager) =
  if not self.deriveIdentify:
    return
  for guess in self.identifyGuesses().filterIt(not self.isRefuted(it)):
    self.add(guess, AddrSource.Identify)

proc rememberRefuted(self: AddressManager, address: MultiAddress) =
  ## A wrongly refuted guess returns through expiry, ring eviction or a restart.
  if self.refutedGuesses.len >= self.maxSize:
    self.refutedGuesses.delete(0)
  self.refutedGuesses.add(RefutedGuess(address: address, runsLeft: RefutedGuessRuns))

proc expireRefuted(self: AddressManager) =
  for guess in self.refutedGuesses.mitems:
    guess.runsLeft.dec()
  let previousLen = self.refutedGuesses.len
  self.refutedGuesses.keepItIf(it.runsLeft > 0)
  if self.refutedGuesses.len != previousLen:
    self.invalidateState()

proc applyVerdict(self: AddressManager, address: MultiAddress, state: AddrState): bool =
  ## True when the state changed. One random peer decides a verdict; later runs heal it.
  if address notin self.candidates:
    return false

  let candidate = self.candidates.getOrDefault(address)
  # a refuted guess is dropped, or an attacker could grow the table without cap
  if state == AddrState.Unreachable and candidate.sources == {AddrSource.Identify}:
    self.remove(address)
    self.rememberRefuted(address)
    return true

  if candidate.state == state:
    return false
  self.update(address, state)
  true

proc allowedByPolicy(self: AddressManager, address: MultiAddress): bool =
  ## The policy gates the dial requests too: a banned address never reaches a verifier.
  self.policy.accepts(address)

proc verifyEach(
    self: AddressManager, addresses: seq[MultiAddress]
): Future[bool] {.async: (raises: [CancelledError]).} =
  ## One address at a time until the run runs out of time; true when a state changed.
  var changed = false
  var attempted, verified, reachable, unreachable: int
  var outcome = "cancelled"
  defer:
    debug "Address verification finished",
      outcome,
      addresses = addresses.len,
      attempted,
      verified,
      reachable,
      unreachable,
      inconclusive = verified - reachable - unreachable,
      unverified = addresses.len - verified,
      changed

  let lifecycleId = self.lifecycleId
  let verifier = self.verifier
  let deadline = Moment.now() + self.verifyTimeout
  for address in addresses:
    let left = deadline - Moment.now()
    if left <= ZeroDuration:
      trace "Address verification timed out", timeout = self.verifyTimeout
      break

    attempted.inc()
    let state =
      try:
        await verifier.verify(address).wait(left)
      except AsyncTimeoutError:
        trace "Address verification timed out", address, timeout = self.verifyTimeout
        break

    if not self.started or self.shuttingDown or self.lifecycleId != lifecycleId:
      return changed
    verified.inc()
    state.ifValue(verdict):
      if self.started and not self.shuttingDown and self.applyVerdict(address, verdict):
        changed = true
      if verdict == AddrState.Confirmed:
        reachable.inc()
      elif verdict == AddrState.Unreachable:
        unreachable.inc()
  outcome = if verified == addresses.len: "completed" else: "timedOut"
  changed

proc runVerifier(self: AddressManager) {.async: (raises: [CancelledError]).} =
  if self.verifier.isNil() or self.shuttingDown:
    return
  self.expireRefuted()
  self.addIdentifyCandidates()

  # a relayed candidate stays unverified: no AutoNAT peer dials a circuit address back
  let addresses = toSeq(self.candidates.keys).filterIt(
      not it.isRelayed() and self.allowedByPolicy(it)
    )
  if addresses.len == 0:
    return

  discard await self.verifyEach(addresses)

proc verifyCandidates(self: AddressManager) {.async: (raises: [CancelledError]).} =
  self.verifying = true
  defer:
    self.verifying = false
  await self.runVerifier()
  # a withdrawn candidate changes the summary without a verdict, so reconcile every run
  await self.queueReachabilityNotification()

proc verifyHeartbeat(self: AddressManager) {.async: (raises: [CancelledError]).} =
  heartbeat "AddressManager candidate verification", self.verifyInterval:
    await self.verifyCandidates()

proc restartHeartbeat(self: AddressManager) =
  ## A sleeping heartbeat holds its old wake-up time; the restart applies changes now.
  if not self.started or self.shuttingDown:
    return
  if not self.verifyFut.isNil():
    self.verifyFut.cancelSoon()
  self.verifyFut = self.verifyHeartbeat()

proc triggerVerification*(self: AddressManager) =
  ## Runs a pass now; a running pass keeps its awaited dial-backs instead.
  if self.verifying:
    return
  self.restartHeartbeat()

proc `verifier=`*(self: AddressManager, verifier: Verifier) =
  ## The verifier is optional. Without one, every candidate stays `Unverified`.
  self.verifier = verifier
  self.invalidateState()
  self.restartHeartbeat()

proc `verifyInterval=`*(self: AddressManager, interval: Duration) =
  ## The cadence only: a run gets `verifyTimeout`, however short the cadence is.
  self.verifyInterval = max(interval, 1.milliseconds)
  self.restartHeartbeat()

proc start*(self: AddressManager) =
  if self.started:
    return
  inc self.lifecycleId
  self.shuttingDown = false
  self.started = true
  self.hasBoundAddrs = false
  self.actualAddrs.setLen(0)
  self.invalidate()
  self.verifyFut = self.verifyHeartbeat()

proc beginShutdown*(self: AddressManager) =
  ## Invalidate work before service teardown, while leaving resource owners intact.
  if self.shuttingDown:
    return
  self.shuttingDown = true
  self.batchDepth = 0
  inc self.lifecycleId
  self.invalidate()
  if not self.verifyFut.isNil():
    self.verifyFut.cancelSoon()
    self.verifyFut = nil
  self.reachabilityNotifyFuts.cancelSoon()
  self.reachabilityNotifyFuts.setLen(0)
  self.reachabilityNotifyTail = nil

proc stop*(self: AddressManager) =
  self.beginShutdown()
  self.started = false
  self.batchDepth = 0
  self.observations.setLen(0)
  self.candidates.clear()
  self.chainAddrs.clear()
  self.mappers.setLen(0)
  self.onReachabilityChange = nil
  self.onAddressChange = nil
  self.notifiedReachability = NetworkReachability.Unknown
  self.refutedGuesses.setLen(0)
  self.hasBoundAddrs = false
  self.actualAddrs.setLen(0)

func `$`*(self: AddressManager): string =
  let addresses = toSeq(self.candidates.keys)
  "observations: " & $self.observedAddrs() & ", candidates: " & $addresses

proc new*(
    T: typedesc[AddressManager], config: AddressManagerConfig = AddressManagerConfig()
): T =
  ## A threshold below one is raised to one: a minCount of zero would let a
  ## single peer decide the external address.
  let manager = T(
    resolutionLock: newAsyncLock(),
    policy: defaultAddressPolicy,
    maxSize: max(config.maxSize, 1),
    minCount: max(config.minCount, 1),
    verifyInterval: max(config.verifyInterval, 1.milliseconds),
    verifyTimeout: max(config.verifyTimeout, 1.milliseconds),
  )
  manager
