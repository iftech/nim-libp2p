# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import std/[strutils, tables, net, sequtils, sets]
import chronos, chronicles
import ../[switch, peerinfo, peerstore, multicodec, address_manager, results, wire]
import ../peeraddrpolicy
import ../logging
import ../nameresolving/dnsmessage
import ../crypto/rng
import ./mdns/[network, ratelimit]

export network.MdnsPort

const
  MdnsServiceName* = "_p2p._udp"
  MdnsDefaultQueryInterval* = 60.seconds
  MdnsMinQueryInterval* = 10.seconds
  MdnsMaxQueryInterval* = (int64(high(uint32)) div 2).seconds
  MdnsResponseInterval* = 1.seconds
  MdnsDefaultMaxPendingCallbacks* = 10
  MdnsDefaultMaxPeersPerPacket* = 32
  MdnsDefaultMaxAddressesPerPacket* = 64
  MdnsDefaultMaxMdnsPeers* = 256
  MdnsDefaultInboundResponseInterval* = 1.seconds
  RecordTtl = 120'u32
  P2pCodec = multiCodec("p2p")
  ExcludedProtocols = [
    multiCodec("p2p-circuit"),
    multiCodec("ws"),
    multiCodec("wss"),
    multiCodec("p2p-webrtc-direct"),
    multiCodec("webtransport"),
  ]

type
  MdnsPeer* = object
    peerId*: PeerId
    addrs*: seq[MultiAddress]

  MdnsPeerFound* = proc(
    switch: Switch, peer: MdnsPeer
  ): Future[void].Raising([CancelledError]) {.gcsafe, raises: [].}

  MdnsService* = ref object of Service
    allowMismatchedIps: bool
    onPeerFound: MdnsPeerFound
    callbacks: seq[Future[void].Raising([CancelledError])]
    maxPendingCallbacks: int
    callbackLimitWarnings: LogRateLimit
    stopping: bool
    serviceName: DnsName
    instance: string
    interval: Duration
    network: MdnsNetwork
    loop: Future[void].Raising([CancelledError])
    owner: Switch
    advertisement: DnsMessage
    advertisementBytes: seq[byte]
    multicastLimits: ref InterfaceLimits
    maxPeersPerPacket: int
    maxAddressesPerPacket: int
    maxMdnsPeers: int
    inboundResponseInterval: Duration
    inboundLimits: ref InboundLimits
    mdnsPeers: seq[MdnsPeer]

logScope:
  topics = "libp2p mdns"

func sameName(a, b: DnsName): bool =
  if a.len != b.len:
    return false
  for i in 0 ..< a.len:
    if cmpIgnoreCase(a[i], b[i]) != 0:
      return false
  true

proc new*(
    T: typedesc[MdnsService],
    onPeerFound: MdnsPeerFound = nil,
    serviceName = MdnsServiceName,
    queryInterval = MdnsDefaultQueryInterval,
    networkInterfaceProvider: NetworkInterfaceProvider = getAddresses,
    maxPendingCallbacks: int = MdnsDefaultMaxPendingCallbacks,
    allowMismatchedIps = false,
    maxPeersPerPacket: int = MdnsDefaultMaxPeersPerPacket,
    maxAddressesPerPacket: int = MdnsDefaultMaxAddressesPerPacket,
    maxMdnsPeers: int = MdnsDefaultMaxMdnsPeers,
    inboundResponseInterval: Duration = MdnsDefaultInboundResponseInterval,
): T =
  ## A custom service name isolates applications on the same LAN.
  ## 
  ## By default, each discovered address must match the datagram source IP.
  ## Set `allowMismatchedIps` to accept other suitable advertised IPs as well.
  ##
  ## Discovered addresses are added to the switch's peerstore with low
  ## confidence before `onPeerFound` runs. The callback controls whether to
  ## dial; a nil callback stores discoveries without connecting. It may be
  ## called repeatedly for the same peer. 
  ##
  ## An async callback can dial using the supplied switch. Its future is owned
  ## by the service and cancelled when it stops; handle dial errors in it.
  ## At most `maxPendingCallbacks` callbacks can be pending; further discoveries
  ## are stored in the peerstore but their callbacks are skipped.
  ## Detached work started by the callback remains the application's responsibility.
  ## Do not await stopping the switch or this service from that callback.
  ## 
  ## The query interval must be within MdnsMinQueryInterval and
  ## MdnsMaxQueryInterval, inclusive.
  doAssert queryInterval >= MdnsMinQueryInterval and
    queryInterval <= MdnsMaxQueryInterval, "mDNS query interval is out of range"
  doAssert maxPendingCallbacks >= 0, "mDNS callback limit cannot be negative"
  doAssert maxPeersPerPacket >= 0, "mDNS per-packet peer cap cannot be negative"
  doAssert maxAddressesPerPacket >= 0, "mDNS per-packet address cap cannot be negative"
  doAssert maxMdnsPeers >= 0, "mDNS peer cap cannot be negative"
  doAssert inboundResponseInterval >= ZeroDuration,
    "mDNS inbound response interval cannot be negative"
  let name =
    try:
      let name = serviceName.toDnsName() & @["local"]
      discard
        encodeMessage(DnsMessage(questions: @[DnsQuestion(name: name, kind: PTR)]))
      name
    except ValueError as exc:
      raiseAssert "Invalid mDNS service name: " & exc.msg

  let limits = newInterfaceLimits()
  let inbound = newInboundLimits()
  proc interfacesChanged(indices: seq[uint32]) {.gcsafe, raises: [].} =
    let now = Moment.now()
    limits.prune(indices, now)
    inbound.prune(indices, now)

  return T(
    allowMismatchedIps: allowMismatchedIps,
    onPeerFound: onPeerFound,
    serviceName: name,
    interval: queryInterval,
    maxPendingCallbacks: maxPendingCallbacks,
    network:
      MdnsNetwork.new(networkInterfaceProvider, onInterfacesChanged = interfacesChanged),
    multicastLimits: limits,
    maxPeersPerPacket: maxPeersPerPacket,
    maxAddressesPerPacket: maxAddressesPerPacket,
    maxMdnsPeers: maxMdnsPeers,
    inboundResponseInterval: inboundResponseInterval,
    inboundLimits: inbound,
  )

func normalizedHost(address: TransportAddress): TransportAddress =
  if address.isV4Mapped():
    address.toIPv4()
  else:
    address

proc suitable(address: MultiAddress, requiredIp = Opt.none(IpAddress)): bool =
  let text = $address
  if not (text.startsWith("/ip4/") or text.startsWith("/ip6/")) or
      not isDialableMA(address):
    return false
  for protocol in ExcludedProtocols:
    if address.contains(protocol).get(false):
      return false
  let transportAddress = initTAddress(address).valueOr:
    return false
  let host = transportAddress.normalizedHost()
  if requiredIp.isSome and host.toIpAddress() != requiredIp.get():
    return false

  return
    host.port != Port(0) and not host.isLoopback() and not host.isMulticast() and
    not host.isUnspecified()

proc announcement*(
    service: MdnsService, peer: PeerInfo, instance: string, ttl: uint32
): DnsMessage =
  ## Construct a DNS-SD advertisement. Exposed for packet-level interoperability tests.
  let
    instanceName = @[instance] & service.serviceName
    hostName = @[instance, "local"]
  var message = DnsMessage(response: true)
  var strings: seq[string]
  var ips: seq[string]
  var textBytes = 0
  var srvPort: uint16
  for address in service.network.expandAddresses(
    if not service.owner.isNil() and service.owner.peerInfo == peer:
      service.owner.addressManager.boundAddrs
    else:
      peer.addrs
  ):
    if not suitable(address):
      continue
    let text = "dnsaddr=" & $address & "/p2p/" & $peer.peerId
    # Leave room for the DNS-SD names and records in a normal LAN datagram.
    if text.len > 255 or text in strings or textBytes + text.len > 900:
      continue
    let transportAddress = initTAddress(address).valueOr:
      continue
    if strings.len == 0:
      srvPort = uint16(transportAddress.port)
    strings.add(text)
    textBytes += text.len + 1
    address.getIp().ifValue(ip):
      if $ip notin ips:
        ips.add($ip)
        message.additionals.add(
          DnsRecord(
            name: hostName,
            kind: (if ip.family == IpAddressFamily.IPv4: A else: AAAA),
            ttl: ttl,
            cacheFlush: true,
            address: $ip,
          )
        )
  if strings.len == 0:
    return message
  message.answers =
    @[DnsRecord(name: service.serviceName, kind: PTR, target: instanceName, ttl: ttl)]
  message.additionals.add(
    DnsRecord(
      name: instanceName,
      kind: SRV,
      target: hostName,
      port: srvPort,
      ttl: ttl,
      cacheFlush: true,
    )
  )
  message.additionals.add(
    DnsRecord(
      name: instanceName, kind: TXT, strings: strings, ttl: ttl, cacheFlush: true
    )
  )
  return message

proc announcement*(service: MdnsService, peer: PeerInfo, instance: string): DnsMessage =
  # Round fractional seconds up so records remain valid for two full intervals.
  let nanos = service.interval.nanoseconds
  let seconds = nanos div 1_000_000_000 + int64(nanos mod 1_000_000_000 != 0)
  service.announcement(peer, instance, max(RecordTtl, uint32(seconds * 2)))

proc decodePeers(
    service: MdnsService, message: DnsMessage, self: PeerId, requiredIp: Opt[IpAddress]
): seq[MdnsPeer] =
  if not message.response:
    return @[]
  # rust-libp2p uses single-label TXT owners. A live PTR for this service
  # associates those names with the service in the same response.
  var shortInstances: HashSet[string]
  for record in message.answers:
    if record.kind == PTR and record.ttl > 0 and record.target.len == 1 and
        sameName(record.name, service.serviceName):
      shortInstances.incl(record.target[0].toLowerAscii())

  var grouped: Table[PeerId, seq[MultiAddress]]
  var order: seq[PeerId]
  var processedAddresses = 0
  block collectRecords:
    template collect(records: openArray[DnsRecord]) =
      for record in records:
        if record.kind != TXT or record.ttl == 0:
          continue
        let matchesService =
          if record.name.len == 1:
            record.name[0].toLowerAscii() in shortInstances
          else:
            record.name.len == service.serviceName.len + 1 and
              sameName(record.name[1 .. ^1], service.serviceName)
        if not matchesService:
          continue
        for text in record.strings:
          if not text.startsWith("dnsaddr="):
            continue
          if processedAddresses >= service.maxAddressesPerPacket:
            break collectRecords
          let address = MultiAddress.init(text[8 .. ^1]).valueOr:
            continue
          let (id, base) = parseFullAddress(address).valueOr:
            continue
          if id == self:
            continue
          if base.contains(P2pCodec).get(false) or not suitable(base, requiredIp):
            continue
          if not grouped.hasKey(id):
            if grouped.len >= service.maxPeersPerPacket:
              processedAddresses.inc
              continue
          elif base in grouped[id]:
            continue
          if not grouped.hasKey(id):
            grouped[id] = @[]
            order.add(id)
          processedAddresses.inc
          grouped[id].add(base)

    collect(message.answers)
    collect(message.additionals)
  var found: seq[MdnsPeer]
  for id in order:
    found.add(MdnsPeer(peerId: id, addrs: grouped[id]))
  return found

proc peers*(service: MdnsService, message: DnsMessage, self: PeerId): seq[MdnsPeer] =
  ## Decode this service's live TXT records and group IP transport addresses by
  ## peer ID. mDNS is unauthenticated.
  service.decodePeers(message, self, Opt.none(IpAddress))

proc peers*(
    service: MdnsService, message: DnsMessage, self: PeerId, source: TransportAddress
): seq[MdnsPeer] =
  ## Apply the discovery policy to records received from this datagram source.
  if service.allowMismatchedIps:
    return service.peers(message, self)
  if source.family notin {AddressFamily.IPv4, AddressFamily.IPv6}:
    return @[]
  service.decodePeers(message, self, Opt.some(source.normalizedHost().toIpAddress()))

proc multicast(
    service: MdnsService, message: DnsMessage
) {.async: (raises: [CancelledError]).} =
  try:
    discard await service.network.multicast(encodeMessage(message))
  except ValueError:
    debug "mDNS announcement encoding failed", err = getCurrentExceptionMsg()

proc advertise(service: MdnsService) {.async: (raises: [CancelledError]).} =
  service.advertisement = service.announcement(service.owner.peerInfo, service.instance)
  try:
    service.advertisementBytes = encodeMessage(service.advertisement)
  except ValueError:
    debug "mDNS announcement encoding failed", err = getCurrentExceptionMsg()
    service.advertisement = default(DnsMessage)
    service.advertisementBytes.setLen(0)
  if service.advertisement.answers.len > 0:
    discard await service.network.multicast(service.advertisementBytes)

proc maintain(service: MdnsService) {.async: (raises: [CancelledError]).} =
  var firstIteration = true
  while true:
    await service.advertise()
    await service.multicast(
      DnsMessage(
        questions: @[DnsQuestion(name: service.serviceName, kind: PTR)],
        answers: service.advertisement.answers,
      )
    )
    # Transports can still be binding during the first iteration. Retry locally
    # without sending additional queries until an advertisement is available.
    var remaining = service.interval
    while firstIteration and service.advertisement.answers.len == 0 and
        remaining > 0.seconds:
      let delay = min(1.seconds, remaining)
      await sleepAsync(delay)
      remaining = remaining - delay
      await service.advertise()
    firstIteration = false
    if remaining > 0.seconds:
      await sleepAsync(remaining)

proc storeDiscovery(peerStore: PeerStore, peer: MdnsPeer): seq[MultiAddress] =
  let addrs =
    peerStore.addressPolicy.dialableAddrs(peer.addrs, peerStore.allowUndialableAddrs)
  peerStore[AddressBook].extend(peer.peerId, addrs, AddressConfidence.Low)
  addrs

proc evictMdnsPeer(peerStore: PeerStore, peer: MdnsPeer) =
  let book = peerStore[AddressBook]
  let current = book.entries(peer.peerId)
  if current.len == 0:
    return
  let live = book[peer.peerId]
  let kept = current.filterIt(
    it.address in live and
      (it.address notin peer.addrs or it.confidence > AddressConfidence.Low)
  )
  if kept.len == current.len:
    return
  discard book.del(peer.peerId)
  for entry in kept:
    book.extend(peer.peerId, @[entry.address], entry.confidence)

proc retainMdnsPeer(service: MdnsService, switch: Switch, peer: MdnsPeer): bool =
  let stored = switch.peerStore.storeDiscovery(peer)
  if stored.len == 0:
    return false
  var tracked = MdnsPeer(peerId: peer.peerId, addrs: stored)
  for i in 0 ..< service.mdnsPeers.len:
    if service.mdnsPeers[i].peerId == peer.peerId:
      let prev = service.mdnsPeers[i]
      for address in prev.addrs:
        if tracked.addrs.len >= service.maxAddressesPerPacket:
          break
        if address notin tracked.addrs:
          tracked.addrs.add(address)
      service.mdnsPeers.delete(i)
      service.mdnsPeers.add(tracked)
      return true
  service.mdnsPeers.add(tracked)
  while service.mdnsPeers.len > service.maxMdnsPeers:
    let evicted = service.mdnsPeers[0]
    service.mdnsPeers.delete(0)
    switch.peerStore.evictMdnsPeer(evicted)
  true

proc notifyPeerFound(service: MdnsService, switch: Switch, peer: MdnsPeer) =
  if service.onPeerFound.isNil:
    return

  service.callbacks.keepItIf(not it.finished())
  if service.callbacks.len < service.maxPendingCallbacks:
    service.callbacks.add(service.onPeerFound(switch, peer))
  elif service.callbackLimitWarnings.allowLog():
    warn "mDNS discovery callback skipped: pending callback limit reached",
      peerId = peer.peerId, limit = service.maxPendingCallbacks

proc handleResponse(
    service: MdnsService, switch: Switch, message: DnsMessage, source: TransportAddress
) =
  if service.maxMdnsPeers <= 0:
    return
  for peer in service.peers(message, switch.peerId, source):
    discard service.retainMdnsPeer(switch, peer)
    service.notifyPeerFound(switch, peer)

proc isOwnQuery(service: MdnsService, message: DnsMessage): bool =
  # Our periodic query carries our own PTR as a known answer. This also
  # distinguishes it from queries sent by other services on this host.
  for record in message.answers:
    if record.kind == PTR and sameName(record.name, service.serviceName) and
        sameName(record.target, @[service.instance] & service.serviceName):
      return true
  false

proc findQuestion(service: MdnsService, message: DnsMessage): int =
  for i, question in message.questions:
    if sameName(question.name, service.serviceName) or
        sameName(question.name, @[service.instance] & service.serviceName) or
        sameName(question.name, @[service.instance, "local"]):
      return i
  -1

proc replyUnicast(
    service: MdnsService, message: DnsMessage, context: MdnsReplyContext
) {.async: (raises: []).} =
  var response = service.advertisement
  for record in response.answers.mitems:
    record.cacheFlush = false
  for record in response.additionals.mitems:
    record.cacheFlush = false
  if context.isLegacyQuery:
    response.id = message.id
    response.questions = message.questions
  let packet =
    try:
      encodeMessage(response)
    except ValueError:
      debug "mDNS datagram ignored", err = getCurrentExceptionMsg()
      return
  # Chronos requires a non-cancellable datagram callback.
  discard await noCancel service.network.reply(packet, context, true)

proc handleQuery(
    service: MdnsService, message: DnsMessage, context: MdnsReplyContext
) {.async: (raises: []).} =
  if not context.isLegacyQuery and service.isOwnQuery(message):
    return

  let matched = service.findQuestion(message)
  if matched < 0 or service.advertisement.answers.len == 0:
    return

  if message.questions[matched].unicastResponse or context.isLegacyQuery:
    await service.replyUnicast(message, context)
    return

  let ipv6 = context.isIpv6
  let index = context.interfaceIndex
  let limits = service.multicastLimits.get(index)
  if not limits[].acquire(ipv6, Moment.now()):
    return

  var sent = false
  try:
    # Chronos requires a non-cancellable datagram callback.
    sent =
      await noCancel service.network.reply(service.advertisementBytes, context, false)
  finally:
    limits[].finish(ipv6, sent, Moment.now(), MdnsResponseInterval)

proc received(
    service: MdnsService, switch: Switch, datagram: seq[byte], context: MdnsReplyContext
) {.async: (raises: []).} =
  if service.stopping or switch.isStopping or not service.network.isLocalSource(context):
    return

  let message =
    try:
      parseMessage(datagram)
    except ValueError:
      debug "mDNS datagram ignored", err = getCurrentExceptionMsg()
      return

  if message.response:
    if not service.inboundLimits.acquire(
      context.interfaceIndex, Moment.now(), service.inboundResponseInterval
    ):
      return
    service.handleResponse(switch, message, context.remote)
  else:
    await service.handleQuery(message, context)

proc makeInstanceName(rng: Rng): string =
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
  var name = newString(rng.rand(32, 63))
  for c in name.mitems:
    c = alphabet[rng.rand(0, alphabet.high)]
  name

proc tryStart*(
    service: MdnsService, switch: Switch
): Future[LPResult[void]] {.async: (raises: [CancelledError]).} =
  service.stopping = false
  if service.network.isOpen:
    return ok()
  service.owner = switch
  # Random instance labels avoid publishing the peer ID as a DNS host name.
  service.instance = makeInstanceName(switch.rng)
  proc onPacket(
      packet: seq[byte], context: MdnsReplyContext
  ): Future[void].Raising([]) =
    service.received(switch, packet, context)

  let opened = await service.network.open(onPacket)
  if opened.isErr:
    service.owner = nil
    return opened
  service.loop = service.maintain()
  info "mDNS discovery started", instance = service.instance
  return ok()

method start*(
    service: MdnsService, switch: Switch
) {.async: (raises: [CancelledError, LPError]).} =
  let started = await service.tryStart(switch)
  if started.isErr:
    warn "mDNS discovery unavailable", err = started.error

method stop*(
    service: MdnsService, switch: Switch
) {.async: (raises: [CancelledError]).} =
  service.stopping = true
  if not service.network.isOpen:
    return
  await noCancel service.callbacks.cancelAndWait()
  service.callbacks.setLen(0)
  if not service.loop.isNil:
    await noCancel service.loop.cancelAndWait()
    service.loop = nil
  let goodbye = service.announcement(switch.peerInfo, service.instance, 0)
  if goodbye.answers.len > 0:
    await noCancel service.multicast(goodbye)
  await noCancel service.network.close()
  service.owner = nil
  service.advertisement = default(DnsMessage)
  service.advertisementBytes.setLen(0)
  service.multicastLimits.clear()
  service.inboundLimits.clear()
  for peer in service.mdnsPeers:
    switch.peerStore.evictMdnsPeer(peer)
  service.mdnsPeers.setLen(0)
  info "mDNS discovery stopped"
