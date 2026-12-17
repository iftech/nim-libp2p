# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/[tables, math, sequtils, net]
from std/times import getTime, toUnix
import chronos, chronicles, results
import
  ../../[
    peerid, peerinfo, switch, multihash, cid, multicodec, multiaddress, routing_record,
    extended_peer_record,
  ]
import ../../crypto/crypto
import ../kademlia
import ../kademlia/types
import ../kademlia/protobuf as kademlia_protobuf
import
  ./[
    types, routing_table_manager, service_discovery_metrics, advertisement_cache,
    discovery_tracker,
  ]

logScope:
  topics = "libp2p service-discovery"

proc updateRegistrarMetrics(registrar: Registrar) {.raises: [].} =
  cd_registrar_cache_ads.set(registrar.ads.len.float64)
  cd_registrar_cache_services.set(registrar.ads.serviceLen.float64)
  cd_iptree_total_ips.set(registrar.ads.ipTree.ipsLen.float64)

proc pruneExpiredBounds[K](
    timestamps: var Table[K, Moment], bounds: var Table[K, Moment], now: Moment
) =
  var toRemove: seq[K] = @[]

  for k, bound in bounds:
    if now > bound:
      toRemove.add(k)

  for k in toRemove:
    timestamps.del(k)
    bounds.del(k)

proc pruneExpiredAds*(registrar: Registrar, advertExpiry: Duration) =
  #Always use seconds granularity
  let now = Moment.init(Moment.now().epochSeconds, Second)

  let expiredCount = registrar.ads.pruneExpired(now, advertExpiry)

  if expiredCount > 0:
    cd_registrar_ads_expired.inc(expiredCount.float64)
    registrar.updateRegistrarMetrics()

  pruneExpiredBounds(registrar.timestampService, registrar.boundService, now)
  pruneExpiredBounds(registrar.timestampIp, registrar.boundIp, now)

  debug "Pruned expired adverts", count = expiredCount

proc pruneExpiredAdsThrottled*(registrar: Registrar, advertExpiry: Duration) =
  let nowSecond = Moment.now().epochSeconds
  if registrar.lastPruneSecond == nowSecond:
    return

  registrar.lastPruneSecond = nowSecond
  registrar.pruneExpiredAds(advertExpiry)

proc advertiserIps*(
    disco: ServiceDiscovery, advertiser: PeerId, connectionIps: seq[IpAddress] = @[]
): seq[IpAddress] {.raises: [].} =
  ## Remote registrations use only IPs observed on the connection.
  let rawIps =
    if connectionIps.len > 0:
      connectionIps
    elif advertiser != disco.switch.peerId:
      @[]
    else:
      var addrs = disco.switch.peerStore[AddressBook][advertiser]
      if addrs.len == 0:
        addrs = disco.switch.peerInfo.addrs
      addrs.getIPs()

  rawIps.mapIt(it.canonicalIp()).deduplicate()

# Near a full cache the formula reaches uint32.high s; the cap keeps bounds prunable.
const MaxLowerBoundFactor* = 24

# Advertisers with no IP share an IP bound per service, as master's total-wait bound did.
func noAddressKey(serviceId: ServiceId): string =
  "noaddr/" & serviceId.toBytes().toHex()

type
  IpWait* = object
    key*: string
    wait*: Duration

  WaitingTime* = object
    service*: Duration
    ips*: seq[IpWait]

func clampWait(ns, maxNs: float64): Duration =
  round(ns.clamp(0.0, maxNs)).int64.nanoseconds

# IP similarity score for an advertiser with no IP: the maximum penalty.
const NoAddressIpScore = 1.0

func raiseToBound[K](
    wait: var Duration, bound: Table[K, Moment], key: K, now: Moment
) {.raises: [].} =
  ## Raises `wait` to the time left until the lower bound stored for `key`.
  if key in bound:
    wait = max(wait, bound.getOrDefault(key, now) - now)

func total*(w: WaitingTime): Duration {.raises: [].} =
  ## Sum of the service component and the largest IP component.
  var maxIp = ZeroDuration
  for ip in w.ips:
    if ip.wait > maxIp:
      maxIp = ip.wait
  w.service + maxIp

proc waitingTime*(
    registrar: Registrar,
    discoConfig: ServiceDiscoveryConfig,
    serviceId: ServiceId,
    advertiser: PeerId,
    advertiserIps: seq[IpAddress],
    now: Moment,
): WaitingTime {.raises: [].} =
  let advertCacheCap = registrar.ads.capacity
  let c = registrar.ads.len.uint64
  let c_s = registrar.ads.serviceCacheAdsLen(serviceId)

  let expiryNs = discoConfig.advertExpiry.seconds.float64 * Second.nanoseconds.float64
  let maxNs = (MaxLowerBoundFactor * discoConfig.advertExpiry).nanoseconds.float64

  # The spec's occupancy goes to infinity as c -> C, so at a full cache every
  # component with a positive score waits the cap; a zero score stays zero.
  let full = c >= advertCacheCap
  let occupancy =
    if full:
      0.0 # unused
    else:
      let ratio = c.float64 / advertCacheCap.float64
      let base = max(MinOccupancyBase, 1.0 - ratio)
      1.0 / pow(base, min(discoConfig.occupancyExp, MaxP_occ))

  template componentWait(score: float64): Duration =
    if full:
      if score > 0.0:
        clampWait(maxNs, maxNs)
      else:
        ZeroDuration
    else:
      clampWait(expiryNs * occupancy * score, maxNs)

  let serviceSim: float64 = c_s.float64 / advertCacheCap.float64
  var serviceWait = componentWait(serviceSim + discoConfig.safetyParam)
  serviceWait.raiseToBound(registrar.boundService, serviceId, now)

  var w = WaitingTime(service: serviceWait)
  if advertiserIps.len == 0:
    var ipWait = componentWait(discoConfig.ipSimCoefficient * NoAddressIpScore)
    let ipKey = noAddressKey(serviceId)
    ipWait.raiseToBound(registrar.boundIp, ipKey, now)
    w.ips.add(IpWait(key: ipKey, wait: ipWait))
    return w

  let replaced = registrar.ads.getCachedAd(serviceId, advertiser)
  for ip in advertiserIps:
    var n = registrar.ads.ipTree.countIp(ip)
    replaced.ifValue(cached):
      if ip in cached.ips:
        dec n
    let score =
      if n >= discoConfig.ipFree:
        1.0
      else:
        registrar.ads.ipTree.ipScore(ip)
    var ipWait = componentWait(discoConfig.ipSimCoefficient * score)
    let ipKey = $ip
    ipWait.raiseToBound(registrar.boundIp, ipKey, now)
    w.ips.add(IpWait(key: ipKey, wait: ipWait))
  w

proc updateLowerBounds*(
    registrar: Registrar, serviceId: ServiceId, w: WaitingTime, now: Moment
) {.raises: [].} =
  let prevTimestamp = registrar.timestampService.getOrDefault(serviceId, now)
  let prevBoundTimestamp = registrar.boundService.getOrDefault(serviceId, now)
  let prevWait = prevBoundTimestamp - prevTimestamp
  let elapsedDuration = now - prevTimestamp
  if w.service >= prevWait - elapsedDuration:
    registrar.boundService[serviceId] = now + w.service
    registrar.timestampService[serviceId] = now

  for ipWait in w.ips:
    let prevTimestamp = registrar.timestampIp.getOrDefault(ipWait.key, now)
    let prevBoundTimestamp = registrar.boundIp.getOrDefault(ipWait.key, now)
    let prevWait = prevBoundTimestamp - prevTimestamp
    let elapsedDuration = now - prevTimestamp
    if ipWait.wait >= prevWait - elapsedDuration:
      registrar.boundIp[ipWait.key] = now + ipWait.wait
      registrar.timestampIp[ipWait.key] = now

const OversizedAdvertisementCause* = "oversized"

const
  RegMissingAdvertisementCause* = "advertisement not set"
    ## Error cause of `isValidAdvertisement`.
  RegUndecodableCause* = "cannot decode" ## Error cause of `isValidAdvertisement`.
  RegOversizedServiceDataCause* = "oversized service data"
    ## Error cause of `isValidAdvertisement`.
  RegServiceMismatchCause* = "message & advertisement service mismatch"
    ## Error cause of `isValidAdvertisement`.
  RegTicketMismatchCause = "message & ticket advertisement mismatch"
  RegTicketInvalidCause = "ticket fails verification"
  RegTicketExpiredCause = "ticket outside valid time window"

proc isValidAdvertisement*(
    regMsg: RegisterMessage, serviceId: ServiceId
): LPResult[Advertisement] =
  let advertisment = regMsg.advertisement.valueOr:
    return err(RegMissingAdvertisementCause)

  if advertisment.len > MaxXPRSize:
    return err(OversizedAdvertisementCause)

  let ad = Advertisement.decode(advertisment).valueOr:
    return err(error, RegUndecodableCause)

  for svc in ad.data.services:
    if not svc.isValid():
      return err(RegOversizedServiceDataCause)

  if not ad.advertisesService(serviceId):
    return err(RegServiceMismatchCause)

  return ok(ad)

proc updateWaitAfterRetry*(
    disco: ServiceDiscovery,
    ticketOpt: Opt[Ticket],
    now: UnixTimestamp,
    wait: var Duration,
) =
  ticketOpt.ifValue(ticket):
    let totalWaitSoFar = now - ticket.tInit.get()
    wait -= totalWaitSoFar.seconds

proc isValidTicket(
    disco: ServiceDiscovery, regMsg: RegisterMessage, now: UnixTimestamp
): LPResult[Opt[Ticket]] {.raises: [].} =
  let ticket = regMsg.ticket.valueOr:
    return ok(Opt.none(Ticket))

  if ticket.advertisement.get(@[]) != regMsg.advertisement.get(@[]):
    return err(RegTicketMismatchCause)

  let registrarPubKey = disco.switch.localPeerInfo.publicKey

  if not ticket.verify(registrarPubKey):
    return err(RegTicketInvalidCause)

  let
    windowStart = ticket.tMod.get() + ticket.tWaitFor.get().seconds
    windowEnd = windowStart + disco.discoConfig.registrationWindow.seconds

  if now notin windowStart .. windowEnd:
    return err(RegTicketExpiredCause)

  return ok(Opt.some(ticket))

proc acceptAdvertisement*(
    disco: ServiceDiscovery,
    now: Moment,
    serviceId: ServiceId,
    advertiser: PeerId,
    ad: Advertisement,
    advertiserIps: seq[IpAddress],
): bool {.raises: [].} =
  ## Cache the ad and seat its advertiser; false when the cache refuses the ad.
  if not disco.registrar.ads.put(serviceId, advertiser, ad, advertiserIps, now):
    return false

  disco.registrar.updateRegistrarMetrics()

  discard disco.rtManager.addService(
    serviceId, disco.rtable, disco.config.replication, disco.discoConfig.bucketsCount,
    Registered,
  )

  let advertiserAddrs = disco.switch.peerStore[AddressBook][advertiser]
  if advertiserAddrs.len > 0:
    disco.rtManager.admitPeers(
      disco, serviceId, @[PeerInfo(peerId: advertiser, addrs: advertiserAddrs)]
    )

  true

proc seatSender(disco: ServiceDiscovery, serviceId: ServiceId, peerId: PeerId) =
  ## The admission probe dials the codec, so a querier that does not serve it gets no seat.
  let senderAddrs = disco.switch.peerStore[AddressBook][peerId]
  if senderAddrs.len == 0:
    return

  let sender = @[PeerInfo(peerId: peerId, addrs: senderAddrs)]
  disco.admitPeers(sender)
  disco.rtManager.admitPeers(disco, serviceId, sender)

proc getCloserPeers(
    disco: ServiceDiscovery, serviceId: ServiceId, requester: PeerId, count: int
): seq[Peer] =
  let maxPerBucket = CloserPeersPerBucket
  # Exclude the requester from its own reply.
  let exclude = [requester.toKey()]
  let table = disco.rtManager.getTable(serviceId)
  let keys =
    if table.isSome():
      table.get().randomPeersClosestFirst(disco.rng, count, maxPerBucket, exclude)
    else:
      # No table for this service: view the main table by distance to the
      # service (the spec's GETPEERS), not by distance to this node.
      disco.rtable.randomPeersClosestFirst(
        serviceId, disco.rng, count, maxPerBucket, disco.discoConfig.bucketsCount,
        exclude,
      )

  return disco.switch.toPeers(keys)

proc registration*(
    disco: ServiceDiscovery,
    peerId: PeerId,
    inMsg: Message,
    connectionIps: seq[IpAddress] = @[],
): Message =
  let serviceId = inMsg.key.valueOr(default(Key))
  if serviceId.len != IdLength:
    trace "Key not set or not of service id length: registration", msg = inMsg

    cd_register_requests.inc(
      labelValues = [$kademlia_protobuf.RegistrationStatus.Rejected]
    )

    return Message(
      msgType: Opt.some(MessageType.register),
      register: Opt.some(
        RegisterMessage(
          advertisement: Opt.none(seq[byte]),
          status: Opt.some(kademlia_protobuf.RegistrationStatus.Rejected),
          ticket: Opt.none(Ticket),
        )
      ),
    )

  disco.registrar.pruneExpiredAdsThrottled(disco.discoConfig.advertExpiry)

  let closerPeers = disco.getCloserPeers(serviceId, peerId, disco.discoConfig.fReturn)

  var msg = Message(
    msgType: Opt.some(MessageType.register),
    register: Opt.some(
      RegisterMessage(
        advertisement: Opt.none(seq[byte]),
        status: Opt.some(kademlia_protobuf.RegistrationStatus.Rejected),
        ticket: Opt.none(Ticket),
      )
    ),
    closerPeers: closerPeers,
  )

  let regMsg = inMsg.register.valueOr:
    trace "No register message"

    cd_register_requests.inc(
      labelValues = [$kademlia_protobuf.RegistrationStatus.Rejected]
    )

    return msg

  let ad = isValidAdvertisement(regMsg, serviceId).valueOr:
    trace "Invalid advertisement", error

    cd_register_requests.inc(
      labelValues = [$kademlia_protobuf.RegistrationStatus.Rejected]
    )

    return msg

  if disco.registrar.ads.hasNewer(serviceId, ad):
    trace "Stale advertisement", peerId = ad.data.peerId, seqNo = ad.data.seqNo

    cd_register_requests.inc(
      labelValues = [$kademlia_protobuf.RegistrationStatus.Rejected]
    )

    return msg

  disco.tracker.recordProvider(serviceId, ad.data.peerId, FromRegistration)

  #Always use seconds granularity
  let now = Moment.init(Moment.now().epochSeconds, Second)

  let unixNow = getTime().toUnix()

  let ticketOpt = disco.isValidTicket(regMsg, unixNow).valueOr:
    trace "Invalid ticket", error

    cd_register_requests.inc(
      labelValues = [$kademlia_protobuf.RegistrationStatus.Rejected]
    )

    return msg

  disco.seatSender(serviceId, peerId)

  let ips = disco.advertiserIps(peerId, connectionIps)
  let fullWait =
    disco.registrar.waitingTime(disco.discoConfig, serviceId, peerId, ips, now)
  var tWait = fullWait.total

  disco.updateWaitAfterRetry(ticketOpt, unixNow, tWait)

  # A refresh from the same IPs replaces its own slot in place, so it skips every wait.
  let refresh = disco.registrar.ads.isRefresh(serviceId, peerId, ad, ips)
  if refresh or tWait <= ZeroDuration:
    if disco.acceptAdvertisement(now, serviceId, peerId, ad, ips):
      msg.register.get().status.get() = kademlia_protobuf.RegistrationStatus.Confirmed

      cd_register_requests.inc(
        labelValues = [$kademlia_protobuf.RegistrationStatus.Confirmed]
      )

      return msg

    # Stale ads were rejected above, so the cache refused this ad for being full.
    # Every cached ad expires or is refreshed within advertExpiry, so retry then.
    trace "Cache full, issuing a ticket", serviceId
    tWait = disco.discoConfig.advertExpiry

  # the wire carries whole seconds; rounding down would open the window before the wait ends
  tWait = min(disco.discoConfig.advertExpiry, tWait).ceilSeconds().seconds

  disco.registrar.updateLowerBounds(serviceId, fullWait, now)

  var ticket = Ticket(
    advertisement: regMsg.advertisement,
    tInit: Opt.some(unixNow),
    tMod: Opt.some(unixNow),
    tWaitFor: Opt.some(tWait),
  )

  ticketOpt.ifValue(t):
    ticket.tInit = t.tInit

  if ticket.sign(disco.switch.localPeerInfo.privateKey).isErr:
    error "Failed to sign ticket"

    cd_register_requests.inc(
      labelValues = [$kademlia_protobuf.RegistrationStatus.Rejected]
    )

    return msg

  msg.register.get().status.get() = kademlia_protobuf.RegistrationStatus.Wait
  msg.register.get().ticket = Opt.some(ticket)

  cd_register_requests.inc(labelValues = [$kademlia_protobuf.RegistrationStatus.Wait])

  return msg

proc getAdvertisements*(
    disco: ServiceDiscovery, peerId: PeerId, msg: Message
): Message =
  let serviceId = msg.key.valueOr:
    trace "Key not set: getAdvertisements", msg
    return

  if serviceId.len != IdLength:
    trace "Key does not have service id length: getAdvertisements", msg
    return Message(
      msgType: Opt.some(MessageType.getAds),
      getAds: Opt.some(GetAdsMessage(advertisements: @[])),
    )

  disco.registrar.pruneExpiredAdsThrottled(disco.discoConfig.advertExpiry)
  disco.seatSender(serviceId, peerId)

  let cap = disco.discoConfig.fReturn
  let ads = disco.registrar.ads.getServiceCachedAds(serviceId, cap).mapIt(it.ad)

  let closerPeers = disco.getCloserPeers(serviceId, peerId, cap)

  let response = Message(
    msgType: Opt.some(MessageType.getAds),
    getAds: Opt.some(GetAdsMessage(advertisements: ads.encode(cap))),
    closerPeers: closerPeers,
  )

  return response
