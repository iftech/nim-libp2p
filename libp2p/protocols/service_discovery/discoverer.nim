# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/[sequtils, sets]
import chronos, chronicles, results
import ../../[peerid, switch, multiaddress, extended_peer_record]
import ../../utils/future
import ../kademlia
import ../kademlia/types
import
  ./[
    types, routing_table_manager, service_discovery_metrics, registrar, connection,
    discovery_tracker, dial_backoff,
  ]

logScope:
  topics = "libp2p service-discovery"

const
  DiscoGetAdsNotFoundCause = "get ads message response not found"
  DiscoGetAdsTimeoutCause = "get ads timed out"
  DiscoNoServiceTableCause* = "service table not found for service id"
    ## Error cause of `lookup`.

type GetAdsResult = object
  ads: seq[Advertisement]
  closerPeers: seq[PeerInfo]

# results' `raiseResultDefect` (`.error` on an ok LPResult) sees `compiles($v)` pass, then the generic object `$` fails on PeerInfo.
func `$`(r: GetAdsResult): string =
  "GetAdsResult(ads: " & $len(r.ads) & ", closerPeers: " & $len(r.closerPeers) & ")"

type LookupWalk = object
  serviceId: ServiceId
  searchTable: RoutingTable
  limit: int
  found: HashSet[Advertisement]
  learned: seq[seq[Key]] ## closer peers filed by the bucket they fall in
  bucketIdx: int ## the bucket the walk is at
  inflight: seq[Future[LPResult[GetAdsResult]]]
  queried, succeeded, failed, pending: int

proc validAds(ads: seq[seq[byte]], serviceId: ServiceId): seq[Advertisement] =
  var validAds: seq[Advertisement] = @[]
  for adBuf in ads:
    if adBuf.len == 0 or adBuf.len > MaxXPRSize:
      continue

    let ad = Advertisement.decode(adBuf).valueOr:
      trace "Failed to decode advertisement", error
      continue

    if not ad.advertisesService(serviceId):
      trace "Advert service mismatch", serviceId
      continue

    if not ad.isValid():
      trace "Advertisement violates XPR or ServiceInfo size limits", serviceId
      continue

    validAds.add(ad)
  return validAds

proc atMostOnePerBucket(
    disco: ServiceDiscovery, searchTable: RoutingTable, closerPeers: seq[PeerInfo]
): seq[PeerInfo] =
  ## Cap each responder to one peer per service bucket before merging
  ## replies. Exclude self before counting.
  var capped: seq[PeerInfo] = @[]
  var filled = initHashSet[int]()
  for peer in closerPeers:
    if peer.peerId == disco.switch.peerInfo.peerId:
      continue
    let bucketIdx = searchTable.bucketIndex(peer.peerId.toKey())
    if filled.containsOrIncl(bucketIdx):
      trace "Closer peer beyond one per bucket", bucket = bucketIdx, peer = peer.peerId
      continue
    capped.add(peer)
  return capped

proc localGetAds(disco: ServiceDiscovery, msg: Message): LPResult[Message] =
  return ok(disco.getAdvertisements(disco.switch.peerInfo.peerId, msg))

proc dispatchGetAds(
    disco: ServiceDiscovery,
    peerId: PeerId,
    serviceId: ServiceId,
    addrs: seq[MultiAddress],
): Future[LPResult[GetAdsResult]] {.async: (raises: [CancelledError]), gcsafe.} =
  trace "Getting adverts", serviceId, registrar = peerId

  let msg = Message(msgType: Opt.some(MessageType.getAds), key: Opt.some(serviceId))

  let replyRes =
    if peerId == disco.switch.peerInfo.peerId:
      disco.localGetAds(msg)
    else:
      await disco.send(peerId, addrs, msg)

  let reply = replyRes.valueOr:
    return err(error)

  let getAdsMsg = reply.getAds.valueOr:
    return err(DiscoGetAdsNotFoundCause)

  trace "Adverts found",
    serviceId, remote = peerId, count = getAdsMsg.advertisements.len

  return ok(
    GetAdsResult(
      ads: getAdsMsg.advertisements.validAds(serviceId),
      closerPeers: reply.closerPeers.toPeerInfos(),
    )
  )

proc peersToQuery(disco: ServiceDiscovery, peers: seq[Key]): seq[PeerId] =
  let peersToPick = min(disco.discoConfig.kLookup, peers.len)
  disco.rng.pick(peers, peersToPick).ifValue(picked):
    return picked.toPeerIds()
  else:
    return @[]

proc admitCloserPeers(
    disco: ServiceDiscovery, serviceId: ServiceId, peers: seq[PeerInfo]
) =
  disco.admitPeers(peers)
  disco.rtManager.admitPeers(disco, serviceId, peers)

proc processResponse(
    disco: ServiceDiscovery,
    serviceId: ServiceId,
    response: GetAdsResult,
    found: var HashSet[Advertisement],
    limit: int,
) =
  disco.admitCloserPeers(serviceId, response.closerPeers)

  # an ad past the caller's limit is still a provider this node found
  disco.tracker.recordProviders(serviceId, response.ads, FromLookup)

  for ad in response.ads:
    if found.len >= limit:
      break
    found.incl(ad)

proc queryGetAds(
    disco: ServiceDiscovery, peerId: PeerId, serviceId: ServiceId
): Future[LPResult[GetAdsResult]] {.async: (raises: [CancelledError]).} =
  let addrs = disco.switch.peerStore[AddressBook][peerId]
  let query = dispatchGetAds(disco, peerId, serviceId, addrs)
  if not await query.withTimeout(disco.config.timeout):
    await noCancel(query.cancelAndWait())
    disco.recordDialFailure(peerId, addrs)
    return err($peerId, DiscoGetAdsTimeoutCause)
  await query

proc registerInterest*(disco: ServiceDiscovery, serviceId: string): bool =
  ## Register interest in a service so its routing table is created and kept
  ## fresh by the refresh loop. No messages are sent and no ads are fetched
  ## here. This only prepopulates the per-service routing table to make subsequent
  ## `lookup` calls faster.
  let serviceHash = serviceId.hashServiceId()

  debug "Register interest", service = serviceId, serviceId = serviceHash

  disco.tracker.startInterest(serviceHash)

  disco.rtManager.addService(
    serviceHash, disco.rtable, disco.config.replication, disco.discoConfig.bucketsCount,
    Interest,
  )

proc unregisterInterest*(disco: ServiceDiscovery, serviceId: string) =
  ## Drop interest in a service. The per-service routing table is removed
  ## unless this node is also providing the service, in which case the table
  ## is kept for advertising.
  let serviceHash = serviceId.hashServiceId()

  debug "Unregister interest", service = serviceId, serviceId = serviceHash

  disco.tracker.stopInterest(serviceHash)

  disco.rtManager.removeService(serviceHash, Interest)

proc recordCloserPeers(
    disco: ServiceDiscovery,
    searchTable: RoutingTable,
    closerPeers: openArray[PeerInfo],
    afterBucket: int,
    learned: var seq[seq[Key]],
) =
  ## File closer peers into buckets the walk has not reached yet. Peers
  ## without a recorded address are skipped since they cannot be dialed.
  for peer in closerPeers:
    if peer.peerId == disco.switch.peerInfo.peerId or
        disco.switch.peerStore[AddressBook][peer.peerId].len == 0:
      continue
    let key = peer.peerId.toKey()
    let peerIdx = searchTable.bucketIndex(key)
    if peerIdx > afterBucket:
      learned[peerIdx].add(key)

func isFull(walk: ref LookupWalk): bool =
  len(walk.found) >= walk.limit

proc handleReply(
    disco: ServiceDiscovery, walk: ref LookupWalk, reply: LPResult[GetAdsResult]
) =
  var response = reply.valueOr:
    walk.failed.inc()
    return

  walk.succeeded.inc()
  response.closerPeers =
    disco.atMostOnePerBucket(walk.searchTable, response.closerPeers)
  disco.processResponse(walk.serviceId, response, walk.found, walk.limit)
  disco.recordCloserPeers(
    walk.searchTable, response.closerPeers, walk.bucketIdx, walk.learned
  )

proc collectReplies(disco: ServiceDiscovery, walk: ref LookupWalk) =
  for fut in walk.inflight.filterIt(it.completed()):
    disco.handleReply(walk, fut.value())
  walk.inflight.keepItIf(not it.finished())

proc awaitReplies(
    disco: ServiceDiscovery,
    walk: ref LookupWalk,
    watched: seq[Future[LPResult[GetAdsResult]]],
    deadline: Moment,
) {.async: (raises: [CancelledError]).} =
  while not walk.isFull() and watched.anyIt(not it.finished()):
    let left = deadline.timeLeft()
    if left.isZero():
      break
    discard await race(walk.inflight).withTimeout(left)
    disco.collectReplies(walk)

proc walkBuckets(
    disco: ServiceDiscovery, walk: ref LookupWalk
) {.async: (raises: [CancelledError]).} =
  ## Query the buckets from far to close. A bucket gets `lookupBucketWait`,
  ## then the walk moves on and its slow queries keep running, each capped at
  ## `config.timeout`.
  defer:
    disco.collectReplies(walk)
    walk.pending = len(walk.inflight)
    await noCancel(walk.inflight.cancelAndWait())

  for bucketIdx in 0 ..< len(walk.learned):
    if walk.isFull():
      return

    walk.bucketIdx = bucketIdx
    var candidates = walk.learned[bucketIdx]
    if bucketIdx < len(walk.searchTable.buckets):
      candidates.add(walk.searchTable.buckets[bucketIdx].peers)
    candidates = candidates.deduplicate()
    if len(candidates) == 0:
      continue

    let bucket = disco.peersToQuery(candidates).mapIt(
        Future[LPResult[GetAdsResult]](disco.queryGetAds(it, walk.serviceId))
      )
    walk.queried += len(bucket)
    walk.inflight.add(bucket)
    await disco.awaitReplies(
      walk, bucket, Moment.now() + disco.discoConfig.lookupBucketWait
    )

  # each query caps itself at `config.timeout`, so all end by this deadline
  await disco.awaitReplies(walk, walk.inflight, Moment.now() + disco.config.timeout)

proc lookup*(
    disco: ServiceDiscovery, serviceId: ServiceId, timeout = InfiniteDuration
): Future[LPResult[seq[Advertisement]]] {.async: (raises: [CancelledError]).} =
  ## Look up providers for a specific service id. Once `timeout` passes, it
  ## cancels the pending queries and returns the ads found so far.
  cd_lookup_requests.inc()

  disco.tracker.startInterest(serviceId)

  discard disco.rtManager.addService(
    serviceId, disco.rtable, disco.config.replication, disco.discoConfig.bucketsCount,
    Interest,
  )

  let searchTable = disco.rtManager.getTable(serviceId).valueOr:
    return err($serviceId, DiscoNoServiceTableCause)

  let walk = (ref LookupWalk)(
    serviceId: serviceId,
    searchTable: searchTable,
    limit: disco.discoConfig.fLookup,
    learned: newSeq[seq[Key]](bucketCount(searchTable.config.maxBuckets)),
  )
  var outcome = "cancelled"
  defer:
    debug "Service provider lookup finished",
      serviceId,
      outcome,
      advertisements = len(walk.found),
      queried = walk.queried,
      succeeded = walk.succeeded,
      failed = walk.failed,
      pending = walk.pending

  let local = await dispatchGetAds(
    disco, disco.switch.peerInfo.peerId, serviceId, disco.switch.peerInfo.addrs
  )
  local.ifValue(response):
    disco.processResponse(serviceId, response, walk.found, walk.limit)

  let walking = disco.walkBuckets(walk)
  try:
    if not await walking.withTimeout(timeout):
      # withTimeout leaves the walk running when `timeout` is zero
      await walking.cancelAndWait()
  except CancelledError as e:
    await noCancel(walking.cancelAndWait())
    raise e
  outcome =
    if not walking.completed():
      "deadline"
    elif walk.isFull():
      "limitReached"
    else:
      "completed"
  cd_lookup_peers_found.inc(len(walk.found).int64)
  return ok(walk.found.toSeq)
