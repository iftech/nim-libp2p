# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/[net, sequtils, tables]
import chronos, results
import ../../peerid
import ../../utils/[iptree, opt]
import ./types

export types

proc len*(c: AdvertisementCache): int =
  c.count

proc serviceLen*(c: AdvertisementCache): int =
  c.byService.len

proc serviceCacheAdsLen*(c: AdvertisementCache, serviceId: ServiceId): int =
  c.byService.withValue(serviceId, peers):
    return peers[].len
  0

proc contains*(c: AdvertisementCache, serviceId: ServiceId): bool =
  serviceId in c.byService

proc contains*(c: AdvertisementCache, serviceId: ServiceId, advertiser: PeerId): bool =
  c.byService.withValue(serviceId, peers):
    return advertiser in peers[]
  false

proc getServiceCachedAds*(
    c: AdvertisementCache, serviceId: ServiceId, limit: int
): seq[CachedAd] =
  if limit <= 0:
    return @[]
  var ads: seq[CachedAd]
  c.byService.withValue(serviceId, peers):
    ads = newSeqOfCap[CachedAd](min(limit, peers[].len))
    for _, cachedAd in peers[]:
      if ads.len >= limit:
        break
      ads.add(cachedAd)
  ads

proc getCachedAd*(
    c: AdvertisementCache, serviceId: ServiceId, advertiser: PeerId
): Opt[CachedAd] =
  c.byService.withValue(serviceId, peers):
    return peers[].getOpt(advertiser)
  Opt.none(CachedAd)

proc cachedIps*(
    c: AdvertisementCache, serviceId: ServiceId, advertiser: PeerId
): seq[IpAddress] =
  ## IPs of the cached ad, if any, without copying the ad itself.
  c.byService.withValue(serviceId, peers):
    peers[].withValue(advertiser, cachedAd):
      return cachedAd[].ips
  @[]

proc remove(c: AdvertisementCache, serviceId: ServiceId, advertiser: PeerId) =
  c.byService.withValue(serviceId, peers):
    peers[].withValue(advertiser, cachedAd):
      c.ipTree.removeIps(cachedAd[].ips)
      peers[].del(advertiser)
      dec c.count
    if peers[].len > 0:
      return

    c.byService.del(serviceId)
    if not c.onServiceRemoved.isNil():
      c.onServiceRemoved(serviceId)

proc hasNewer*(c: AdvertisementCache, serviceId: ServiceId, ad: Advertisement): bool =
  ## True when the service holds an ad signed by the same peer with a higher seqNo.
  c.byService.withValue(serviceId, peers):
    for _, cachedAd in peers[]:
      if cachedAd.ad.data.peerId == ad.data.peerId and
          cachedAd.ad.data.seqNo > ad.data.seqNo:
        return true
  false

proc isRefresh*(
    c: AdvertisementCache,
    serviceId: ServiceId,
    advertiser: PeerId,
    ad: Advertisement,
    ips: openArray[IpAddress],
): bool {.raises: [].} =
  ## True when `advertiser` holds an ad for the service from the same signer, with a
  ## seqNo no higher than `ad` and the same IP set, so the IP tree stays unchanged.
  c.byService.withValue(serviceId, peers):
    peers[].withValue(advertiser, cachedAd):
      let incoming = ips.deduplicate()
      return
        cachedAd[].ad.data.peerId == ad.data.peerId and
        cachedAd[].ad.data.seqNo <= ad.data.seqNo and
        len(incoming) == len(cachedAd[].ips) and incoming.allIt(it in cachedAd[].ips)
  false

proc removeSuperseded(c: AdvertisementCache, serviceId: ServiceId, ad: Advertisement) =
  var superseded: seq[PeerId]
  c.byService.withValue(serviceId, peers):
    for advertiser, cachedAd in peers[]:
      if cachedAd.ad.data.peerId == ad.data.peerId and
          cachedAd.ad.data.seqNo < ad.data.seqNo:
        superseded.add(advertiser)

  for advertiser in superseded:
    c.remove(serviceId, advertiser)

proc put*(
    c: AdvertisementCache,
    serviceId: ServiceId,
    advertiser: PeerId,
    ad: Advertisement,
    ips: seq[IpAddress],
    now: Moment,
): bool {.raises: [].} =
  ## Insert or replace the ad for `(serviceId, advertiser)`; false on a newer cached ad or a full cache.
  if c.hasNewer(serviceId, ad):
    return false

  c.removeSuperseded(serviceId, ad)

  let ips = ips.deduplicate()

  c.byService.withValue(serviceId, peers):
    if advertiser in peers[]:
      peers[].withValue(advertiser, cachedAd):
        c.ipTree.removeIps(cachedAd[].ips)
        cachedAd[] = CachedAd(ad: ad, advertiser: advertiser, ips: ips, timestamp: now)
        c.ipTree.insertIps(ips)
      return true

  if c.count.uint64 >= c.capacity:
    return false

  if serviceId notin c.byService:
    c.byService[serviceId] = initTable[PeerId, CachedAd]()
  c.byService.withValue(serviceId, peers):
    peers[][advertiser] =
      CachedAd(ad: ad, advertiser: advertiser, ips: ips, timestamp: now)
  c.ipTree.insertIps(ips)
  inc c.count
  true

proc pruneExpired*(c: AdvertisementCache, now: Moment, expiry: Duration): int =
  ## Remove cachedAds whose timestamp is older than `expiry`. Returns how many
  ## cachedAds were removed.
  let cutoff = now - expiry
  var
    removed = 0
    toRemove: seq[(ServiceId, PeerId)]

  for serviceId, peers in c.byService:
    for advertiser, cachedAd in peers:
      if cachedAd.timestamp < cutoff:
        toRemove.add((serviceId, advertiser))

  for (serviceId, advertiser) in toRemove:
    c.remove(serviceId, advertiser)
    inc removed

  removed

proc clear*(c: AdvertisementCache) =
  var removed = newSeqOfCap[ServiceId](c.byService.len)
  for serviceId in c.byService.keys:
    removed.add(serviceId)

  c.byService.clear()
  c.ipTree = IpTree.new()
  c.count = 0

  if c.onServiceRemoved.isNil():
    return
  for serviceId in removed:
    c.onServiceRemoved(serviceId)
