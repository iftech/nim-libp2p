# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
{.used.}

import chronos, results, sequtils
import
  ../../../../libp2p/[
    crypto/crypto,
    peerid,
    protocols/kademlia,
    protocols/kademlia/types,
    protocols/service_discovery/advertiser,
    protocols/service_discovery/dial_backoff,
    protocols/service_discovery/discoverer,
    protocols/service_discovery/routing_table_manager,
    protocols/service_discovery/service_discovery_metrics,
    protocols/service_discovery/types,
    switch,
  ]
import ../../../../libp2p/protocols/kademlia/protobuf as kad_protobuf
import ../../../tools/[fault_stream, lifecycle, metrics_utils, unittest]
import ../utils
from ../../kademlia/utils import drainAdmissionProbes

const BucketWait = 50.millis

suite "Service Discovery Component - Lookup Get Ads":
  teardown:
    checkTrackers()

  asyncTest "GET_ADS on empty registrar cache returns no ads":
    let registrarNode = setupServiceDiscoveryNode()
    let discovererNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, discovererNode])
    await connect(registrarNode, discovererNode)

    let serviceId = "empty-service".hashServiceId()
    let lookupResp = await discovererNode.lookup(serviceId)
    check lookupResp.isOk()
    check lookupResp.get().len == 0

  asyncTest "GET_ADS returns ads stored in registrar cache":
    let conf = ServiceDiscoveryConfig.new(safetyParam = 0.0)
    let registrarNode = setupServiceDiscoveryNode(discoConfig = conf)
    let advertiserNode = setupServiceDiscoveryNode(discoConfig = conf)
    let discovererNode = setupServiceDiscoveryNode(discoConfig = conf)
    startAndDeferStop(@[registrarNode, advertiserNode, discovererNode])
    await connect(registrarNode, advertiserNode)
    await connect(registrarNode, discovererNode)

    let serviceName = "cached-service"
    let serviceId = serviceName.hashServiceId()
    let adBytes = makeAdvertisement(
        serviceName, advertiserNode.switch.localPeerInfo.privateKey
      )
      .encode()
      .get()

    let regResult =
      await advertiserNode.sendRegister(registrarNode.switch.peerId, serviceId, adBytes)
    check regResult.isOk()
    check regResult.get().status == kad_protobuf.RegistrationStatus.Confirmed

    let found = await discovererNode.lookup(serviceId)
    check found.isOk()
    check found.get().len == 1
    check found.containsPeer(advertiserNode)

  asyncTest "a stopped registrar returns no ads when targeted by lookup":
    let registrarNode = setupServiceDiscoveryNode()
    let discovererNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, discovererNode])
    await connect(registrarNode, discovererNode)

    let serviceName = "stopped-service"
    let serviceId = serviceName.hashServiceId()
    # The registrar caches an ad for the lookup to find.
    registrarNode.registrar.seedAd(serviceId, makeAdvertisement(serviceName))

    # A started registrar answers the lookup with its cached ad.
    check (await discovererNode.lookup(serviceId)).get().len == 1

    # Discovery stops on the registrar while its switch keeps running.
    await registrarNode.stop()

    let found = await discovererNode.lookup(serviceId)
    check:
      # The stopped registrar refuses the GET_ADS.
      found.get().len == 0

  asyncTest "lookup queries closer peers learned during the same lookup":
    let conf = ServiceDiscoveryConfig.new(safetyParam = 0.0)
    # The relay sits in bucket 0 and the holder in bucket 1, so the discoverer's
    # walk reaches the holder's bucket after the relay has named it.
    let (relayNode, holderNode, serviceName) = setupRegistrarsInDistinctBuckets(conf)
    let advertiserNode = setupServiceDiscoveryNode(discoConfig = conf)
    let discovererNode = setupServiceDiscoveryNode(discoConfig = conf)
    startAndDeferStop(@[holderNode, relayNode, advertiserNode, discovererNode])
    await connect(holderNode, advertiserNode)
    await connect(holderNode, relayNode)
    await connect(relayNode, discovererNode)

    let serviceId = serviceName.hashServiceId()
    let adBytes = makeAdvertisement(
        serviceName, advertiserNode.switch.localPeerInfo.privateKey
      )
      .encode()
      .get()
    let regResult =
      await advertiserNode.sendRegister(holderNode.switch.peerId, serviceId, adBytes)
    check regResult.isOk()
    check regResult.get().status == kad_protobuf.RegistrationStatus.Confirmed

    # Only the relay's reply can tell the discoverer about the holder.
    check not discovererNode.rtable.hasPeer(holderNode.switch.peerId.toKey())

    let found = await discovererNode.lookup(serviceId)
    check found.isOk()
    check found.get().len == 1
    check found.containsPeer(advertiserNode)

  asyncTest "local duplicates do not consume the remaining lookup quota":
    let conf = ServiceDiscoveryConfig.new(fLookup = 2, fReturn = 2)
    let registrarNode = setupServiceDiscoveryNode(discoConfig = conf)
    let discovererNode = setupServiceDiscoveryNode(discoConfig = conf)
    startAndDeferStop(@[registrarNode, discovererNode])
    await connect(registrarNode, discovererNode)

    let serviceName = "overlapping-service"
    let serviceId = serviceName.hashServiceId()
    let ads = @[makeAdvertisement(serviceName), makeAdvertisement(serviceName)]
    registrarNode.registrar.seedAds(serviceId, ads)

    # Duplicate the first remote result so it precedes the unseen advertisement.
    let firstAd = registrarNode.getAdsInCache(serviceId)[0]
    discovererNode.registrar.seedAd(serviceId, firstAd)

    let found = await discovererNode.lookup(serviceId)
    require found.isOk()
    check:
      found.get().len == 2
      ads[0] in found.get()
      ads[1] in found.get()

  asyncTest "two seqNos of one advertiser each consume the lookup quota":
    # TODO: iftech/nim-libp2p#3483
    const fLookup = 2
    let conf = ServiceDiscoveryConfig.new(fLookup = fLookup)
    let discovererNode = setupServiceDiscoveryNode(discoConfig = conf)

    let (queriedFirst, queriedSecond, serviceName) =
      setupRegistrarsInDistinctBuckets(conf)
    let serviceId = serviceName.hashServiceId()

    startAndDeferStop(@[discovererNode, queriedFirst, queriedSecond])
    await connect(discovererNode, queriedFirst)
    await connect(discovererNode, queriedSecond)

    let advertiserKey = PrivateKey.random()
    let olderAd = makeAdvertisement(serviceName, privateKey = advertiserKey, seqNo = 1)
    let newerAd = makeAdvertisement(serviceName, privateKey = advertiserKey, seqNo = 2)
    let otherAd = makeAdvertisement(serviceName)

    # The lookup reads discovererNode's own registrar before walking the buckets.
    discovererNode.registrar.seedAd(serviceId, olderAd)
    # queriedFirst answers with the advertiser's newer seqNo.
    queriedFirst.registrar.seedAd(serviceId, newerAd)
    # queriedSecond, in the next bucket, answers with another advertiser's ad.
    queriedSecond.registrar.seedAd(serviceId, otherAd)

    let found = await discovererNode.lookup(serviceId)
    check:
      # The advertiser's two seqNos fill the lookup quota.
      found.get().len == fLookup
      olderAd in found.get()
      newerAd in found.get()
      # The quota is full before the lookup reaches queriedSecond.
      otherAd notin found.get()

  asyncTest "GET_ADS respects F_return limit":
    const fReturn = 2
    let conf = ServiceDiscoveryConfig.new(fReturn = fReturn)
    # fReturn is set on registrarNode only.
    let registrarNode = setupServiceDiscoveryNode(discoConfig = conf)
    let discovererNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, discovererNode])
    await connect(registrarNode, discovererNode)

    let serviceName = "limited-service"
    let serviceId = serviceName.hashServiceId()

    # registrarNode caches more ads than fReturn.
    let ads = newSeqWith(fReturn + 2, makeAdvertisement(serviceName))
    registrarNode.registrar.seedAds(serviceId, ads)

    let found = await discovererNode.lookup(serviceId)
    check:
      # registrarNode sends only fReturn of its cached ads.
      found.get().len == fReturn

  asyncTest "a discoverer keeps every ad of a reply beyond its own F_return":
    const fReturn = 2
    let conf = ServiceDiscoveryConfig.new(fReturn = fReturn)
    let registrarNode = setupServiceDiscoveryNode()
    # fReturn is set on discovererNode only.
    let discovererNode = setupServiceDiscoveryNode(discoConfig = conf)
    startAndDeferStop(@[registrarNode, discovererNode])
    await connect(registrarNode, discovererNode)

    let serviceName = "over-f-return-service"
    let serviceId = serviceName.hashServiceId()

    # registrarNode caches more ads than fReturn.
    let ads = newSeqWith(fReturn + 2, makeAdvertisement(serviceName))
    registrarNode.registrar.seedAds(serviceId, ads)

    let found = await discovererNode.lookup(serviceId)
    check:
      # discovererNode keeps every ad registrarNode sends.
      found.get().len == ads.len

  asyncTest "discoverer discards ads with the service not matching the key":
    let registrarNode = setupServiceDiscoveryNode()
    let discovererNode = setupServiceDiscoveryNode()
    startAndDeferStop(@[registrarNode, discovererNode])
    await connect(registrarNode, discovererNode)

    let serviceIdA = "service-A".hashServiceId()
    let adB = makeAdvertisement(serviceId = "service-B")
    # Plant ad for service-B under key for service-A.
    # The registrar will return it, the discoverer must drop it.
    registrarNode.registrar.seedAd(serviceIdA, adB)

    let found = await discovererNode.lookup(serviceIdA)
    check found.isOk()
    check found.get().len == 0

  asyncTest "lookup stops querying once F_lookup ads are found":
    # fLookup small so one GET_ADS response fits under ServiceDiscoveryMaxMsgSize.
    const fLookup = 8
    let conf = ServiceDiscoveryConfig.new(
      safetyParam = 0.0, fLookup = fLookup, fReturn = fLookup
    )
    let discovererNode = setupServiceDiscoveryNode(discoConfig = conf)

    let (queriedFirst, queriedSecond, serviceName) =
      setupRegistrarsInDistinctBuckets(conf)
    let serviceId = serviceName.hashServiceId()

    startAndDeferStop(@[discovererNode, queriedFirst, queriedSecond])
    await connect(discovererNode, queriedFirst)
    await connect(discovererNode, queriedSecond)

    # The first-queried registrar fills the result on its own.
    var firstBucketAds: seq[Advertisement]
    for _ in 0 ..< fLookup:
      firstBucketAds.add(makeAdvertisement(serviceName))
    queriedFirst.registrar.seedAds(serviceId, firstBucketAds)

    # The other should never be queried, so should not appear in the result.
    let otherKey = PrivateKey.random()
    let otherAd = makeAdvertisement(serviceName, privateKey = otherKey)
    let otherPeerId = PeerId.init(otherKey).get()
    queriedSecond.registrar.seedAd(serviceId, otherAd)

    let found = await discovererNode.lookup(serviceId)
    check:
      found.get().len == fLookup
      not found.get().anyIt(it.data.peerId == otherPeerId)

  asyncTest "lookup queries K_lookup registrars per bucket":
    const kLookup = 2
    let conf = ServiceDiscoveryConfig.new(
      safetyParam = 0.0, kLookup = kLookup, fLookup = 30, fReturn = 1
    )
    let discovererNode = setupServiceDiscoveryNode(discoConfig = conf)

    let (registrars, serviceName) = setupRegistrarsInSameBucket(conf, kLookup + 2)
    let serviceId = serviceName.hashServiceId()

    startAndDeferStop(@[discovererNode] & registrars)
    for registrar in registrars:
      await connect(discovererNode, registrar)
      registrar.registrar.seedAd(serviceId, makeAdvertisement(serviceName))

    let found = await discovererNode.lookup(serviceId)
    check:
      found.isOk()
      found.get().len == kLookup

  asyncTest "lookup queries a registrar once when it is in the search table and in a reply":
    let conf = ServiceDiscoveryConfig.new()
    # The lookup queries farRegistrarNode first, then closeRegistrarNode.
    let (farRegistrarNode, closeRegistrarNode, serviceName) =
      setupRegistrarsInDistinctBuckets(conf)
    let discovererNode = setupServiceDiscoveryNode(discoConfig = conf)
    startAndDeferStop(@[discovererNode, farRegistrarNode, closeRegistrarNode])

    # The discoverer knows both registrars, so its search table has both.
    await connect(discovererNode, farRegistrarNode)
    await connect(discovererNode, closeRegistrarNode)
    # farRegistrarNode knows closeRegistrarNode, so its reply has it as a closer peer.
    await connect(farRegistrarNode, closeRegistrarNode)

    let getAdsLabel = $kad_protobuf.MessageType.getAds
    let sentBefore = metricValue(cd_messages_sent, [getAdsLabel])
    let found = await discovererNode.lookup(serviceName.hashServiceId())

    check:
      found.isOk()
      # One request and one reply for each of the two registrars.
      metricValue(cd_messages_sent, [getAdsLabel]) == sentBefore + 4.0

  asyncTest "lookup iterates buckets from farthest to closest":
    # fLookup=1, only the first-queried registrar's ad is returned
    let conf = ServiceDiscoveryConfig.new(safetyParam = 0.0, fLookup = 1)
    let discovererNode = setupServiceDiscoveryNode(discoConfig = conf)

    let (queriedFirst, queriedSecond, serviceName) =
      setupRegistrarsInDistinctBuckets(conf)
    let serviceId = serviceName.hashServiceId()

    startAndDeferStop(@[discovererNode, queriedFirst, queriedSecond])
    await connect(discovererNode, queriedFirst)
    await connect(discovererNode, queriedSecond)

    let firstBucketKey = PrivateKey.random()
    let firstBucketAd = makeAdvertisement(serviceName, privateKey = firstBucketKey)
    let secondBucketAd = makeAdvertisement(serviceName)
    queriedFirst.registrar.seedAd(serviceId, firstBucketAd)
    queriedSecond.registrar.seedAd(serviceId, secondBucketAd)

    let found = await discovererNode.lookup(serviceId)
    check:
      found.get().len == 1
      found.get()[0].data.peerId == PeerId.init(firstBucketKey).get()

  asyncTest "discoverer learns closer peers from GET_ADS reply":
    let discovererNode = setupServiceDiscoveryNode()
    let registrarNode = setupServiceDiscoveryNode()
    let otherNode = setupServiceDiscoveryNode()

    startAndDeferStop(@[discovererNode, registrarNode, otherNode])
    await connect(registrarNode, otherNode)
    await connect(registrarNode, discovererNode)

    let
      serviceId = "service".hashServiceId()
      otherKey = otherNode.switch.peerId.toKey()

    check:
      not discovererNode.rtable.hasPeer(otherKey)
      discovererNode.rtManager.getTable(serviceId).isNone()

    let found = await discovererNode.lookup(serviceId)
    check:
      found.get().len == 0

    await discovererNode.drainAdmissionProbes()
    let serviceTable = discovererNode.rtManager.getTable(serviceId).get()
    check:
      serviceTable.hasPeer(otherKey)
      discovererNode.rtable.hasPeer(otherKey)

  asyncTest "closer peers from one registrar are capped at one per bucket":
    let conf = ServiceDiscoveryConfig.new(safetyParam = 0.0)

    # Three candidates share a service bucket. K_register is 3, so the registrar
    # names all of them in a single reply and only the cap keeps them apart.
    let (sharedBucketNodes, serviceName) = setupRegistrarsInSameBucket(conf, 3)

    # The registrar and the discoverer sit in another bucket, so neither takes a
    # slot the shared bucket would otherwise use.
    let otherBucketKeys = serviceBucketLookupTable[serviceName][1]
    let registrarNode = setupServiceDiscoveryNode(
      discoConfig = conf,
      privateKey = Opt.some(PrivateKey.init(otherBucketKeys[0]).get()),
    )
    let discovererNode = setupServiceDiscoveryNode(
      discoConfig = conf,
      privateKey = Opt.some(PrivateKey.init(otherBucketKeys[1]).get()),
    )

    startAndDeferStop(@[registrarNode, discovererNode] & sharedBucketNodes)
    for node in sharedBucketNodes:
      await connect(registrarNode, node)
    await connect(registrarNode, discovererNode)

    let serviceId = serviceName.hashServiceId()
    let sharedBucketKeys = sharedBucketNodes.mapIt(it.switch.peerId.toKey())

    # Only the registrar's reply can name them.
    check:
      sharedBucketKeys.allIt(registrarNode.rtable.hasPeer(it))
      not sharedBucketKeys.anyIt(discovererNode.rtable.hasPeer(it))

    let found = await discovererNode.lookup(serviceId)
    check found.isOk()

    await discovererNode.drainAdmissionProbes()
    let serviceTable = discovererNode.rtManager.getTable(serviceId).get()
    check:
      sharedBucketKeys.countIt(serviceTable.hasPeer(it)) == 1
      sharedBucketKeys.countIt(discovererNode.rtable.hasPeer(it)) == 1

  asyncTest "lookup skips advertisement bytes that do not decode":
    let registrarNode = setupServiceDiscoveryNode()
    let discovererNode = setupServiceDiscoveryNode()
    let serviceName = "junk-service"
    let adBytes = makeAdvertisement(
        serviceName, discovererNode.switch.localPeerInfo.privateKey
      )
      .encode()
      .get()
    let reply = kad_protobuf.Message(
      msgType: kad_protobuf.MessageType.getAds,
      getAds: Opt.some(
        kad_protobuf.GetAdsMessage(
          advertisements: @[@[], @[1'u8, 2, 3], newSeq[byte](MaxXPRSize + 1), adBytes]
        )
      ),
    )
    registrarNode.handler = readThenReplyTillEof(reply.encode())
    startAndDeferStop(@[registrarNode, discovererNode])
    await connect(registrarNode, discovererNode)

    let found = await discovererNode.lookup(serviceName.hashServiceId())
    require found.isOk()
    check found.get().len == 1

  asyncTest "lookup gives up on a registrar that never replies":
    let kadConfig = KadDHTConfig.new(timeout = 200.millis, disableBootstrapping = true)
    let registrarNode =
      setupServiceDiscoveryNode(xprPublishing = false, kadConfig = kadConfig)
    let discovererNode =
      setupServiceDiscoveryNode(xprPublishing = false, kadConfig = kadConfig)
    registrarNode.handler = readTillEof()
    startAndDeferStop(@[registrarNode, discovererNode])
    await connect(registrarNode, discovererNode)

    let started = Moment.now()
    let found = await discovererNode.lookup("silent-service".hashServiceId())
    require found.isOk()
    check:
      found.get().len == 0
      Moment.now() - started < 5.seconds
      discovererNode.dialBackedOff(
        registrarNode.switch.peerId, registrarNode.switch.peerAddrs
      )

  asyncTest "lookup reaches an ad behind silent buckets before its timeout":
    const
      SilentBuckets = 3
      QueryTimeout = 2.secs
      LookupTimeout = 1.secs
        # under QueryTimeout: waiting out one silent bucket misses the ad
    let conf =
      ServiceDiscoveryConfig.new(safetyParam = 0.0, lookupBucketWait = BucketWait)
    let kadConfig =
      KadDHTConfig.new(timeout = QueryTimeout, disableBootstrapping = true)
    let discovererNode =
      setupServiceDiscoveryNode(discoConfig = conf, kadConfig = kadConfig)
    let serviceName = "behind-silent-buckets"
    let serviceId = serviceName.hashServiceId()
    check discovererNode.registerInterest(serviceName)
    let table = discovererNode.rtManager.getTable(serviceId).get()

    var registrars: seq[ServiceDiscovery] = @[]
    for bucketIdx in 0 .. SilentBuckets:
      registrars.add(
        setupServiceDiscoveryNode(
          discoConfig = conf,
          privateKey = Opt.some(table.privateKeyInBucket(bucketIdx)),
          kadConfig = kadConfig,
        )
      )
    for silent in registrars[0 ..< SilentBuckets]:
      silent.handler = readTillEof()
    let holder = registrars[SilentBuckets]
    let ad = makeAdvertisement(serviceName)
    holder.registrar.seedAd(serviceId, ad)
    startAndDeferStop(registrars & discovererNode)
    for registrar in registrars:
      await connect(registrar, discovererNode)
      check table.insert(registrar.switch.peerId)

    let found = await discovererNode.lookup(serviceId, LookupTimeout)
    check found.get() == @[ad]

  asyncTest "lookup timeout returns the ads found before it":
    const
      QueryTimeout = 3.secs
      LookupTimeout = 500.millis
    let conf =
      ServiceDiscoveryConfig.new(safetyParam = 0.0, lookupBucketWait = BucketWait)
    let kadConfig =
      KadDHTConfig.new(timeout = QueryTimeout, disableBootstrapping = true)
    let (holder, silent, serviceName) = setupRegistrarsInDistinctBuckets(conf)
    let discovererNode =
      setupServiceDiscoveryNode(discoConfig = conf, kadConfig = kadConfig)
    let serviceId = serviceName.hashServiceId()
    let ad = makeAdvertisement(serviceName)
    holder.registrar.seedAd(serviceId, ad)
    silent.handler = readTillEof()
    startAndDeferStop(@[holder, silent, discovererNode])
    await connect(holder, discovererNode)
    await connect(silent, discovererNode)

    let started = Moment.now()
    let found = await discovererNode.lookup(serviceId, LookupTimeout)
    check:
      found.get() == @[ad]
      Moment.now() - started < QueryTimeout

  asyncTest "lookup keeps a reply that arrives after the walk moved on":
    let conf =
      ServiceDiscoveryConfig.new(safetyParam = 0.0, lookupBucketWait = BucketWait)
    let (late, next, serviceName) = setupRegistrarsInDistinctBuckets(conf)
    let discovererNode = setupServiceDiscoveryNode(discoConfig = conf)
    let ad = makeAdvertisement(serviceName)
    let adBytes = ad.encode().get()
    let walkedOn = newAsyncEvent()

    proc adsReply(ads: seq[seq[byte]]): seq[byte] =
      kad_protobuf.Message(
        msgType: kad_protobuf.MessageType.getAds,
        getAds: Opt.some(kad_protobuf.GetAdsMessage(advertisements: ads)),
      ).encode()

    late.handler = proc(
        stream: Stream, proto: ProtoCodec
    ) {.async: (raises: [CancelledError]).} =
      try:
        discard await stream.readLp(ServiceDiscoveryMaxMsgSize)
        # Hold the reply until the walk queries the next bucket.
        await walkedOn.wait()
        await stream.writeLp(adsReply(@[adBytes]))
      except LPStreamError as e:
        raiseAssert "unexpected error: " & e.msg
      finally:
        await noCancel stream.close()
    next.handler = proc(
        stream: Stream, proto: ProtoCodec
    ) {.async: (raises: [CancelledError]).} =
      try:
        discard await stream.readLp(ServiceDiscoveryMaxMsgSize)
        walkedOn.fire()
        await stream.writeLp(adsReply(@[]))
      except LPStreamError as e:
        raiseAssert "unexpected error: " & e.msg
      finally:
        await noCancel stream.close()
    startAndDeferStop(@[late, next, discovererNode])
    await connect(late, discovererNode)
    await connect(next, discovererNode)

    let found = await discovererNode.lookup(serviceName.hashServiceId())
    check found.get() == @[ad]

  asyncTest "lookup stops at fLookup without waiting for a slow query":
    const
      QueryTimeout = 3.secs
      Limit = 1
    let conf = ServiceDiscoveryConfig.new(
      safetyParam = 0.0, fLookup = Limit, lookupBucketWait = BucketWait
    )
    let kadConfig =
      KadDHTConfig.new(timeout = QueryTimeout, disableBootstrapping = true)
    # The first bucket is silent, so the walk reaches the holder after BucketWait.
    let (silent, holder, serviceName) = setupRegistrarsInDistinctBuckets(conf)
    let discovererNode =
      setupServiceDiscoveryNode(discoConfig = conf, kadConfig = kadConfig)
    let serviceId = serviceName.hashServiceId()
    let ad = makeAdvertisement(serviceName)
    holder.registrar.seedAd(serviceId, ad)
    silent.handler = readTillEof()
    startAndDeferStop(@[holder, silent, discovererNode])
    await connect(holder, discovererNode)
    await connect(silent, discovererNode)

    let started = Moment.now()
    let found = await discovererNode.lookup(serviceId)
    check:
      found.get() == @[ad]
      Moment.now() - started < QueryTimeout
