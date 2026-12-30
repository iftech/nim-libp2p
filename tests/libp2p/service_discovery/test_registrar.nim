# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
{.used.}

import std/sequtils
from std/times import getTime, toUnix
import chronos, math, results, tables, net
import
  ../../../libp2p/[
    crypto/crypto,
    extended_peer_record,
    multiaddress,
    peerid,
    peerstore,
    protocols/kademlia/routing_table,
    protocols/service_discovery/advertisement_cache,
    protocols/service_discovery/connection,
    protocols/service_discovery/discoverer,
    protocols/service_discovery/registrar,
    protocols/service_discovery/types,
    routing_record,
    signed_envelope,
    stream/connection,
  ]
import ../../../libp2p/protocols/kademlia/protobuf as kadprotobuf
import ../../../libp2p/utils/future
import ../../tools/[crypto, unittest, multiaddress]
import ./utils
from ../kademlia/utils import drainAdmissionProbes

func initMoment(secs: int64): Moment =
  Moment.init(secs, Second)

func inFloatSecs(d: Duration): float64 =
  d.secs.float64

proc makeAdvertisementWithServices(
    services: seq[ServiceInfo],
    privateKey: PrivateKey = PrivateKey.random(),
    addrs: seq[MultiAddress] = @[],
    seqNo: uint64 = UnixTimestamp.now().uint64,
): Advertisement =
  let peerId = PeerId.init(privateKey).get()
  var addressInfos: seq[AddressInfo]
  for address in addrs:
    addressInfos.add(AddressInfo(address: address))

  let extRecord = ExtendedPeerRecord(
    peerId: peerId, seqNo: seqNo, addresses: addressInfos, services: services
  )
  SignedExtendedPeerRecord.init(privateKey, extRecord).get()

func safetyWait(config: ServiceDiscoveryConfig): Duration =
  round(
    config.advertExpiry.seconds.float64 * config.safetyParam * Second.nanoseconds.float64
  ).int64.nanoseconds

const
  WaitTestAdvertExpiry = 10.secs
  FractionalAdvertExpiry = 10500.millis
  RetryTestWindow = 10.secs

type OfferedWaitCase = object
  name: string
  advertExpiry: Duration
  safetyParam: float64
  offered: Duration

proc firstRegisterAtWait(
    advertExpiry: Duration, safetyParam: float64
): kadprotobuf.RegisterMessage =
  ## On an empty cache the wait is advertExpiry * safetyParam.
  let disco = setupServiceDiscoveryNode(
    discoConfig = ServiceDiscoveryConfig.new(
      advertExpiry = advertExpiry, safetyParam = safetyParam, ipSimCoefficient = 0.0
    )
  )
  let serviceName = "service"
  disco.registerAd(serviceName.hashServiceId(), makeAdvertisement(serviceName))

suite "Service Discovery Registrar - waitingTime":
  test "waitingTime returns low value for empty cache with no IP similarity":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new()
    let ad = makeAdvertisement(addrs = @[makeMultiAddress("10.0.0.1")])
    let now = Moment.now()
    let serviceId = makeServiceId()

    let w =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now).total

    check:
      w > ZeroDuration
      w == discoConfig.safetyWait()

  test "waitingTime increases with cache occupancy":
    # Small capacity so occupancy steps are distinguishable.
    let registrar = Registrar.new(100)
    let discoConfig = ServiceDiscoveryConfig.new()
    let serviceId1 = makeServiceId(1)
    let serviceId2 = makeServiceId(2)
    let ad1 = makeAdvertisement($serviceId1)
    let ad2 = makeAdvertisement($serviceId2)
    let now = Moment.now()

    registrar.seedAd(serviceId1, ad1, now)
    let w1 = registrar.waitingTime(
      discoConfig, serviceId1, PeerId(), ad1.ipsFromAd(), now
    ).total

    registrar.seedAd(serviceId2, ad2, now)
    let w2 = registrar.waitingTime(
      discoConfig, serviceId2, PeerId(), ad2.ipsFromAd(), now
    ).total

    check w1 < w2

  test "waitingTime increases with service similarity":
    let registrar = Registrar.new(100)
    let discoConfig = ServiceDiscoveryConfig.new()
    let serviceId1 = makeServiceId(1)
    let serviceId4 = makeServiceId(4)
    let ad1 = makeAdvertisement($serviceId1)
    let ad4 = makeAdvertisement($serviceId4)
    let ad5 = makeAdvertisement($serviceId4)
    let ad6 = makeAdvertisement($serviceId4)
    let now = Moment.now()

    # Three ads across three services → low serviceSim for serviceId1
    registrar.seedAd(serviceId1, ad1, now)
    registrar.seedAd(makeServiceId(2), makeAdvertisement($makeServiceId(2)), now)
    registrar.seedAd(makeServiceId(3), makeAdvertisement($makeServiceId(3)), now)
    let w1 = registrar.waitingTime(
      discoConfig, serviceId1, PeerId(), ad1.ipsFromAd(), now
    ).total

    registrar.ads.clear()

    # Three ads under one service → higher serviceSim
    registrar.seedAd(serviceId4, ad4, now)
    registrar.seedAd(serviceId4, ad5, now)
    registrar.seedAd(serviceId4, ad6, now)
    let w2 = registrar.waitingTime(
      discoConfig, serviceId4, PeerId(), ad4.ipsFromAd(), now
    ).total

    check w1 < w2

  test "waitingTime returns 0.0 IP similarity for IPs not in tree":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement(addrs = @[makeMultiAddress("192.168.1.1")])
    let now = Moment.now()

    check registrar.ads.ipTree.ipScore(
      IpAddress(family: IpAddressFamily.IPv4, address_v4: [192'u8, 168, 1, 1])
    ) == 0.0

    let w =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now).total

    check w == discoConfig.safetyWait()

  test "waitingTime uses maximum IP score across multiple addresses":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new()
    let serviceId = makeServiceId()
    let now = Moment.now()

    # Seed three nearby IPs under a filler service so the subject serviceSim is 0
    let filler = makeServiceId(99)
    for i in 10 .. 30:
      if i mod 10 == 0:
        let ip = "192.168.1." & $i
        registrar.seedAd(
          filler, makeAdvertisement(addrs = @[makeMultiAddress(ip)]), now
        )

    let ad = makeAdvertisement(
      addrs = @[
        makeMultiAddress("10.0.0.1"), # Different subnet – low score
        makeMultiAddress("192.168.1.50"), # Same subnet – high score
      ]
    )
    let w =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now).total

    check w > ZeroDuration

  test "below ipFree the IP component ignores every entry from the advertiser's IP":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new(advertExpiry = 100.secs)
    let now = initMoment(1000)
    let ip = parseIpAddress("192.168.1.10")
    let multiAddr = makeMultiAddress("192.168.1.10")
    let advertiserKey = PrivateKey.random()
    let advertiser = PeerId.init(advertiserKey).get()
    let firstService = makeServiceId(1)
    registrar.seedAd(
      firstService,
      makeAdvertisement($firstService, advertiserKey, addrs = @[multiAddr]),
      now,
    )
    for i in 2 .. 3:
      let serviceId = makeServiceId(byte(i))
      registrar.seedAd(
        serviceId, makeAdvertisement($serviceId, addrs = @[multiAddr]), now
      )

    let w = registrar.waitingTime(discoConfig, makeServiceId(9), advertiser, @[ip], now)

    check w.ips[0].wait == ZeroDuration

  test "at n == ipFree the IP component uses the full coefficient":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new(
      advertExpiry = 100.secs,
      occupancyExp = 0.0,
      safetyParam = 0.0,
      ipSimCoefficient = 0.5,
      ipFree = 2,
    )
    let now = initMoment(1000)
    let ip = parseIpAddress("192.168.1.10")
    let multiAddr = makeMultiAddress("192.168.1.10")
    for i in 1 .. 2:
      let serviceId = makeServiceId(byte(i))
      registrar.seedAd(
        serviceId, makeAdvertisement($serviceId, addrs = @[multiAddr]), now
      )

    let w = registrar.waitingTime(discoConfig, makeServiceId(9), PeerId(), @[ip], now)

    check w.ips[0].wait == 50.secs

  test "the replaced entry is not counted toward ipFree":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new(
      advertExpiry = 100.secs,
      occupancyExp = 0.0,
      safetyParam = 0.0,
      ipSimCoefficient = 1.0,
      ipFree = 2,
    )
    let now = initMoment(1000)
    let ip = parseIpAddress("192.168.1.10")
    let multiAddr = makeMultiAddress("192.168.1.10")
    let serviceId = makeServiceId(1)
    let advertiserKey = PrivateKey.random()
    let advertiser = PeerId.init(advertiserKey).get()
    registrar.seedAd(
      serviceId, makeAdvertisement($serviceId, advertiserKey, addrs = @[multiAddr]), now
    )
    let otherService = makeServiceId(2)
    registrar.seedAd(
      otherService, makeAdvertisement($otherService, addrs = @[multiAddr]), now
    )

    check registrar.ads.ipTree.countIp(ip) == 2
    let w = registrar.waitingTime(discoConfig, serviceId, advertiser, @[ip], now)

    check w.ips[0].wait == ZeroDuration

  test "two IPv6 addresses in one /64 share one IP bound key":
    let conf = ServiceDiscoveryConfig.new(advertExpiry = 100.secs, safetyParam = 0.0)
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    let now = initMoment(1000)
    let peerId = PeerId.random()
    let canonical = canonicalIp(parseIpAddress("2001:db8:1::1"))
    let ips = disco.advertiserIps(
      peerId, @[parseIpAddress("2001:db8:1::1"), parseIpAddress("2001:db8:1::2")]
    )

    check:
      ips.len == 1
      ips[0] == canonical

    let serviceId = makeServiceId(1)
    let w = disco.registrar.waitingTime(conf, serviceId, peerId, ips, now)
    updateLowerBounds(disco.registrar, serviceId, w, now)

    let other = disco.registrar.waitingTime(
      conf,
      makeServiceId(2),
      peerId,
      @[canonicalIp(parseIpAddress("2001:db8:1::2"))],
      now,
    )

    check:
      w.ips.len == 1
      w.ips[0].key == $canonical
      other.ips[0].key == w.ips[0].key
      disco.registrar.boundIp.hasKey(w.ips[0].key)

  test "waitingTime at cache capacity is the cap, not below the wait at C-1":
    let cap = 10
    let advertExpiry = 100.secs
    let registrar = Registrar.new(advertCacheCap = cap.uint64)
    # A small exponent keeps the wait at C-1 under the cap.
    let discoConfig =
      ServiceDiscoveryConfig.new(advertExpiry = advertExpiry, occupancyExp = 1.0)
    let serviceId = makeServiceId()
    let ips = makeAdvertisement().ipsFromAd()
    let now = Moment.now()

    registrar.ads.seedOccupancy(cap - 1, now)
    let wAlmostFull = registrar.waitingTime(discoConfig, serviceId, PeerId(), ips, now)
    check wAlmostFull.service < MaxLowerBoundFactor * advertExpiry
    for ip in wAlmostFull.ips:
      check ip.wait < MaxLowerBoundFactor * advertExpiry

    let last = makeServiceId(100)
    registrar.seedAd(last, makeAdvertisement($last), now)
    check len(registrar.ads) == cap

    let wFull = registrar.waitingTime(discoConfig, serviceId, PeerId(), ips, now)
    check wFull.service == MaxLowerBoundFactor * advertExpiry
    check wFull.ips.len > 0
    for ip in wFull.ips:
      check ip.wait == MaxLowerBoundFactor * advertExpiry

  test "waitingTime uses an occupancyExp above the default":
    const
      CacheCap = 10
      HalfFull = CacheCap div 2
      LargerP_occ = Default_P_occ + 2.0
    let registrar = Registrar.new(advertCacheCap = CacheCap)
    let ad = makeAdvertisement()
    let serviceId = makeServiceId(byte(HalfFull + 1)) # not among the seeded services
    let now = Moment.now()
    registrar.ads.seedOccupancy(HalfFull, now)

    let defaultConfig = ServiceDiscoveryConfig.new(ipSimCoefficient = 0.0)
    let largerConfig =
      ServiceDiscoveryConfig.new(occupancyExp = LargerP_occ, ipSimCoefficient = 0.0)
    let wDefault =
      registrar.waitingTime(defaultConfig, serviceId, PeerId(), ad.ipsFromAd(), now)
    let wLarger =
      registrar.waitingTime(largerConfig, serviceId, PeerId(), ad.ipsFromAd(), now)

    check wDefault.total < wLarger.total

  test "waitingTime caps each component at MaxLowerBoundFactor * advertExpiry":
    let cap = 10
    let registrar = Registrar.new(advertCacheCap = cap.uint64)
    let advertExpiry = 100.secs
    let discoConfig = ServiceDiscoveryConfig.new(
      advertExpiry = advertExpiry, safetyParam = 8.0, occupancyExp = 1.0
    )
    let serviceId = makeServiceId()
    let ips = makeAdvertisement().ipsFromAd()
    let now = Moment.now()

    # One slot stays free, so the formula runs instead of the full-cache cap.
    registrar.ads.seedOccupancy(cap - 1, now)

    # Occupancy 100 and serviceSim 0.1: the base is 81000s, above the 2400s cap.
    let w = registrar.waitingTime(discoConfig, serviceId, PeerId(), ips, now)
    check w.service == MaxLowerBoundFactor * advertExpiry

    registrar.updateLowerBounds(serviceId, w, now)
    check registrar.boundService[serviceId] == now + MaxLowerBoundFactor * advertExpiry
    registrar.ads.clear()

    # Uncapped, the formula gives at least 8000s here.
    let later =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ips, now + 50.secs)
    check later.service == MaxLowerBoundFactor * advertExpiry - 50.secs

  test "waitingTime caps each component where the formula's value overflows":
    const CacheCap = 40
    let registrar = Registrar.new(advertCacheCap = CacheCap)
    let discoConfig = ServiceDiscoveryConfig.new()
    let serviceId = makeServiceId(255) # not among the seeded services
    let now = Moment.now()

    # One slot stays free, so the formula runs instead of the full-cache cap.
    registrar.ads.seedOccupancy(CacheCap - 1, now)

    # An advertiser with no IP gets the maximum IP score, 1.
    let w = registrar.waitingTime(discoConfig, serviceId, PeerId(), @[], now)

    # A Duration holds up to 9.2e9 s.
    check:
      # Service: E / (1 - c/C)^P_occ * G = 900 s / (1 - 39/40)^10 * 1e-7 = 9.4e11 s.
      w.service == MaxLowerBoundFactor * Default_E
      w.ips.len == 1
      # IP: E / (1 - c/C)^P_occ * score = 900 s / (1 - 39/40)^10 * 1 = 9.4e18 s.
      w.ips[0].wait == MaxLowerBoundFactor * Default_E

  test "waitingTime formula includes safety parameter":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new(safetyParam = 0.5)
    # No addresses → IP score is 1.0 (max penalty when IPs are missing).
    let ad = makeAdvertisement()
    let now = Moment.now()
    let serviceId = makeServiceId()

    let w =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now).total

    # occupancy≈1, serviceSim=0, ipSim=1.0 for empty IP set
    let expected = ceil(
      discoConfig.advertExpiry.seconds.float64 *
        (discoConfig.ipSimCoefficient * 1.0 + discoConfig.safetyParam)
    )
    check abs(w.inFloatSecs - expected) < 1.0

  test "waitingTime ipSimCoefficient=0 eliminates IP similarity penalty":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new(ipSimCoefficient = 0.0)
    let serviceId = makeServiceId()
    let now = Moment.now()
    let filler = makeServiceId(99)

    for i in 1 .. 6:
      let ip = "192.168.1." & $i
      registrar.seedAd(filler, makeAdvertisement(addrs = @[makeMultiAddress(ip)]), now)
    # serviceSim for subject service is 0; occupancy is small
    let ad = makeAdvertisement(addrs = @[makeMultiAddress("192.168.1.7")])

    let w =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now).total

    check w < 10.seconds

  test "waitingTime ipSimCoefficient=1 (default) preserves IP similarity penalty":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new(ipSimCoefficient = 1.0)
    let serviceId = makeServiceId()
    let now = Moment.now()
    let filler = makeServiceId(99)

    for i in 1 .. 6:
      let ip = "192.168.1." & $i
      registrar.seedAd(filler, makeAdvertisement(addrs = @[makeMultiAddress(ip)]), now)
    let ad = makeAdvertisement(addrs = @[makeMultiAddress("192.168.1.7")])

    let w =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now).total

    check w > 500.seconds

  test "waitingTime enforces service lower bound when exists":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new(ipSimCoefficient = 0.0)
    let serviceId = makeServiceId()
    let ad = makeAdvertisement($serviceId, addrs = @[makeMultiAddress("192.168.1.1")])
    let now = initMoment(1000)

    registrar.boundService[serviceId] = initMoment(1500)
    registrar.timestampService[serviceId] = initMoment(1000)

    let w = registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now)

    check w.service == 500.secs

  test "waitingTime enforces IP lower bound when exists":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new()
    let ip = "192.168.1.50"
    let ad = makeAdvertisement(addrs = @[makeMultiAddress(ip)])
    let now = initMoment(1000)
    let serviceId = makeServiceId()

    registrar.boundIp[ip] = initMoment(1500)
    registrar.timestampIp[ip] = initMoment(1000)

    let w =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now).total

    check w >= 500.secs

  test "waitingTime IP lower bound is per IP address":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new()
    let ip1 = "192.168.1.1"
    let ip2 = "10.0.0.1"
    let now = initMoment(1000)
    let serviceId = makeServiceId()

    registrar.boundIp[ip1] = initMoment(1500)
    registrar.timestampIp[ip1] = initMoment(1000)

    let ad2 = makeAdvertisement(addrs = @[makeMultiAddress(ip2)])
    let w2 = registrar.waitingTime(
      discoConfig, serviceId, PeerId(), ad2.ipsFromAd(), now
    ).total

    let ad1 = makeAdvertisement(addrs = @[makeMultiAddress(ip1)])
    let w1 = registrar.waitingTime(
      discoConfig, serviceId, PeerId(), ad1.ipsFromAd(), now
    ).total

    check w1 > w2

  test "waitingTime sums the service bound and the largest IP bound":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new(advertExpiry = 2500.secs)
    let serviceId = makeServiceId()
    let ip1 = "192.168.1.1"
    let ip2 = "10.0.0.1"
    let now = initMoment(1000)

    registrar.boundService[serviceId] = initMoment(2000)
    registrar.timestampService[serviceId] = initMoment(1000)

    registrar.boundIp[ip1] = initMoment(3000)
    registrar.timestampIp[ip1] = initMoment(1000)

    registrar.boundIp[ip2] = initMoment(1500)
    registrar.timestampIp[ip2] = initMoment(1000)

    let ad = makeAdvertisement(
      $serviceId, addrs = @[makeMultiAddress(ip1), makeMultiAddress(ip2)]
    )

    let w =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now).total

    check w == 3000.secs

  test "waitingTime with IPv6 addresses contributes IP similarity":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new(safetyParam = 0.0)
    let serviceId = makeServiceId()
    let now = Moment.now()
    let filler = makeServiceId(99)

    # A neighboring /64, so the IP component comes from the shared prefix.
    registrar.seedAd(
      filler, makeAdvertisement(addrs = @[ma("/ip6/2001:db8::1/tcp/9000")]), now
    )

    let ad = makeAdvertisement(addrs = @[ma("/ip6/2001:db8:0:1::1/tcp/9000")])
    let w = registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now)

    check w.ips[0].wait > ZeroDuration

  test "waitingTime with mixed IPv4 and IPv6 addresses":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new()
    let serviceId = makeServiceId()
    let now = Moment.now()
    let filler = makeServiceId(99)

    registrar.seedAd(
      filler, makeAdvertisement(addrs = @[makeMultiAddress("192.168.1.1")]), now
    )

    let ipv4Addr = makeMultiAddress("192.168.1.50")
    let ipv6Addr = ma("/ip6/::1/tcp/9000")
    let ad = makeAdvertisement(addrs = @[ipv4Addr, ipv6Addr])

    let w =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now).total

    check w > ZeroDuration

  test "different advertCacheCap affects occupancy":
    let registrar = Registrar.new(10_000)
    let ad = makeAdvertisement()
    let now = Moment.now()
    let serviceId = makeServiceId()

    registrar.ads.seedOccupancy(100, now)

    let discoConfig = ServiceDiscoveryConfig.new()
    registrar.ads.capacity = 100
    let w1 =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now).total
    registrar.ads.capacity = 10_000
    let w2 =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now).total

    check w1 >= w2

  test "different occupancyExp changes wait time curve":
    let registrar = Registrar.new()
    let ad = makeAdvertisement()
    let now = Moment.now()
    let serviceId = makeServiceId()

    registrar.ads.seedOccupancy(500, now)

    let discoConfig1 = ServiceDiscoveryConfig.new(occupancyExp = 1.0)
    let w1 = registrar.waitingTime(
      discoConfig1, serviceId, PeerId(), ad.ipsFromAd(), now
    ).total

    let discoConfig2 = ServiceDiscoveryConfig.new(occupancyExp = 20.0)
    let w2 = registrar.waitingTime(
      discoConfig2, serviceId, PeerId(), ad.ipsFromAd(), now
    ).total

    check w2 >= w1

  test "different advertExpiry scales base wait time":
    let registrar = Registrar.new()
    let ad = makeAdvertisement()
    let now = Moment.now()
    let serviceId = makeServiceId()

    let discoConfig1 =
      ServiceDiscoveryConfig.new(safetyParam = 1.0, advertExpiry = 100.secs)
    let w1 = registrar.waitingTime(
      discoConfig1, serviceId, PeerId(), ad.ipsFromAd(), now
    ).total

    let discoConfig2 =
      ServiceDiscoveryConfig.new(safetyParam = 1.0, advertExpiry = 10000.secs)
    let w2 = registrar.waitingTime(
      discoConfig2, serviceId, PeerId(), ad.ipsFromAd(), now
    ).total

    check w2 > w1

  test "different safetyParam adds to wait time":
    let registrar = Registrar.new()
    let ad = makeAdvertisement()
    let now = Moment.now()
    let serviceId = makeServiceId()

    let discoConfig1 = ServiceDiscoveryConfig.new(safetyParam = 0.0)
    let w1 = registrar.waitingTime(
      discoConfig1, serviceId, PeerId(), ad.ipsFromAd(), now
    ).total

    let discoConfig2 = ServiceDiscoveryConfig.new(safetyParam = 1.0)
    let w2 = registrar.waitingTime(
      discoConfig2, serviceId, PeerId(), ad.ipsFromAd(), now
    ).total

    check w2 > w1

  test "occupancyExp of 0 gives occupancy of 1.0":
    let registrar = Registrar.new()
    let ad = makeAdvertisement()
    let now = Moment.now()
    # seedOccupancy uses ids 1 .. 250, so serviceSim stays 0 for this one
    let serviceId = makeServiceId(255)
    let discoConfig = ServiceDiscoveryConfig.new(occupancyExp = 0.0)

    # an empty cache has occupancy 1.0
    let emptyWait =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now).total

    registrar.ads.seedOccupancy(500, now)
    let w =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now).total

    check:
      emptyWait > ZeroDuration
      w == emptyWait

  test "waitingTime returns non-negative with stale high service lower bound":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement($serviceId)

    registrar.boundService[serviceId] = initMoment(100)
    registrar.timestampService[serviceId] = initMoment(0)

    let now = Moment.now()

    let w =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now).total

    check w >= ZeroDuration

  test "waitingTime returns non-negative with stale high IP lower bound":
    let registrar = Registrar.new()
    let discoConfig = ServiceDiscoveryConfig.new()
    let serviceId = makeServiceId()
    let ip = "10.0.0.1"

    registrar.boundIp[ip] = initMoment(50)
    registrar.timestampIp[ip] = initMoment(0)

    let ad = makeAdvertisement(addrs = @[makeMultiAddress(ip)])
    let now = Moment.now()

    let w =
      registrar.waitingTime(discoConfig, serviceId, PeerId(), ad.ipsFromAd(), now).total

    check w >= ZeroDuration

  test "service bound of one service does not raise another service from the same IP":
    let registrar = Registrar.new(100)
    let advertExpiry = 100.secs
    let conf = ServiceDiscoveryConfig.new(
      advertExpiry = advertExpiry, safetyParam = 0.5, ipSimCoefficient = 0.0
    )
    let serviceA = makeServiceId(1)
    let serviceB = makeServiceId(2)
    let ip = parseIpAddress("198.51.100.1")
    let now = initMoment(1000)

    registrar.boundService[serviceA] = now + 1000.secs
    registrar.timestampService[serviceA] = now

    let waitA = registrar.waitingTime(conf, serviceA, PeerId(), @[ip], now)
    check waitA.service == 1000.secs
    updateLowerBounds(registrar, serviceA, waitA, now)

    check registrar.boundIp["198.51.100.1"] == now

    let waitB = registrar.waitingTime(conf, serviceB, PeerId(), @[ip], now)
    check waitB.total == 50.secs

  test "IP bound from one advertiser does not raise wait for an advertiser on another IP":
    let registrar = Registrar.new(100)
    let advertExpiry = 100.secs
    let conf = ServiceDiscoveryConfig.new(
      advertExpiry = advertExpiry, safetyParam = 0.5, ipSimCoefficient = 0.0
    )
    let serviceId = makeServiceId(1)
    let ipX = parseIpAddress("198.51.100.1")
    let ipY = parseIpAddress("203.0.113.1")
    let now = initMoment(1000)

    registrar.boundIp["198.51.100.1"] = now + 1000.secs
    registrar.timestampIp["198.51.100.1"] = now

    let waitX = registrar.waitingTime(conf, serviceId, PeerId(), @[ipX], now)
    check waitX.ips[0].wait == 1000.secs
    updateLowerBounds(registrar, serviceId, waitX, now)

    check registrar.boundService[serviceId] == now + 50.secs

    let waitY = registrar.waitingTime(conf, serviceId, PeerId(), @[ipY], now)
    check waitY.total == 50.secs

  test "per-component bounds hold after lowering occupancy and score":
    let registrar = Registrar.new(100)
    let advertExpiry = 100.secs
    let conf = ServiceDiscoveryConfig.new(
      advertExpiry = advertExpiry,
      safetyParam = 1.0,
      occupancyExp = 1.0,
      ipSimCoefficient = 1.0,
    )
    let serviceId = makeServiceId(1)
    let filler = makeServiceId(2)
    let ip = parseIpAddress("192.168.1.50")
    let now = initMoment(1000)

    for i in 1 .. 5:
      let ad =
        makeAdvertisement($serviceId, addrs = @[makeMultiAddress("192.168.1." & $i)])
      registrar.seedAd(serviceId, ad, now)
    for i in 6 .. 10:
      let ad =
        makeAdvertisement($filler, addrs = @[makeMultiAddress("192.168.1." & $i)])
      registrar.seedAd(filler, ad, now)

    let wait = registrar.waitingTime(conf, serviceId, PeerId(), @[ip], now)
    check:
      wait.service > ZeroDuration
      wait.ips[0].wait > ZeroDuration
    updateLowerBounds(registrar, serviceId, wait, now)

    let elapsed = 5.secs
    registrar.ads.clear()
    let later = registrar.waitingTime(conf, serviceId, PeerId(), @[ip], now + elapsed)

    check:
      later.service >= wait.service - elapsed
      later.ips[0].wait >= wait.ips[0].wait - elapsed

  test "a request gets the formula's wait when less is left of the stored wait":
    let registrar = Registrar.new()
    let conf = ServiceDiscoveryConfig.new(advertExpiry = 100.secs, safetyParam = 0.5)
    let serviceId = makeServiceId()
    let now = initMoment(1000)

    # An advertiser with no IP gets the maximum IP score, 1.
    let firstWait = registrar.waitingTime(conf, serviceId, PeerId(), @[], now)
    # The registrar stores that wait: 50 s for the service and 100 s for the IP.
    updateLowerBounds(registrar, serviceId, firstWait, now)

    # 10 s later, 40 s and 90 s of the stored waits are left.
    let secondWait =
      registrar.waitingTime(conf, serviceId, PeerId(), @[], now + 10.secs)

    # The cache is still empty, so the formula gives the same wait as for the first request.
    check:
      # Service: E * G = 100 s * 0.5 = 50 s.
      secondWait.service == 50.secs
      # IP: E * score = 100 s * 1 = 100 s.
      secondWait.ips[0].wait == 100.secs

  test "a request that gets the stored wait does not restart it":
    # A zero safetyParam gives a registrar with an empty cache a zero waiting time,
    # so only a stored wait makes a request wait.
    let registrar = Registrar.new()
    let conf = ServiceDiscoveryConfig.new(safetyParam = 0.0)
    let serviceId = makeServiceId()
    let ip = parseIpAddress("198.51.100.1")
    let storedAt = initMoment(1000)
    let storedWaitEnd = storedAt + 100.secs

    # A wait of 100 s is stored for the service and for the IP.
    registrar.boundService[serviceId] = storedWaitEnd
    registrar.timestampService[serviceId] = storedAt
    registrar.boundIp[$ip] = storedWaitEnd
    registrar.timestampIp[$ip] = storedAt

    # A request that comes 10 s later gets the 90 s that are left.
    let now = storedAt + 10.secs
    let w = registrar.waitingTime(conf, serviceId, PeerId(), @[ip], now)
    check:
      w.service == 90.secs
      w.ips[0].wait == 90.secs

    # The registrar stores the wait it gave.
    updateLowerBounds(registrar, serviceId, w, now)
    # The stored wait still ends at the same time.
    check:
      registrar.boundService[serviceId] == storedWaitEnd
      registrar.boundIp[$ip] == storedWaitEnd

  test "total equals service plus the largest IP component":
    let registrar = Registrar.new(100)
    let conf = ServiceDiscoveryConfig.new(safetyParam = 0.5)
    let serviceId = makeServiceId(1)
    let filler = makeServiceId(2)
    let now = initMoment(1000)

    for i in 1 .. 6:
      let ad =
        makeAdvertisement($filler, addrs = @[makeMultiAddress("192.168.1." & $i)])
      registrar.seedAd(filler, ad, now)

    let lowIp = parseIpAddress("10.0.0.1")
    let highIp = parseIpAddress("192.168.1.50")
    let w = registrar.waitingTime(conf, serviceId, PeerId(), @[lowIp, highIp], now)

    check:
      w.ips.len == 2
      w.ips[0].key == $lowIp
      w.ips[1].key == $highIp
      w.ips[1].wait > w.ips[0].wait
      w.total == w.service + w.ips[1].wait

  test "no-address IP component is bounded per service":
    let registrar = Registrar.new(10)
    let advertExpiry = 100.secs
    let conf = ServiceDiscoveryConfig.new(
      advertExpiry = advertExpiry, safetyParam = 0.0, advertCacheCap = 10
    )
    let serviceId = makeServiceId(255)
    let now = initMoment(1000)
    registrar.ads.seedOccupancy(10, now)

    let w = registrar.waitingTime(conf, serviceId, PeerId(), @[], now)
    updateLowerBounds(registrar, serviceId, w, now)

    check registrar.boundIp[w.ips[0].key] == now + MaxLowerBoundFactor * advertExpiry

    registrar.ads.clear()
    let later = registrar.waitingTime(conf, serviceId, PeerId(), @[], now + 1.secs)

    check:
      later.ips.len == 1
      later.ips[0].wait == MaxLowerBoundFactor * advertExpiry - 1.secs
      later.total == MaxLowerBoundFactor * advertExpiry - 1.secs

    # Another service with no address only pays the empty-cache IP base.
    let other =
      registrar.waitingTime(conf, makeServiceId(254), PeerId(), @[], now + 1.secs)
    check other.ips[0].wait == advertExpiry

suite "Service Discovery Registrar - request handlers":
  test "registration caps the offered tWaitFor at advertExpiry":
    let advertExpiry = 100.secs
    let conf = ServiceDiscoveryConfig.new(
      advertExpiry = advertExpiry, safetyParam = 1.0, advertCacheCap = 10
    )
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let advertiserKey = PrivateKey.random()
    let advertiserId = PeerId.init(advertiserKey).get()
    let adBytes = makeAdvertisement(serviceName, advertiserKey).encode().get()

    disco.registrar.ads.seedOccupancy(10)

    let inMsg = kadprotobuf.Message(
      msgType: kadprotobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kadprotobuf.RegisterMessage(
          advertisement: adBytes,
          status: Opt.none(kadprotobuf.RegistrationStatus),
          ticket: Opt.none(Ticket),
        )
      ),
    )
    let reply = disco.registration(advertiserId, inMsg).register.get()

    check reply.status == kadprotobuf.RegistrationStatus.Wait
    check reply.ticket.get().tWaitFor == advertExpiry

  test "sustained overload keeps offering advertExpiry-length waits across retries":
    let advertExpiry = 100.secs
    let registrationWindow = 10.secs
    let conf = ServiceDiscoveryConfig.new(
      advertExpiry = advertExpiry,
      safetyParam = 1.0,
      advertCacheCap = 10,
      registrationWindow = registrationWindow,
    )
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let advertiserKey = PrivateKey.random()
    let advertiserId = PeerId.init(advertiserKey).get()
    let adBytes = makeAdvertisement(serviceName, advertiserKey).encode().get()

    disco.registrar.ads.seedOccupancy(10)

    let firstAttemptTime = getTime().toUnix() - advertExpiry.seconds
    var retryTicket = Ticket(
      advertisement: adBytes,
      tInit: firstAttemptTime,
      tMod: firstAttemptTime,
      tWaitFor: advertExpiry,
      signature: Opt.none(seq[byte]),
    )
    check retryTicket.sign(disco.switch.localPeerInfo.privateKey).isOk()

    let inMsg = kadprotobuf.Message(
      msgType: kadprotobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kadprotobuf.RegisterMessage(
          advertisement: adBytes,
          status: Opt.none(kadprotobuf.RegistrationStatus),
          ticket: Opt.some(retryTicket),
        )
      ),
    )
    let reply = disco.registration(advertiserId, inMsg).register.get()

    check:
      reply.status == kadprotobuf.RegistrationStatus.Wait
      reply.ticket.get().tWaitFor == advertExpiry
      # The new ticket keeps the time of the first attempt.
      reply.ticket.get().tInit == retryTicket.tInit

  test "registration stores the full waiting time as the lower bound":
    let advertExpiry = 100.secs
    let elapsed = 50.secs
    let conf = ServiceDiscoveryConfig.new(
      advertExpiry = advertExpiry, safetyParam = 1.0, advertCacheCap = 10
    )
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()

    disco.registrar.ads.seedOccupancy(10)

    let reply = disco.registerAd(serviceId, makeAdvertisement(serviceName))
    let issuedAt = disco.registrar.timestampService[serviceId]
    let wPrevious = disco.registrar.boundService[serviceId] - issuedAt

    check:
      reply.status == kadprotobuf.RegistrationStatus.Wait
      reply.ticket.get().tWaitFor == advertExpiry
      wPrevious > advertExpiry

    # An empty cache gives a small base wait, so the stored wait sets w.
    disco.registrar.ads.clear()
    let otherIp = @[parseIpAddress("200.0.0.1")]
    let w = disco.registrar.waitingTime(
      conf, serviceId, PeerId(), otherIp, issuedAt + elapsed
    )

    check w.total >= wPrevious - elapsed

  test "registration on retry stores the full waiting time, not the remaining wait":
    let advertExpiry = 100.secs
    let conf = ServiceDiscoveryConfig.new(
      advertExpiry = advertExpiry,
      safetyParam = 1.0,
      advertCacheCap = 10,
      registrationWindow = 10.secs,
    )
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let advertiserKey = PrivateKey.random()
    let advertiserId = PeerId.init(advertiserKey).get()
    let adBytes = makeAdvertisement(serviceName, advertiserKey).encode().get()

    disco.registrar.ads.seedOccupancy(10)

    let firstAttemptTime = getTime().toUnix() - advertExpiry.seconds
    var retryTicket = Ticket(
      advertisement: adBytes,
      tInit: firstAttemptTime,
      tMod: firstAttemptTime,
      tWaitFor: advertExpiry,
      signature: Opt.none(seq[byte]),
    )
    check retryTicket.sign(disco.switch.localPeerInfo.privateKey).isOk()

    let inMsg = kadprotobuf.Message(
      msgType: kadprotobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kadprotobuf.RegisterMessage(
          advertisement: adBytes,
          status: Opt.none(kadprotobuf.RegistrationStatus),
          ticket: Opt.some(retryTicket),
        )
      ),
    )
    let reply = disco.registration(advertiserId, inMsg).register.get()

    # A full cache waits the cap.
    check:
      reply.status == kadprotobuf.RegistrationStatus.Wait
      reply.ticket.get().tWaitFor == advertExpiry
      disco.registrar.boundService[serviceId] -
        disco.registrar.timestampService[serviceId] == MaxLowerBoundFactor * advertExpiry

  test "a retry ticket that owes no wait still waits at a full cache":
    let advertExpiry = 100.secs
    let cap = 10
    let conf = ServiceDiscoveryConfig.new(
      advertExpiry = advertExpiry,
      advertCacheCap = cap.uint64,
      registrationWindow = 10.secs,
    )
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let ad = makeAdvertisement(serviceName)
    let unixNow = getTime().toUnix()

    disco.registrar.ads.seedOccupancy(cap)

    # tInit is a full cap before tMod, so the retry owes no more wait.
    let tMod = unixNow - advertExpiry.seconds
    var retryTicket = Ticket(
      advertisement: ad.encode().get(),
      tInit: tMod - (MaxLowerBoundFactor * advertExpiry).seconds,
      tMod: tMod,
      tWaitFor: advertExpiry,
      signature: Opt.none(seq[byte]),
    )
    check retryTicket.sign(disco.switch.localPeerInfo.privateKey).isOk()

    let reply = disco.registerAd(serviceId, ad, ticket = Opt.some(retryTicket))

    check:
      reply.status == kadprotobuf.RegistrationStatus.Wait
      reply.ticket.get().tWaitFor == advertExpiry

  test "a full cache never issues a zero-second ticket when every score is zero":
    let advertExpiry = 100.secs
    let cap = 10
    let conf = ServiceDiscoveryConfig.new(
      advertExpiry = advertExpiry,
      advertCacheCap = cap.uint64,
      safetyParam = 0.0,
      ipSimCoefficient = 0.0,
    )
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()

    disco.registrar.ads.seedOccupancy(cap)

    # No ads for this service and no IP weight: every component scores zero.
    let w = disco.registrar.waitingTime(conf, serviceId, PeerId(), @[], Moment.now())
    check w.total == ZeroDuration

    let reply = disco.registerAd(serviceId, makeAdvertisement(serviceName))

    check:
      reply.status == kadprotobuf.RegistrationStatus.Wait
      reply.ticket.get().tWaitFor == advertExpiry

  test "registration at a full cache confirms a refresh from the same IPs only":
    let cap = 10
    let cachedSeqNo = 1'u64
    let cachedIps = @[parseIpAddress("198.51.100.9")]
    let otherIps = @[parseIpAddress("198.51.100.10")]
    type RefreshCase = object
      name: string
      seqNo: uint64
      ips: seq[IpAddress]
      status: kadprotobuf.RegistrationStatus
      cachedSeqNoAfter: uint64

    let cases = [
      RefreshCase(
        name: "refresh",
        seqNo: cachedSeqNo + 1,
        ips: cachedIps,
        status: kadprotobuf.RegistrationStatus.Confirmed,
        cachedSeqNoAfter: cachedSeqNo + 1,
      ),
      RefreshCase(
        name: "resend of the cached ad",
        seqNo: cachedSeqNo,
        ips: cachedIps,
        status: kadprotobuf.RegistrationStatus.Confirmed,
        cachedSeqNoAfter: cachedSeqNo,
      ),
      RefreshCase(
        name: "refresh from new IPs",
        seqNo: cachedSeqNo + 1,
        ips: otherIps,
        status: kadprotobuf.RegistrationStatus.Wait,
        cachedSeqNoAfter: cachedSeqNo,
      ),
    ]

    for c in cases:
      checkpoint c.name
      let conf = ServiceDiscoveryConfig.new(advertCacheCap = cap.uint64)
      let disco = setupServiceDiscoveryNode(discoConfig = conf)
      let serviceName = "service"
      let serviceId = serviceName.hashServiceId()
      let privateKey = PrivateKey.random()
      let cachedAd =
        makeAdvertisement(serviceName, privateKey = privateKey, seqNo = cachedSeqNo)
      let incomingAd =
        makeAdvertisement(serviceName, privateKey = privateKey, seqNo = c.seqNo)

      disco.registrar.ads.seedOccupancy(cap - 1)
      disco.registrar.seedAd(serviceId, cachedAd, ips = cachedIps)
      check len(disco.registrar.ads) == cap

      let reply = disco.registerAd(serviceId, incomingAd, c.ips)

      check:
        reply.status == c.status
        disco.registrar.ads
          .getCachedAd(serviceId, incomingAd.data.peerId)
          .get().ad.data.seqNo == c.cachedSeqNoAfter

  test "registration stores the full waiting time as the IP-level bound":
    let advertExpiry = 100.secs
    let conf = ServiceDiscoveryConfig.new(
      advertExpiry = advertExpiry, safetyParam = 1.0, advertCacheCap = 10
    )
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let connectionIps = @[parseIpAddress("198.51.100.200")]
    let ipKey = $connectionIps[0]
    let now = Moment.now()

    # Fill the cache from the same subnet so the IP component hits the cap.
    for i in 1 .. 10:
      let filler = makeServiceId(byte(i))
      disco.registrar.seedAd(
        filler,
        makeAdvertisement($filler, addrs = @[makeMultiAddress("198.51.100." & $i)]),
        now,
      )

    let reply =
      disco.registerAd(serviceId, makeAdvertisement(serviceName), connectionIps)

    check:
      reply.status == kadprotobuf.RegistrationStatus.Wait
      reply.ticket.get().tWaitFor == advertExpiry
      disco.registrar.boundIp[ipKey] - disco.registrar.timestampIp[ipKey] ==
        MaxLowerBoundFactor * advertExpiry

    # Another service from the same IP still gets the stored IP wait.
    disco.registrar.ads.clear()
    let issuedAt = disco.registrar.timestampIp[ipKey]
    let w = disco.registrar.waitingTime(
      conf, hashServiceId("other"), PeerId(), connectionIps, issuedAt + 50.secs
    )

    # Remaining IP bound plus the empty-cache service base (advertExpiry * safetyParam).
    let expected = MaxLowerBoundFactor * advertExpiry - 50.secs + advertExpiry
    check w.total in expected .. expected + 1.secs

  test "a wait stored for a /64 applies to every IPv6 address in it":
    # A zero safetyParam gives a registrar with an empty cache a zero waiting time,
    # so only a stored wait makes an advertiser wait.
    let disco = setupServiceDiscoveryNode(
      discoConfig = ServiceDiscoveryConfig.new(safetyParam = 0.0)
    )
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let ad = makeAdvertisement(serviceName)
    # The registrar keys the wait stored for an IPv6 address by its /64.
    let ipKey = $parseIpAddress("2001:db8:1::")
    let now = Moment.now()

    # A wait of 100 s is stored for 2001:db8:1::/64.
    disco.registrar.boundIp[ipKey] = now + 100.secs
    disco.registrar.timestampIp[ipKey] = now

    # An address in the /64 gets the stored wait.
    let reply = disco.registerAd(serviceId, ad, @[parseIpAddress("2001:db8:1::2")])
    check reply.status == kadprotobuf.RegistrationStatus.Wait

    # An address in the neighboring /64 gets no stored wait.
    let neighborReply =
      disco.registerAd(serviceId, ad, @[parseIpAddress("2001:db8:1:1::1")])
    check neighborReply.status == kadprotobuf.RegistrationStatus.Confirmed

  test "registration stores a waiting time below the cap unchanged":
    let advertExpiry = 100.secs
    let conf = ServiceDiscoveryConfig.new(
      advertExpiry = advertExpiry,
      safetyParam = 1.0,
      advertCacheCap = 10,
      occupancyExp = 1.0,
      ipSimCoefficient = 0.0,
    )
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()

    disco.registrar.ads.seedOccupancy(5)

    let reply = disco.registerAd(serviceId, makeAdvertisement(serviceName))

    # Half-full cache: advertExpiry * 1 / (1 - 0.5) * safetyParam = 2 * advertExpiry.
    check:
      reply.status == kadprotobuf.RegistrationStatus.Wait
      reply.ticket.get().tWaitFor == advertExpiry
      disco.registrar.boundService[serviceId] -
        disco.registrar.timestampService[serviceId] == 2 * advertExpiry

  test "registration offers the wait rounded up to a whole second and capped at advertExpiry":
    let cases = [
      OfferedWaitCase(
        name: "1.2 s",
        advertExpiry: WaitTestAdvertExpiry,
        safetyParam: 0.12,
        offered: 2.secs,
      ),
      OfferedWaitCase(
        name: "0.4 s",
        advertExpiry: WaitTestAdvertExpiry,
        safetyParam: 0.04,
        offered: 1.secs,
      ),
      OfferedWaitCase(
        name: "2 s",
        advertExpiry: WaitTestAdvertExpiry,
        safetyParam: 0.2,
        offered: 2.secs,
      ),
      # The formula truncates E to 10 s, so the wait is 10.2 s, under the cap, and rounds up to 11 s.
      OfferedWaitCase(
        name: "10.2 s under a 10.5 s expiry",
        advertExpiry: FractionalAdvertExpiry,
        safetyParam: 1.02,
        offered: 11.secs,
      ),
    ]
    for c in cases:
      checkpoint c.name
      let reply = firstRegisterAtWait(c.advertExpiry, c.safetyParam)

      check:
        reply.status == kadprotobuf.RegistrationStatus.Wait
        reply.ticket.get().tWaitFor == c.offered

  test "a first REGISTER gets a ticket for the formula's waiting time":
    let conf = ServiceDiscoveryConfig.new(
      advertExpiry = 100.secs,
      advertCacheCap = 10,
      occupancyExp = 2.0,
      safetyParam = 0.01,
    )
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let cachedIps = @[parseIpAddress("192.0.2.1")]
    # The connection IP shares 4 leading bits with the one cached IP, so it scores 4/32.
    let connectionIps = @[parseIpAddress("203.0.113.1")]

    # Half-full cache, with one ad for the same service.
    disco.registrar.ads.seedOccupancy(4)
    disco.registrar.seedAd(serviceId, makeAdvertisement(serviceName), ips = cachedIps)

    let reply =
      disco.registerAd(serviceId, makeAdvertisement(serviceName), connectionIps)

    # E / (1 - c/C)^P_occ * (c_s/C + score + G):
    # 100 s / (1 - 5/10)^2 * (1/10 + 4/32 + 0.01) = 94 s.
    check:
      reply.status == kadprotobuf.RegistrationStatus.Wait
      reply.ticket.get().tWaitFor == 94.secs

  test "registration at the default wait confirms a retry presented at the start of the ticket window":
    # A wide window keeps a stalled runner inside it.
    let disco = setupServiceDiscoveryNode(
      discoConfig = ServiceDiscoveryConfig.new(registrationWindow = RetryTestWindow)
    )
    # A new IP scores 0, so the wait is advertExpiry * safetyParam alone.
    let connectionIps = @[parseIpAddress("198.51.100.42")]
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let ad = makeAdvertisement(serviceName)

    let first = disco.registerAd(serviceId, ad, connectionIps)
    check first.status == kadprotobuf.RegistrationStatus.Wait

    # Move the ticket back in time so that now is the first second of its window.
    var ticket = first.ticket.get()
    let offered = ticket.tWaitFor.get()
    ticket.tInit = ticket.tInit.get() - offered.seconds
    ticket.tMod = ticket.tMod.get() - offered.seconds
    check ticket.sign(disco.switch.localPeerInfo.privateKey).isOk()

    let reply = disco.registerAd(serviceId, ad, connectionIps, ticket)

    check:
      reply.status == kadprotobuf.RegistrationStatus.Confirmed
      disco.countAdsInCache(serviceId) == 1

  test "registration rejects a message without a key or with a short key":
    let disco = setupServiceDiscoveryNode()
    let shortKey = Key.fromBytes(@[1'u8])

    # The registrar knows a peer that it can return as a closer peer.
    let knownPeerId = PeerId.random()
    check disco.rtable.insert(knownPeerId)
    disco.switch.peerStore[AddressBook][knownPeerId] = @[makeMultiAddress("10.0.0.1")]

    for key in [Opt.none(Key), shortKey]:
      checkpoint "key: " & $key.isSome()
      let reply = disco.registration(
        PeerId.random(),
        kadprotobuf.Message(msgType: kadprotobuf.MessageType.register, key: key),
      )

      check:
        reply.msgType == Opt.some(kadprotobuf.MessageType.register)
        reply.register.get().status == Opt.some(kadprotobuf.RegistrationStatus.Rejected)
        reply.closerPeers.len == 0

  test "getAdvertisements replies empty to a message without a key":
    let disco = setupServiceDiscoveryNode()
    let serviceId = makeServiceId()
    disco.registrar.seedAd(serviceId, makeAdvertisement($serviceId))

    let reply = disco.getAdvertisements(
      PeerId.random(), kadprotobuf.Message(msgType: kadprotobuf.MessageType.getAds)
    )

    check:
      reply.msgType.isNone()
      reply.getAds.isNone()
      reply.closerPeers.len == 0

  test "getAdvertisements omits an expired ad and still returns a fresh one":
    let conf = ServiceDiscoveryConfig.new(advertExpiry = 100.secs)
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    let serviceId = makeServiceId()
    let staleAd = makeAdvertisement($serviceId)
    let freshAd = makeAdvertisement($serviceId)
    let now = Moment.now()

    disco.registrar.seedAd(serviceId, staleAd, now - 1000.secs)
    disco.registrar.seedAd(serviceId, freshAd, now)

    let reply = disco.getAdvertisements(
      PeerId.random(),
      kadprotobuf.Message(
        msgType: kadprotobuf.MessageType.getAds, key: Opt.some(serviceId)
      ),
    )

    check reply.getAds.get().advertisements == @[freshAd.encode().get()]

  test "an ad that lists two services is returned only for the key it was registered under":
    let conf = ServiceDiscoveryConfig.new(safetyParam = 0.0, ipSimCoefficient = 0.0)
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    let service = makeServiceInfo("service")
    let otherService = makeServiceInfo("other-service")
    let serviceId = service.id.hashServiceId()
    let otherServiceId = otherService.id.hashServiceId()
    let ad = makeAdvertisementWithServices(@[service, otherService])

    let registerReply = disco.registerAd(serviceId, ad)
    check:
      registerReply.status == kadprotobuf.RegistrationStatus.Confirmed
      disco.rtManager.hasService(serviceId)
      not disco.rtManager.hasService(otherServiceId)

    let requesterId = PeerId.random()
    let reply = disco.getAdvertisements(
      requesterId,
      kadprotobuf.Message(msgType: kadprotobuf.MessageType.getAds, key: serviceId),
    )
    let otherReply = disco.getAdvertisements(
      requesterId,
      kadprotobuf.Message(msgType: kadprotobuf.MessageType.getAds, key: otherServiceId),
    )
    check:
      reply.getAds.get().advertisements == @[ad.encode().get()]
      otherReply.getAds.get().advertisements.len == 0

  test "registration drops an expired ad and its IP tree entry":
    let conf = ServiceDiscoveryConfig.new(advertExpiry = 100.secs)
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    let serviceId = makeServiceId()
    let staleAd = makeAdvertisement($serviceId, addrs = @[makeMultiAddress("10.0.0.1")])

    disco.registrar.seedAd(serviceId, staleAd, Moment.now() - 1000.secs)
    check disco.registrar.ads.ipTree.ipsLen == 1

    let reply = disco.registration(
      PeerId.random(),
      kadprotobuf.Message(
        msgType: kadprotobuf.MessageType.register, key: Opt.some(serviceId)
      ),
    )

    check:
      reply.register.get().status.get() == kadprotobuf.RegistrationStatus.Rejected
      disco.registrar.ads.len == 0
      disco.registrar.ads.ipTree.ipsLen == 0

  test "updateWaitAfterRetry subtracts accumulated wait for retry":
    let disco = setupServiceDiscoveryNode()
    let ad = makeAdvertisement(addrs = @[makeMultiAddress("10.0.0.1")])
    let adBuf = ad.encode().get()

    let now = getTime().toUnix()
    var ticket = Ticket(
      advertisement: adBuf,
      tInit: now - 150,
      tMod: now,
      tWaitFor: 0.secs,
      signature: Opt.none(seq[byte]),
    )
    check ticket.sign(disco.switch.localPeerInfo.privateKey).isOk()

    let regMsg = kadprotobuf.RegisterMessage(
      advertisement: adBuf,
      status: Opt.none(kadprotobuf.RegistrationStatus),
      ticket: Opt.some(ticket),
    )
    var tWait = 300.secs

    disco.updateWaitAfterRetry(regMsg.ticket, now, tWait)

    check abs(tWait.secs - 150) <= 1

  test "registration with mismatched ticket advertisement yields Rejected":
    let disco = setupServiceDiscoveryNode()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement($serviceId)
    let adBuf = ad.encode().get()
    let otherAd = makeAdvertisement("other-service")
    let otherBuf = otherAd.encode().get()

    var ticket = Ticket(
      advertisement: otherBuf,
      tInit: 1_000'i64,
      tMod: getTime().toUnix(),
      tWaitFor: 0.secs,
      signature: Opt.none(seq[byte]),
    )
    check ticket.sign(disco.switch.localPeerInfo.privateKey).isOk()

    let inMsg = kadprotobuf.Message(
      msgType: kadprotobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kadprotobuf.RegisterMessage(
          advertisement: adBuf,
          status: Opt.none(kadprotobuf.RegistrationStatus),
          ticket: Opt.some(ticket),
        )
      ),
    )

    let reply = disco.registration(ad.data.peerId, inMsg).register.get()
    check reply.status == kadprotobuf.RegistrationStatus.Rejected
    check reply.ticket.isNone()
    check disco.countAdsInCache(serviceId) == 0

  test "registration with invalid-signature ticket yields Rejected":
    let disco = setupServiceDiscoveryNode()
    let otherDisco = setupServiceDiscoveryNode()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement($serviceId)
    let adBuf = ad.encode().get()

    var ticket = Ticket(
      advertisement: adBuf,
      tInit: 1_000'i64,
      tMod: getTime().toUnix(),
      tWaitFor: 0.secs,
      signature: Opt.none(seq[byte]),
    )
    check ticket.sign(otherDisco.switch.localPeerInfo.privateKey).isOk()

    let inMsg = kadprotobuf.Message(
      msgType: kadprotobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kadprotobuf.RegisterMessage(
          advertisement: adBuf,
          status: Opt.none(kadprotobuf.RegistrationStatus),
          ticket: Opt.some(ticket),
        )
      ),
    )

    let reply = disco.registration(ad.data.peerId, inMsg).register.get()
    check reply.status == kadprotobuf.RegistrationStatus.Rejected
    check reply.ticket.isNone()
    check disco.countAdsInCache(serviceId) == 0

  test "registration rejects an ad signed with another key and keeps the cached ad":
    let cachedSeqNo = 1'u64
    let newerSeqNo = 2'u64
    let disco = setupServiceDiscoveryNode()
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let privateKey = PrivateKey.random()
    let cachedAd =
      makeAdvertisement(serviceName, privateKey = privateKey, seqNo = cachedSeqNo)
    let newerAd =
      makeAdvertisement(serviceName, privateKey = privateKey, seqNo = newerSeqNo)
    # The signing key does not match the peer ID in the record.
    let otherKeyAd =
      SignedExtendedPeerRecord.init(PrivateKey.random(), newerAd.data).get()

    disco.registrar.seedAd(serviceId, cachedAd)

    let otherKeyReply = disco.registerAd(serviceId, otherKeyAd)
    check:
      otherKeyReply.status == kadprotobuf.RegistrationStatus.Rejected
      otherKeyReply.ticket.isNone()
      disco.countAdsInCache(serviceId) == 1
      disco.getAdsInCache(serviceId)[0].data.seqNo == cachedSeqNo

    # The registration and the cached slot both have no IPs, so newerAd refreshes the slot at once.
    let newerReply = disco.registerAd(serviceId, newerAd)
    check:
      newerReply.status == kadprotobuf.RegistrationStatus.Confirmed
      disco.countAdsInCache(serviceId) == 1
      disco.getAdsInCache(serviceId)[0].data.seqNo == newerSeqNo

  test "same advertiser different payload replaces the slot":
    # A sub-second expiry truncates E to 0 s, so the wait is zero and the new ad is Confirmed.
    let disco = setupServiceDiscoveryNode(
      discoConfig =
        ServiceDiscoveryConfig.new(safetyParam = 0.0, advertExpiry = 999.millis)
    )
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let privateKey = PrivateKey.random()
    let ad1 = makeAdvertisement(
      serviceName,
      privateKey = privateKey,
      seqNo = 1,
      addrs = @[makeMultiAddress("10.0.0.1")],
    )
    let ad2 = makeAdvertisement(
      serviceName,
      privateKey = privateKey,
      seqNo = 1,
      addrs = @[makeMultiAddress("10.0.0.2")],
    )
    let now = Moment.now()

    disco.registrar.seedAd(serviceId, ad1, now)

    let inMsg = kadprotobuf.Message(
      msgType: kadprotobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kadprotobuf.RegisterMessage(
          advertisement: ad2.encode().get(),
          status: Opt.none(kadprotobuf.RegistrationStatus),
          ticket: Opt.none(Ticket),
        )
      ),
    )

    let reply = disco.registration(ad2.data.peerId, inMsg).register.get()
    check reply.status == kadprotobuf.RegistrationStatus.Confirmed
    check disco.countAdsInCache(serviceId) == 1
    check disco.getAdsInCache(serviceId)[0].envelope.signature.data ==
      ad2.envelope.signature.data

  test "lower seqNo than the cached ad is rejected without a ticket":
    let disco = setupServiceDiscoveryNode(
      discoConfig =
        ServiceDiscoveryConfig.new(safetyParam = 0.0, advertExpiry = 999.millis)
    )
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let privateKey = PrivateKey.random()
    let newerAd = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 10)
    let olderAd = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 5)

    disco.registrar.seedAd(serviceId, newerAd, Moment.now())

    let inMsg = kadprotobuf.Message(
      msgType: kadprotobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kadprotobuf.RegisterMessage(
          advertisement: olderAd.encode().get(),
          status: Opt.none(kadprotobuf.RegistrationStatus),
          ticket: Opt.none(Ticket),
        )
      ),
    )

    let reply = disco.registration(PeerId.random(), inMsg).register.get()
    check reply.status == kadprotobuf.RegistrationStatus.Rejected
    check reply.ticket.isNone()
    check disco.countAdsInCache(serviceId) == 1
    check disco.getAdsInCache(serviceId)[0].data.seqNo == 10

  test "wait response records the wait time and does not cache the ad":
    let config = ServiceDiscoveryConfig.new(safetyParam = 1.0)
    let disco = setupServiceDiscoveryNode(discoConfig = config)
    let serviceId1 = makeServiceId(1)
    let serviceIdName = "service"
    let serviceId2 = serviceIdName.hashServiceId()
    let ad1 = makeAdvertisement($serviceId1)
    let ad2 = makeAdvertisement(serviceIdName)
    let adBytes = ad2.encode().get()
    let advertiserId = ad2.data.peerId
    let now = Moment.now()

    disco.registrar.seedAd(serviceId1, ad1, now)

    let inMsg = kadprotobuf.Message(
      msgType: kadprotobuf.MessageType.register,
      key: serviceId2,
      register: Opt.some(
        kadprotobuf.RegisterMessage(
          advertisement: adBytes,
          status: Opt.none(kadprotobuf.RegistrationStatus),
          ticket: Opt.none(Ticket),
        )
      ),
    )

    let reply = disco.registration(advertiserId, inMsg).register.get()

    check:
      reply.status == kadprotobuf.RegistrationStatus.Wait
      reply.ticket.isSome()
      disco.countAdsInCache(serviceId2) == 0
      serviceId2 in disco.registrar.boundService
      serviceId2 in disco.registrar.timestampService

    let ticket = reply.ticket.get()
    let registrarPubKey = disco.switch.localPeerInfo.privateKey.getPublicKey().get()
    check:
      ticket.advertisement == adBytes
      ticket.tWaitFor.isSome
      ticket.tWaitFor.get() > ZeroDuration
      ticket.verify(registrarPubKey)

  test "registration uses Unix seconds for tickets and monotonic cache timestamps":
    let config = ServiceDiscoveryConfig.new(safetyParam = 1.0)
    let disco = setupServiceDiscoveryNode(discoConfig = config)
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let ad = makeAdvertisement(serviceName)
    let adBytes = ad.encode().get()
    let advertiserId = ad.data.peerId

    let inMsg = kadprotobuf.Message(
      msgType: kadprotobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kadprotobuf.RegisterMessage(
          advertisement: adBytes,
          status: Opt.none(kadprotobuf.RegistrationStatus),
          ticket: Opt.none(Ticket),
        )
      ),
    )

    let beforeRegistration = getTime().toUnix()
    let reply = disco.registration(advertiserId, inMsg).register.get()

    check reply.status == kadprotobuf.RegistrationStatus.Wait
    check reply.ticket.isSome()

    let ticket = reply.ticket.get()
    let tInit = ticket.tInit.get()
    let tMod = ticket.tMod.get()
    check tInit in beforeRegistration .. getTime().toUnix()
    check tMod == tInit

    check serviceId in disco.registrar.timestampService
    let ts = disco.registrar.timestampService[serviceId]
    check ts == Moment.init(ts.epochSeconds, Second)

  test "retrying with a valid ticket inside the window caches the ad":
    let conf = ServiceDiscoveryConfig.new(registrationWindow = 10.secs)
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let advertiserKey = PrivateKey.random()
    let advertiserId = PeerId.init(advertiserKey).get()
    let maddr = makeMultiAddress("10.0.0.1")
    let adBytes =
      makeAdvertisement(serviceName, advertiserKey, addrs = @[maddr]).encode().get()
    # A connection IP so scoring is not max-penalized for a missing address set.
    let connectionIps = @[parseIpAddress("10.0.0.1")]

    let pastNow = getTime().toUnix() - 5
    var ticket = Ticket(
      advertisement: adBytes,
      tInit: pastNow,
      tMod: pastNow,
      tWaitFor: 1.secs,
      signature: Opt.none(seq[byte]),
    )
    check ticket.sign(disco.switch.localPeerInfo.privateKey).isOk()

    let inMsg = kadprotobuf.Message(
      msgType: kadprotobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kadprotobuf.RegisterMessage(
          advertisement: adBytes,
          status: Opt.none(kadprotobuf.RegistrationStatus),
          ticket: Opt.some(ticket),
        )
      ),
    )

    let reply = disco.registration(advertiserId, inMsg, connectionIps).register.get()

    check:
      reply.status == kadprotobuf.RegistrationStatus.Confirmed
      disco.countAdsInCache(serviceId) == 1
      disco.getAdsInCache(serviceId)[0].data.peerId == advertiserId

  test "registration does not insert the sender into the main routing table":
    let disco = setupServiceDiscoveryNode(
      discoConfig = ServiceDiscoveryConfig.new(safetyParam = 0.0)
    )
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let ad = makeAdvertisement(serviceName)
    let senderId = ad.data.peerId
    disco.switch.peerStore[AddressBook][senderId] = @[makeMultiAddress("198.51.100.7")]

    let inMsg = kadprotobuf.Message(
      msgType: kadprotobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kadprotobuf.RegisterMessage(
          advertisement: ad.encode().get(),
          status: Opt.none(kadprotobuf.RegistrationStatus),
          ticket: Opt.none(Ticket),
        )
      ),
    )

    let reply = disco
      .registration(senderId, inMsg, @[parseIpAddress("198.51.100.7")]).register
      .get()

    check reply.status == kadprotobuf.RegistrationStatus.Confirmed
    check not disco.hasPeerInMainTable(senderId)

  test "registration does not return the sender among its own closerPeers":
    let disco = setupServiceDiscoveryNode(
      discoConfig = ServiceDiscoveryConfig.new(safetyParam = 0.0)
    )
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let ad = makeAdvertisement(serviceName)
    let senderId = ad.data.peerId
    disco.switch.peerStore[AddressBook][senderId] = @[makeMultiAddress("198.51.100.10")]

    let inMsg = kadprotobuf.Message(
      msgType: kadprotobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kadprotobuf.RegisterMessage(
          advertisement: ad.encode().get(),
          status: Opt.none(kadprotobuf.RegistrationStatus),
          ticket: Opt.none(Ticket),
        )
      ),
    )

    check disco.registration(senderId, inMsg).closerPeers.len == 0

  test "closerPeers carry the new address of a peer already in the service table":
    let disco = setupServiceDiscoveryNode()
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let peerId = PeerId.random()
    let requesterId = PeerId.random()
    let oldAddress = makeMultiAddress("10.0.0.1")
    let newAddress = makeMultiAddress("10.0.0.2")
    let getAdsMsg =
      kadprotobuf.Message(msgType: kadprotobuf.MessageType.getAds, key: serviceId)

    check:
      disco.registerInterest(serviceName)
      disco.insertPeer(serviceId, makePeerInfo(peerId, @[oldAddress]))

    let firstReply = disco.getAdvertisements(requesterId, getAdsMsg)
    check:
      firstReply.closerPeers.toPeerIds() == @[peerId]
      firstReply.closerPeers[0].addrs == @[oldAddress]

    # Another registrar's reply has the peer at newAddress.
    disco.rtManager.admitPeers(disco, serviceId, @[makePeerInfo(peerId, @[newAddress])])

    # The AddressBook adds newAddress and keeps oldAddress until its TTL ends.
    let secondReply = disco.getAdvertisements(requesterId, getAdsMsg)
    check:
      secondReply.closerPeers.toPeerIds() == @[peerId]
      secondReply.closerPeers[0].addrs == @[oldAddress, newAddress]

suite "Service Discovery Registrar - updateLowerBounds":
  test "updateLowerBounds stores service bound as w":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let now = initMoment(1000)
    let w = WaitingTime(service: 500.secs)

    updateLowerBounds(registrar, serviceId, w, now)

    check serviceId in registrar.boundService
    check registrar.boundService[serviceId] == now + 500.secs
    check registrar.timestampService[serviceId] == now

  test "updateLowerBounds updates service bound when w exceeds effective bound":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let now = initMoment(1000)

    registrar.boundService[serviceId] = initMoment(1500)
    registrar.timestampService[serviceId] = initMoment(500)

    let w = WaitingTime(service: 1200.secs)
    updateLowerBounds(registrar, serviceId, w, now)

    check registrar.boundService[serviceId] == initMoment(2200)
    check registrar.timestampService[serviceId] == initMoment(1000)

  test "updateLowerBounds does not decrease service bound":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let now = initMoment(1000)

    registrar.boundService[serviceId] = initMoment(2500)
    registrar.timestampService[serviceId] = initMoment(500)
    let oldBound = registrar.boundService[serviceId]

    let w = WaitingTime(service: 1000.secs)
    updateLowerBounds(registrar, serviceId, w, now)

    check registrar.boundService[serviceId] == oldBound

  test "updateLowerBounds updates IP bound for each address":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let ip1 = "192.168.1.1"
    let ip2 = "10.0.0.1"
    let now = initMoment(1000)
    let wait = 500.secs
    let w = WaitingTime(
      service: wait, ips: @[IpWait(key: ip1, wait: wait), IpWait(key: ip2, wait: wait)]
    )

    updateLowerBounds(registrar, serviceId, w, now)

    check ip1 in registrar.boundIp
    check registrar.boundIp[ip1] == now + wait
    check registrar.timestampIp[ip1] == now

    check ip2 in registrar.boundIp
    check registrar.boundIp[ip2] == now + wait
    check registrar.timestampIp[ip2] == now

  test "updateLowerBounds stores each IP's own bound":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let ip1 = parseIpAddress("192.168.1.1")
    let ip2 = parseIpAddress("10.0.0.1")
    let now = initMoment(1000)
    let w = WaitingTime(
      service: ZeroDuration,
      ips: @[IpWait(key: $ip1, wait: 500.secs), IpWait(key: $ip2, wait: 300.secs)],
    )

    updateLowerBounds(registrar, serviceId, w, now)

    check:
      registrar.boundIp[$ip1] == now + 500.secs
      registrar.boundIp[$ip2] == now + 300.secs

  test "updateLowerBounds accumulates bounds correctly across multiple calls":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()

    updateLowerBounds(
      registrar, serviceId, WaitingTime(service: 500.secs), initMoment(1000)
    )
    check registrar.boundService[serviceId] == initMoment(1500)

    updateLowerBounds(
      registrar, serviceId, WaitingTime(service: 800.secs), initMoment(1500)
    )
    check registrar.boundService[serviceId] == initMoment(2300)

    updateLowerBounds(
      registrar, serviceId, WaitingTime(service: 1200.secs), initMoment(2000)
    )
    check registrar.boundService[serviceId] == initMoment(3200)

  test "updateLowerBounds with zero w":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let now = initMoment(1000)
    let w = WaitingTime(service: ZeroDuration)

    updateLowerBounds(registrar, serviceId, w, now)

    check serviceId in registrar.boundService
    check registrar.boundService[serviceId] == now

suite "Service Discovery Registrar - pruneExpiredAds":
  test "pruneExpiredAds does nothing on empty registrar":
    let registrar = Registrar.new()

    pruneExpiredAds(registrar, 900.secs)

    check registrar.ads.len == 0
    check registrar.ads.serviceLen == 0

  test "pruneExpiredAds keeps ad within expiry time":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement($serviceId)
    let now = Moment.now()

    registrar.seedAd(serviceId, ad, now)

    pruneExpiredAds(registrar, 900.secs)

    check ad in registrar.ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad)
    check registrar.ads.len == 1

  test "pruneExpiredAds removes ad past expiry time":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement($serviceId)
    let now = Moment.now()

    registrar.seedAd(serviceId, ad, now - 1000.secs)

    pruneExpiredAds(registrar, 900.secs)

    check ad notin registrar.ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad)
    check registrar.ads.len == 0

  test "pruneExpiredAds removes ad from IP tree":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement($serviceId, addrs = @[makeMultiAddress("192.168.1.1")])

    registrar.seedAd(serviceId, ad, Moment.now() - 1000.secs)

    check registrar.ads.ipTree.ipsLen == 1

    pruneExpiredAds(registrar, 900.secs)

    check registrar.ads.ipTree.ipsLen == 0

  test "pruneExpiredAds removes empty services":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement($serviceId)

    registrar.seedAd(serviceId, ad, Moment.now() - 1000.secs)

    check serviceId in registrar.ads

    pruneExpiredAds(registrar, 900.secs)

    check serviceId notin registrar.ads
    check registrar.ads.len == 0

  test "pruneExpiredAds handles multiple ads for same service":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let ad1 = makeAdvertisement($serviceId)
    let ad2 = makeAdvertisement($serviceId)
    let ad3 = makeAdvertisement($serviceId)
    let now = Moment.now()

    registrar.seedAd(serviceId, ad1, now - 1000.secs)
    registrar.seedAd(serviceId, ad2, now)
    registrar.seedAd(serviceId, ad3, now - 2000.secs)

    pruneExpiredAds(registrar, 900.secs)

    let remaining = registrar.ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad)
    check remaining.len == 1
    check ad2 in remaining
    check ad1 notin remaining
    check ad3 notin remaining

  test "pruneExpiredAds removes same expired ad from all services independently":
    let registrar = Registrar.new()
    let serviceId1 = makeServiceId(1)
    let serviceId2 = makeServiceId(2)
    let ad = makeAdvertisement(addrs = @[makeMultiAddress("10.0.0.1")])
    let expired = Moment.now() - 1000.secs

    registrar.seedAd(serviceId1, ad, expired)
    registrar.seedAd(serviceId2, ad, expired)
    check registrar.ads.ipTree.ipsLen == 2
    check registrar.ads.len == 2

    pruneExpiredAds(registrar, 900.secs)

    check:
      registrar.ads.serviceLen == 0
      registrar.ads.len == 0
      registrar.ads.ipTree.ipsLen == 0

    pruneExpiredAds(registrar, 900.secs)
    check registrar.ads.len == 0

  test "pruneExpiredAds progresses past mixed fresh and expired ads":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let fresh = makeAdvertisement($serviceId)
    let expired = makeAdvertisement($serviceId)
    let now = Moment.now()

    registrar.seedAd(serviceId, fresh, now)
    registrar.seedAd(serviceId, expired, now - 1000.secs)

    pruneExpiredAds(registrar, 900.secs)

    check:
      registrar.ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad).len == 1
      fresh in registrar.ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad)
      expired notin registrar.ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad)
      registrar.ads.len == 1

  test "pruneExpiredAds removes multi-service slots from IP tree once per slot":
    let registrar = Registrar.new()
    let serviceId1 = makeServiceId(1)
    let serviceId2 = makeServiceId(2)
    let ad = makeAdvertisement(addrs = @[makeMultiAddress("192.168.1.1")])
    let expired = Moment.now() - 1000.secs

    registrar.seedAd(serviceId1, ad, expired)
    registrar.seedAd(serviceId2, ad, expired)
    check registrar.ads.ipTree.ipsLen == 2

    pruneExpiredAds(registrar, 900.secs)

    check:
      registrar.ads.serviceLen == 0
      registrar.ads.ipTree.ipsLen == 0

  test "pruneExpiredAds keeps a bound longer than advertExpiry until it passes":
    let registrar = Registrar.new()
    let advertExpiry = 900.secs
    let serviceId = makeServiceId()
    let ip = parseIpAddress("10.0.0.1")
    let issuedAt = initMoment(Moment.now().epochSeconds) - advertExpiry - 1.secs
    let wait = 2 * advertExpiry
    let w = WaitingTime(service: wait, ips: @[IpWait(key: $ip, wait: wait)])

    updateLowerBounds(registrar, serviceId, w, issuedAt)
    pruneExpiredAds(registrar, advertExpiry)

    check:
      registrar.boundService[serviceId] == issuedAt + wait
      registrar.timestampService[serviceId] == issuedAt
      registrar.boundIp["10.0.0.1"] == issuedAt + wait
      registrar.timestampIp["10.0.0.1"] == issuedAt

  test "pruneExpiredAds drops a bound once it has passed":
    let registrar = Registrar.new()
    let advertExpiry = 900.secs
    let serviceId = makeServiceId()
    let ip = parseIpAddress("10.0.0.1")
    let issuedAt = initMoment(Moment.now().epochSeconds) - advertExpiry
    let w = WaitingTime(service: 10.secs, ips: @[IpWait(key: $ip, wait: 10.secs)])

    updateLowerBounds(registrar, serviceId, w, issuedAt)
    pruneExpiredAds(registrar, advertExpiry)

    check:
      serviceId notin registrar.boundService
      serviceId notin registrar.timestampService
      "10.0.0.1" notin registrar.boundIp
      "10.0.0.1" notin registrar.timestampIp

  test "pruneExpiredAds with very old timestamp":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement($serviceId)

    registrar.seedAd(serviceId, ad, initMoment(0))

    check ad in registrar.ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad)
    check registrar.ads.len == 1

    pruneExpiredAds(registrar, 1.secs)

    check ad notin registrar.ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad)
    check registrar.ads.len == 0

  test "pruneExpiredAdsThrottled prunes on the first call of a second":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()

    registrar.seedAd(serviceId, makeAdvertisement($serviceId), initMoment(0))
    pruneExpiredAdsThrottled(registrar, 1.secs)

    check registrar.ads.len == 0

  test "pruneExpiredAdsThrottled skips a second call in the same second":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()

    registrar.seedAd(serviceId, makeAdvertisement($serviceId), initMoment(0))
    registrar.lastPruneSecond = Moment.now().epochSeconds
    pruneExpiredAdsThrottled(registrar, 1.secs)

    check registrar.ads.len == 1

suite "Service Discovery Registrar - AdvertisementCache":
  test "cache can store multiple ads for same service ID":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let ad1 = makeAdvertisement($serviceId)
    let ad2 = makeAdvertisement($serviceId)
    let ad3 = makeAdvertisement($serviceId)

    registrar.seedAds(serviceId, @[ad1, ad2, ad3])

    check registrar.ads.serviceCacheAdsLen(serviceId) == 3
    check ad1 in registrar.ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad)
    check ad2 in registrar.ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad)
    check ad3 in registrar.ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad)

  test "cache can store ads for different service IDs":
    let registrar = Registrar.new()
    let serviceId1 = makeServiceId(1)
    let serviceId2 = makeServiceId(2)
    let ad1 = makeAdvertisement($serviceId1)
    let ad2 = makeAdvertisement($serviceId2)

    registrar.seedAd(serviceId1, ad1)
    registrar.seedAd(serviceId2, ad2)

    check registrar.ads.serviceLen == 2
    check serviceId1 in registrar.ads
    check serviceId2 in registrar.ads

  test "timestamps correctly track insertion time":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement()
    let timestamp = initMoment(12345)

    registrar.seedAd(serviceId, ad, timestamp)

    check registrar.ads.getCachedAd(serviceId, ad.data.peerId).get().timestamp ==
      timestamp

  test "put couples ad storage and IP tree":
    let registrar = Registrar.new()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement($serviceId, addrs = @[makeMultiAddress("192.168.1.1")])

    check registrar.ads.ipTree.ipsLen == 0
    registrar.seedAd(serviceId, ad)
    check registrar.ads.ipTree.ipsLen == 1
    check ad in registrar.ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad)

  test "getServiceCachedAds with limit 0 returns nothing":
    let ads = AdvertisementCache.new()
    let serviceId = makeServiceId()
    ads.putAd(serviceId, makeAdvertisement($serviceId))

    check:
      ads.serviceCacheAdsLen(serviceId) == 1
      ads.getServiceCachedAds(serviceId, 0).len == 0

  test "put replaces same advertiser and refreshes timestamp":
    let ads = AdvertisementCache.new()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement(addrs = @[makeMultiAddress("10.0.0.1")])
    let oldTime = initMoment(1000)
    let newTime = initMoment(2000)

    ads.putAd(serviceId, ad, oldTime)
    let counterBefore = ads.ipTree.ipsLen

    ads.putAd(serviceId, ad, newTime)

    check ads.serviceCacheAdsLen(serviceId) == 1
    check ads.len == 1
    check ads.ipTree.ipsLen == counterBefore
    check ads.getCachedAd(serviceId, ad.data.peerId).get().timestamp == newTime

  test "put counts an IP once when two multiaddresses share it":
    let ads = AdvertisementCache.new()
    let serviceId = makeServiceId()
    let ip = "10.0.0.1"
    let ports = [4001, 4002]
    let dup = makeAdvertisement(addrs = ports.mapIt(makeMultiAddress(ip, it)))
    let other = makeAdvertisement(addrs = @[makeMultiAddress(ip)])
    let expiry = 2.secs
    let dupTime = initMoment(1000)
    let otherTime = dupTime + expiry * 2

    ads.putAd(serviceId, dup, dupTime)
    check ads.ipTree.ipsLen == 1

    ads.putAd(serviceId, other, otherTime)
    check ads.ipTree.ipsLen == 2

    # counters clamp at 0, so only a second ad on the IP shows an extra decrement
    check ads.pruneExpired(otherTime, expiry) == 1
    check ads.ipTree.ipsLen == 1
    check ads.contains(serviceId, other.data.peerId)

  test "contains reports by advertiser peerId":
    let ads = AdvertisementCache.new()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement(addrs = @[makeMultiAddress("10.0.0.1")])
    let other = makeAdvertisement(addrs = @[makeMultiAddress("10.0.0.2")])

    check not ads.contains(serviceId, ad.data.peerId)
    ads.putAd(serviceId, ad, initMoment(1000))
    check ads.contains(serviceId, ad.data.peerId)
    check not ads.contains(serviceId, other.data.peerId)
    check not ads.contains(makeServiceId(2), ad.data.peerId)

  test "stale seqNo keeps the newer entry and its timestamp":
    let ads = AdvertisementCache.new()
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let privateKey = PrivateKey.random()
    let oldAd = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 1)
    let newAd = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 2)
    let staleAd = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 0)

    ads.putAd(serviceId, oldAd, initMoment(1000))
    ads.putAd(serviceId, newAd, initMoment(2000))
    check not ads.put(
      serviceId, staleAd.data.peerId, staleAd, staleAd.ipsFromAd(), initMoment(3000)
    )

    check ads.serviceCacheAdsLen(serviceId) == 1
    let cached = ads.getCachedAd(serviceId, newAd.data.peerId).get()
    check:
      cached.ad.data.seqNo == 2
      cached.timestamp == initMoment(2000)

  test "hasNewer compares seqNo per signer and service":
    let ads = AdvertisementCache.new()
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let privateKey = PrivateKey.random()
    let ad = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 10)

    ads.putAd(serviceId, ad, initMoment(1000))

    check:
      ads.hasNewer(
        serviceId, makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 9)
      )
      not ads.hasNewer(serviceId, ad)
      not ads.hasNewer(
        serviceId, makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 11)
      )
      not ads.hasNewer(serviceId, makeAdvertisement(serviceName, seqNo = 1))
      not ads.hasNewer(
        makeServiceId(2),
        makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 1),
      )

  test "service maps are independent; multi-service puts are separate slots":
    let ads = AdvertisementCache.new()
    let serviceId1 = makeServiceId(1)
    let serviceId2 = makeServiceId(2)
    let ad = makeAdvertisement(addrs = @[makeMultiAddress("10.0.0.1")])
    let now = initMoment(1000)

    ads.putAd(serviceId1, ad, now)
    ads.putAd(serviceId2, ad, now)

    check ads.len == 2
    check ads.ipTree.ipsLen == 2
    check ads.serviceLen == 2
    check ads.serviceCacheAdsLen(serviceId1) == 1
    check ads.serviceCacheAdsLen(serviceId2) == 1

  test "inserts ad into cache, IP tree, and timestamps":
    let ads = AdvertisementCache.new()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement(addrs = @[makeMultiAddress("10.0.0.1")])
    let now = initMoment(1000)

    ads.putAd(serviceId, ad, now)
    check ads.serviceCacheAdsLen(serviceId) == 1
    check ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad)[0].data.peerId ==
      ad.data.peerId
    check ads.getCachedAd(serviceId, ad.data.peerId).get().timestamp == now
    check ads.ipTree.ipsLen > 0

  test "same ad accepted for three services counts three slots and three IP inserts":
    let ads = AdvertisementCache.new()
    let serviceId1 = makeServiceId(1)
    let serviceId2 = makeServiceId(2)
    let serviceId3 = makeServiceId(3)
    let ad = makeAdvertisement(addrs = @[makeMultiAddress("10.0.0.1")])
    let now = initMoment(1000)

    ads.putAd(serviceId1, ad, now)
    ads.putAd(serviceId2, ad, now)
    ads.putAd(serviceId3, ad, now)

    check ads.len == 3
    check ads.ipTree.ipsLen == 3
    check ads.serviceLen == 3

  test "two advertisers with same ad bytes each get a slot":
    let ads = AdvertisementCache.new()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement(addrs = @[makeMultiAddress("10.0.0.1")])
    let advertiserA = PeerId.random()
    let advertiserB = PeerId.random()
    let now = initMoment(1000)

    ads.putAd(serviceId, ad, now, advertiser = advertiserA)
    ads.putAd(serviceId, ad, now, advertiser = advertiserB)

    check ads.serviceCacheAdsLen(serviceId) == 2
    check ads.contains(serviceId, advertiserA)
    check ads.contains(serviceId, advertiserB)

  test "replace does not increase len at capacity":
    let ads = AdvertisementCache.new(2)
    let ad1 = makeAdvertisement(addrs = @[makeMultiAddress("10.0.0.1")])
    let privateKey = PrivateKey.random()
    let serviceName = "s"
    let sid = serviceName.hashServiceId()
    let first = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 1)
    let second = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 2)

    ads.putAd(makeServiceId(1), ad1, initMoment(1000))
    ads.putAd(sid, first, initMoment(2000))
    check ads.len == 2

    ads.putAd(sid, second, initMoment(3000))
    check ads.len == 2
    check ads.getServiceCachedAds(sid, int.high).mapIt(it.ad)[0].data.seqNo == 2
    check ad1 in ads.getServiceCachedAds(makeServiceId(1), int.high).mapIt(it.ad)

  test "inserts ad without eviction when cache is under capacity":
    let ads = AdvertisementCache.new(10)
    let serviceId = makeServiceId()
    let existingAd = makeAdvertisement($makeServiceId(99))
    ads.putAd(makeServiceId(99), existingAd, initMoment(1000))

    let newAd = makeAdvertisement()
    ads.putAd(serviceId, newAd, initMoment(2000))

    check ads.len == 2
    check existingAd in ads.getServiceCachedAds(makeServiceId(99), int.high).mapIt(
      it.ad
    )
    check newAd in ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad)

  test "refuses a new slot at capacity and keeps every live ad":
    let cap = 2
    let ads = AdvertisementCache.new(cap.uint64)
    let now = initMoment(5000)
    let oldestAd = makeAdvertisement(addrs = @[makeMultiAddress("10.0.0.1")])
    let otherAd = makeAdvertisement(addrs = @[makeMultiAddress("10.0.0.2")])
    let newAd = makeAdvertisement(addrs = @[makeMultiAddress("10.0.0.3")])
    let oldestId = makeServiceId(1)
    let otherId = makeServiceId(2)
    let newServiceId = makeServiceId(3)

    ads.putAd(oldestId, oldestAd, initMoment(100))
    ads.putAd(otherId, otherAd, now)

    check:
      not ads.put(newServiceId, newAd.data.peerId, newAd, newAd.ipsFromAd(), now)
      len(ads) == cap
      ads.contains(oldestId, oldestAd.data.peerId)
      ads.contains(otherId, otherAd.data.peerId)
      newServiceId notin ads
      ads.ipTree.ipsLen == cap

  test "a higher seqNo at capacity takes the slot its superseded ad frees":
    let cap = 1
    let ads = AdvertisementCache.new(cap.uint64)
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let privateKey = PrivateKey.random()
    let relay = PeerId.random()
    let oldAd = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 1)
    let newAd = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 2)
    let now = initMoment(5000)

    ads.putAd(serviceId, oldAd, now)

    check:
      ads.put(serviceId, relay, newAd, newAd.ipsFromAd(), now)
      len(ads) == cap
      ads.contains(serviceId, relay)
      not ads.contains(serviceId, oldAd.data.peerId)

  test "clear empties maps and IP tree":
    let ads = AdvertisementCache.new()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement(addrs = @[makeMultiAddress("10.0.0.1")])
    ads.putAd(serviceId, ad, Moment.now())

    ads.clear()
    check ads.len == 0
    check ads.ipTree.ipsLen == 0
    check serviceId notin ads

suite "Service Discovery Registrar - Register Message Validation":
  test "isValidAdvertisement rejects empty advertisement":
    let regMsg = kadprotobuf.RegisterMessage(
      advertisement: @[],
      status: Opt.none(kadprotobuf.RegistrationStatus),
      ticket: Opt.none(Ticket),
    )

    check isValidAdvertisement(regMsg, makeServiceId()).isErr()

  test "isValidAdvertisement rejects malformed advertisement bytes":
    let regMsg = kadprotobuf.RegisterMessage(
      advertisement: @[1'u8, 2, 3, 4],
      status: Opt.none(kadprotobuf.RegistrationStatus),
      ticket: Opt.none(Ticket),
    )

    check isValidAdvertisement(regMsg, makeServiceId()).isErr()

  test "isValidAdvertisement accepts decodable advertisement":
    let serviceStr = $1
    let serviceId = hashServiceId(serviceStr)
    let ad = makeAdvertisement(serviceStr, addrs = @[makeMultiAddress("10.0.0.1")])
    let adBuf = ad.encode().get()

    let regMsg = kadprotobuf.RegisterMessage(
      advertisement: adBuf,
      status: Opt.none(kadprotobuf.RegistrationStatus),
      ticket: Opt.none(Ticket),
    )

    let decoded = isValidAdvertisement(regMsg, serviceId)

    check decoded.isOk()
    check decoded.get().data.peerId == ad.data.peerId
    check decoded.get().data.seqNo == ad.data.seqNo

  test "isValidAdvertisement rejects advertisement for different service":
    let serviceId = "service".hashServiceId()
    let ad = makeAdvertisement("other-service")
    let adBuf = ad.encode().get()
    let regMsg = kadprotobuf.RegisterMessage(
      advertisement: adBuf,
      status: Opt.none(kadprotobuf.RegistrationStatus),
      ticket: Opt.none(Ticket),
    )

    check isValidAdvertisement(regMsg, serviceId).isErr()

  test "isValidAdvertisement rejects advertisement with no services":
    let serviceId = "service".hashServiceId()
    let ad = makeAdvertisementWithServices(@[])
    let adBuf = ad.encode().get()
    let regMsg = kadprotobuf.RegisterMessage(
      advertisement: adBuf,
      status: Opt.none(kadprotobuf.RegistrationStatus),
      ticket: Opt.none(Ticket),
    )

    check isValidAdvertisement(regMsg, serviceId).isErr()

  test "isValidAdvertisement accepts multi-service advertisement":
    let services = @[
      makeServiceInfo("service-a"),
      makeServiceInfo("service-b"),
      makeServiceInfo("service-c"),
    ]
    let serviceId = services[0].id.hashServiceId()
    let ad = makeAdvertisementWithServices(services)
    let adBuf = ad.encode().get()
    let regMsg = kadprotobuf.RegisterMessage(
      advertisement: adBuf,
      status: Opt.none(kadprotobuf.RegistrationStatus),
      ticket: Opt.none(Ticket),
    )

    let decoded = isValidAdvertisement(regMsg, serviceId)

    check:
      decoded.isOk()
      decoded.get().data.peerId == ad.data.peerId
      decoded.get().data.services.len == 3

  test "isValidAdvertisement rejects advertisement over MaxXPRSize":
    let regMsg = kadprotobuf.RegisterMessage(
      advertisement: newSeq[byte](MaxXPRSize + 1),
      status: Opt.none(kadprotobuf.RegistrationStatus),
      ticket: Opt.none(Ticket),
    )

    check isValidAdvertisement(regMsg, makeServiceId()).isOfError(
      OversizedAdvertisementCause
    )

suite "Service Discovery Registrar - acceptAdvertisement":
  teardown:
    checkTrackers()

  test "new peer ad is added to cache":
    let disco =
      setupServiceDiscoveryNode(discoConfig = ServiceDiscoveryConfig.new(fReturn = 3))
    let serviceId = makeServiceId()
    let ad = makeAdvertisement($serviceId)
    let now = Moment.now()

    disco.acceptAd(now, serviceId, ad)

    check disco.registrar.ads.serviceCacheAdsLen(serviceId) == 1
    check disco.registrar.ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad)[0].data.peerId ==
      ad.data.peerId

  test "expiry of the last ad removes the service table":
    let disco = setupServiceDiscoveryNode()
    let serviceId = makeServiceId()
    let now = Moment.now()

    disco.acceptAd(now - 1000.secs, serviceId, makeAdvertisement($serviceId))
    disco.acceptAd(now - 500.secs, serviceId, makeAdvertisement($serviceId))
    disco.registrar.pruneExpiredAds(900.secs)
    check disco.rtManager.hasService(serviceId)

    disco.registrar.pruneExpiredAds(100.secs)
    check:
      disco.registrar.ads.len == 0
      not disco.rtManager.hasService(serviceId)

  test "a full cache refuses a new ad and keeps the live service table":
    let disco = setupServiceDiscoveryNode(
      discoConfig = ServiceDiscoveryConfig.new(advertCacheCap = 1)
    )
    let live = makeServiceId(1)
    let refused = makeServiceId(2)
    let refusedAd = makeAdvertisement($refused)
    let now = Moment.now()

    disco.acceptAd(now - 10.secs, live, makeAdvertisement($live))

    check:
      not disco.acceptAdvertisement(
        now, refused, refusedAd.data.peerId, refusedAd, refusedAd.ipsFromAd()
      )
      disco.rtManager.hasService(live)
      not disco.rtManager.hasService(refused)

  test "clearing the ad cache removes the service tables":
    let disco = setupServiceDiscoveryNode()
    let first = makeServiceId(1)
    let second = makeServiceId(2)
    let now = Moment.now()

    disco.acceptAd(now, first, makeAdvertisement($first))
    disco.acceptAd(now, second, makeAdvertisement($second))
    disco.registrar.ads.clear()

    check:
      not disco.rtManager.hasService(first)
      not disco.rtManager.hasService(second)
      disco.rtManager.count() == 0

  test "ad expiry keeps a service table the node has local interest in":
    let disco = setupServiceDiscoveryNode()
    let service = makeServiceInfo()
    let serviceId = service.id.hashServiceId()

    check disco.registerInterest(service.id)
    disco.acceptAd(Moment.now() - 1000.secs, serviceId, makeAdvertisement(service.id))
    disco.registrar.pruneExpiredAds(900.secs)

    check disco.rtManager.serviceStatus.getOrDefault(serviceId) == {Interest}

  asyncTest "advertising peer is not seated when its admission probe fails":
    let disco = setupServiceDiscoveryNode()
    let serviceId = makeServiceId()
    let ad = makeAdvertisement($serviceId, addrs = @[ma("/ip4/127.0.0.1/tcp/59996")])
    let advertisingPeer = PeerId.random()
    disco.switch.peerStore[AddressBook][advertisingPeer] =
      @[ma("/ip4/127.0.0.1/tcp/59997")]

    disco.acceptAd(Moment.now(), serviceId, ad, advertiser = advertisingPeer)
    check not disco.hasPeerInServiceTable(serviceId, advertisingPeer)

    await disco.drainAdmissionProbes()
    check:
      disco.probeFailures.getOrDefault(advertisingPeer).count == 1
      ad.data.peerId notin disco.probeFailures
      not disco.hasPeerInServiceTable(serviceId, advertisingPeer)
      not disco.hasPeerInServiceTable(serviceId, ad.data.peerId)
      disco.registrar.ads.serviceCacheAdsLen(serviceId) == 1

  test "same advertiser higher seqNo replaces existing ad":
    let disco =
      setupServiceDiscoveryNode(discoConfig = ServiceDiscoveryConfig.new(fReturn = 3))
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let privateKey = PrivateKey.random()
    let now = Moment.now()

    let oldAd = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 1)
    let newAd = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 2)

    disco.acceptAd(now, serviceId, oldAd)
    disco.acceptAd(now, serviceId, newAd)

    check disco.registrar.ads.serviceCacheAdsLen(serviceId) == 1
    check disco.registrar.ads.getServiceCachedAds(serviceId, int.high).mapIt(it.ad)[0].data.seqNo ==
      2

  test "same advertiser lower seqNo is ignored":
    let disco =
      setupServiceDiscoveryNode(discoConfig = ServiceDiscoveryConfig.new(fReturn = 3))
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let privateKey = PrivateKey.random()
    let now = Moment.now()

    let newerAd = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 10)
    let olderAd = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 5)

    disco.acceptAd(now, serviceId, newerAd)
    check not disco.acceptAdvertisement(
      now + 1.seconds, serviceId, olderAd.data.peerId, olderAd, olderAd.ipsFromAd()
    )

    check disco.registrar.ads.serviceCacheAdsLen(serviceId) == 1
    let cached = disco.registrar.ads.getCachedAd(serviceId, newerAd.data.peerId).get()
    check:
      cached.ad.data.seqNo == 10
      cached.timestamp == now

  test "relayed lower seqNo of a cached signer is ignored":
    let disco =
      setupServiceDiscoveryNode(discoConfig = ServiceDiscoveryConfig.new(fReturn = 3))
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let privateKey = PrivateKey.random()
    let relay = PeerId.random()
    let now = Moment.now()

    let newerAd = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 10)
    let olderAd = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 5)

    disco.acceptAd(now, serviceId, newerAd)
    check not disco.acceptAdvertisement(now, serviceId, relay, olderAd, @[])

    check disco.registrar.ads.serviceCacheAdsLen(serviceId) == 1
    check not disco.registrar.ads.contains(serviceId, relay)

  test "higher seqNo drops older ads of the signer from every advertiser":
    let disco =
      setupServiceDiscoveryNode(discoConfig = ServiceDiscoveryConfig.new(fReturn = 3))
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let privateKey = PrivateKey.random()
    let relay = PeerId.random()
    let now = Moment.now()

    let olderAd = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 5)
    let newerAd = makeAdvertisement(serviceName, privateKey = privateKey, seqNo = 10)

    disco.acceptAd(now, serviceId, olderAd, advertiser = relay)
    disco.acceptAd(now, serviceId, newerAd)

    check disco.registrar.ads.serviceCacheAdsLen(serviceId) == 1
    check disco.registrar.ads.len == 1
    check not disco.registrar.ads.contains(serviceId, relay)
    check disco.registrar.ads
      .getCachedAd(serviceId, newerAd.data.peerId)
      .get().ad.data.seqNo == 10

  test "different advertisers each store their own ad":
    let disco =
      setupServiceDiscoveryNode(discoConfig = ServiceDiscoveryConfig.new(fReturn = 3))
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let ad1 = makeAdvertisement(serviceName)
    let ad2 = makeAdvertisement(serviceName)
    let now = Moment.now()

    disco.acceptAd(now, serviceId, ad1)
    disco.acceptAd(now, serviceId, ad2)

    check disco.registrar.ads.serviceCacheAdsLen(serviceId) == 2

  asyncTest "replace updates IP tree without doubling":
    let disco =
      setupServiceDiscoveryNode(discoConfig = ServiceDiscoveryConfig.new(fReturn = 3))
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let privateKey = PrivateKey.random()
    let now = Moment.now()

    let oldAd = makeAdvertisement(
      serviceName,
      privateKey = privateKey,
      seqNo = 1,
      addrs = @[makeMultiAddress("10.0.0.1")],
    )
    let newAd = makeAdvertisement(
      serviceName,
      privateKey = privateKey,
      seqNo = 2,
      addrs = @[makeMultiAddress("10.0.0.2")],
    )

    disco.acceptAd(now, serviceId, oldAd)
    let counterAfterFirst = disco.registrar.ads.ipTree.ipsLen
    check counterAfterFirst > 0

    disco.acceptAd(now, serviceId, newAd)

    check disco.registrar.ads.serviceCacheAdsLen(serviceId) == 1
    check disco.registrar.ads.ipTree.ipsLen == counterAfterFirst

    let probes = move disco.admissionProbes
    await noCancel probes.values.toSeq().cancelAndWait()

suite "Service Discovery Registrar - connection IPs":
  asyncTest "observedIps extracts IP from stream.observedAddr":
    let peerId = PeerId.random()
    let maddr = makeMultiAddress("203.0.113.10")
    let stream = Connection.new(peerId, Direction.In, observedAddr = Opt.some(maddr))
    defer:
      await stream.close()
    check stream.observedIps() == @[parseIpAddress("203.0.113.10")]

  asyncTest "observedIps is empty when observedAddr is missing":
    let stream = Connection.new(PeerId.random(), Direction.In)
    defer:
      await stream.close()
    check stream.observedIps().len == 0

  test "advertiserIps prefers connectionIps over peerstore":
    let disco = setupServiceDiscoveryNode()
    let peerId = PeerId.random()
    disco.switch.peerStore[AddressBook][peerId] = @[makeMultiAddress("10.0.0.1")]
    let connectionIps = @[parseIpAddress("198.51.100.7")]
    check disco.advertiserIps(peerId, connectionIps) == connectionIps

  test "advertiserIps ignores the peerstore for a remote peer without connectionIps":
    let disco = setupServiceDiscoveryNode()
    let peerId = PeerId.random()
    disco.switch.peerStore[AddressBook][peerId] = @[makeMultiAddress("10.0.0.1")]
    check disco.advertiserIps(peerId).len == 0

  test "advertiserIps falls back to peerstore for local registration":
    let disco = setupServiceDiscoveryNode()
    let selfId = disco.switch.peerInfo.peerId
    disco.switch.peerStore[AddressBook][selfId] = @[makeMultiAddress("10.0.0.1")]
    check disco.advertiserIps(selfId) == @[parseIpAddress("10.0.0.1")]

  test "advertiserIps falls back to self listen addrs for local registration":
    let disco = setupServiceDiscoveryNode()
    let selfId = disco.switch.peerId
    let listenAddr = makeMultiAddress("127.0.0.1")
    disco.switch.publishTestAddresses(@[listenAddr])
    # Clear peerstore entry so self listen path is used.
    disco.switch.peerStore[AddressBook][selfId] = @[]
    check disco.advertiserIps(selfId) == @[parseIpAddress("127.0.0.1")]

  test "advertiserIps maps IPv4-mapped IPv6 to IPv4":
    let disco = setupServiceDiscoveryNode()
    let peerId = PeerId.random()
    let mapped = parseIpAddress("::ffff:10.0.0.1")

    check disco.advertiserIps(peerId, @[mapped]) == @[parseIpAddress("10.0.0.1")]

  test "advertiserIps deduplicates IPv4 and its IPv4-mapped form":
    let disco = setupServiceDiscoveryNode()
    let peerId = PeerId.random()
    let ipv4 = parseIpAddress("10.0.0.1")
    let mapped = parseIpAddress("::ffff:10.0.0.1")

    check:
      disco.advertiserIps(peerId, @[ipv4, mapped]) == @[ipv4]
      disco.advertiserIps(peerId, @[mapped, ipv4]) == @[ipv4]

  test "advertiserIps canonicalizes and deduplicates peerstore addresses":
    let disco = setupServiceDiscoveryNode()
    let selfId = disco.switch.peerId
    disco.switch.peerStore[AddressBook][selfId] =
      @[ma("/ip6/::ffff:10.0.0.1/tcp/9000"), makeMultiAddress("10.0.0.1")]

    check disco.advertiserIps(selfId) == @[parseIpAddress("10.0.0.1")]

  test "registration caches connectionIps not peerstore or ad payload IPs":
    let disco = setupServiceDiscoveryNode(
      discoConfig =
        ServiceDiscoveryConfig.new(safetyParam = 0.0, advertExpiry = 999.millis)
    )
    let serviceName = "conn-ip-service"
    let serviceId = serviceName.hashServiceId()
    let ad = makeAdvertisement(serviceName, addrs = @[makeMultiAddress("10.0.0.99")])
    let adBytes = ad.encode().get()
    let advertiserId = ad.data.peerId

    # Peerstore claims a different IP than the connection.
    disco.switch.peerStore[AddressBook][advertiserId] = @[makeMultiAddress("10.0.0.1")]

    let connectionIps = @[parseIpAddress("198.51.100.42")]
    let inMsg = kadprotobuf.Message(
      msgType: kadprotobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kadprotobuf.RegisterMessage(
          advertisement: adBytes,
          status: Opt.none(kadprotobuf.RegistrationStatus),
          ticket: Opt.none(Ticket),
        )
      ),
    )

    let reply = disco.registration(advertiserId, inMsg, connectionIps).register.get()
    check reply.status == kadprotobuf.RegistrationStatus.Confirmed

    let slot = disco.registrar.ads.getCachedAd(serviceId, advertiserId).get()
    check slot.ips == connectionIps
    check slot.ips != @[parseIpAddress("10.0.0.1")]
    check slot.ips != @[parseIpAddress("10.0.0.99")]

  test "registration caches the /64 of an IPv6 connection IP":
    # A zero safetyParam gives a registrar with an empty cache a zero waiting time,
    # so it confirms the first REGISTER.
    let disco = setupServiceDiscoveryNode(
      discoConfig = ServiceDiscoveryConfig.new(safetyParam = 0.0)
    )
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let ad = makeAdvertisement(serviceName)

    let reply = disco.registerAd(serviceId, ad, @[parseIpAddress("2001:db8:1::1")])

    check:
      reply.status == kadprotobuf.RegistrationStatus.Confirmed
      disco.registrar.ads.cachedIps(serviceId, ad.data.peerId) ==
        @[parseIpAddress("2001:db8:1::")]
