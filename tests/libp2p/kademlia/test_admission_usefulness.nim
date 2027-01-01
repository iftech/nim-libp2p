# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos, results, sequtils, tables
import ../../../libp2p/[protocols/kademlia, switch, builders]
import ../../../libp2p/utils/future
import
  ../../tools/
    [bufferstream, lifecycle, unittest, multiaddress, metrics_utils, switch_builder]
import ./utils.nim

const TestBucket = 0

proc fillBucket(kad: KadDHT, idx: int, count: int, spendRotation = true) =
  ## Inserts unrelated keys into bucket ``idx`` until it holds ``count`` peers.
  let rt = kad.rtable
  while idx >= rt.buckets.len or rt.buckets[idx].peers.len < count:
    let filler = rt.randomKeyInBucket(idx, rng()).expect("bucket is reachable")
    let inserted = rt.insert(filler)
    doAssert inserted
  if spendRotation:
    rt.buckets[idx].lastRotation = Opt.some(Moment.now())

proc fillBucketFor(kad: KadDHT, other: PeerId) =
  ## Fills the bucket ``other`` falls into with unrelated keys and spends its rotation.
  let rt = kad.rtable
  kad.fillBucket(rt.bucketIndex(other.toKey()), rt.config.replication)

proc peerInBucket(kad: KadDHT, idx: int): PeerId =
  ## A random peer id whose key lands in bucket ``idx`` of this table.
  for _ in 0 ..< 10_000:
    let pid = PeerId.random()
    if kad.rtable.bucketIndex(pid.toKey()) == idx:
      return pid
  raiseAssert "no random peer id landed in bucket " & $idx

proc candidatesInBucket(kad: KadDHT, idx: int, count: int): seq[PeerInfo] =
  ## ``count`` candidates in bucket ``idx``, each on its own loopback port.
  (0 ..< count).mapIt(
    PeerInfo(
      peerId: peerInBucket(kad, idx),
      addrs: @[ma("/ip4/127.0.0.1/tcp/" & $(41000 + it))],
    )
  )

proc setupKadPair(replication = 1, beta = 1): seq[KadDHT] =
  ## Two KadDHT nodes whose keys fall in each other's ``TestBucket``,
  ## so ``fillBucketFor`` always targets a reachable bucket.
  let a = setupKad(testKadConfig(replication = replication, beta = beta))
  var bKey: PrivateKey
  for _ in 0 ..< 10_000:
    let candidate = PrivateKey.random()
    let pid = PeerId.init(candidate).tryGet()
    if a.rtable.bucketIndex(pid.toKey()) == TestBucket:
      bKey = candidate
      break
  doAssert a.rtable.bucketIndex(PeerId.init(bKey).tryGet().toKey()) == TestBucket
  let bSwitch = makeStandardSwitchBuilder(TcpAutoAddress).withPrivateKey(bKey).build()
  let b = KadDHT.new(
    bSwitch, @[], testKadConfig(replication = replication, beta = beta), rng(), true
  )
  b.switch.mount(b)
  @[a, b]

proc cancelProbes(kad: KadDHT) {.async: (raises: []).} =
  let probes = move kad.admissionProbes
  await noCancel probes.values.toSeq().cancelAndWait()

suite "KadDHT - Admission usefulness":
  teardown:
    checkTrackers()

  asyncTest "two peers whose buckets for each other are full do not probe each other":
    let kads = setupKadPair(replication = 1, beta = 1)
    startAndDeferStop(kads)
    let (a, b) = (kads[0], kads[1])

    # Pre-seed both address books, so the inbound handler does not depend on identify timing.
    a.switch.peerStore[AddressBook][b.switch.peerId] = b.switch.peerAddrs
    b.switch.peerStore[AddressBook][a.switch.peerId] = a.switch.peerAddrs

    a.fillBucketFor(b.switch.peerId)
    b.fillBucketFor(a.switch.peerId)

    let before = metricValue(kad_messages_sent, [$MessageType.findNode])
    a.admitPeers(@[PeerInfo(peerId: b.switch.peerId, addrs: b.switch.peerAddrs)])
    b.admitPeers(@[PeerInfo(peerId: a.switch.peerId, addrs: a.switch.peerAddrs)])

    check:
      a.admissionProbes.len == 0
      b.admissionProbes.len == 0
      metricValue(kad_messages_sent, [$MessageType.findNode]) == before

  asyncTest "no probe starts for candidates whose bucket is full and out of rotation":
    let kad = setupKad(testKadConfig(replication = 1, beta = 1))
    defer:
      await kad.switch.stop()
    kad.fillBucket(TestBucket, count = 1, spendRotation = true)
    let candidates = kad.candidatesInBucket(TestBucket, 3)
    let notUsefulBefore = metricValue(kad_admission_probes_not_useful)

    kad.admitPeers(candidates)

    check:
      kad.admissionProbes.len == 0
      metricValue(kad_admission_probes_not_useful) == notUsefulBefore + 3
    let addressBook = kad.switch.peerStore[AddressBook]
    for p in candidates:
      check addressBook[p.peerId] == p.addrs

  asyncTest "every candidate is probed while the full bucket may still rotate":
    let kad = setupKad(testKadConfig(replication = 1, beta = 1))
    defer:
      await kad.switch.stop()
    kad.fillBucket(TestBucket, count = 1, spendRotation = false)
    let candidates = kad.candidatesInBucket(TestBucket, 3)
    let notUsefulBefore = metricValue(kad_admission_probes_not_useful)

    kad.admitPeers(candidates)

    check:
      kad.admissionProbes.len == 3
      metricValue(kad_admission_probes_not_useful) == notUsefulBefore
    await kad.cancelProbes()

  asyncTest "every candidate is probed while the bucket has a free seat":
    let kad = setupKad(testKadConfig(replication = 4))
    defer:
      await kad.switch.stop()
    kad.fillBucket(TestBucket, count = 2, spendRotation = true)
    let candidates = kad.candidatesInBucket(TestBucket, 5)
    let notUsefulBefore = metricValue(kad_admission_probes_not_useful)

    kad.admitPeers(candidates)

    check:
      kad.admissionProbes.len == 5
      metricValue(kad_admission_probes_not_useful) == notUsefulBefore
    await kad.cancelProbes()

  asyncTest "a candidate is probed when a member is past its usefulness grace":
    let kad = setupKad(testKadConfig(replication = 1, beta = 1))
    defer:
      await kad.switch.stop()
    kad.fillBucket(TestBucket, count = 1, spendRotation = true)
    let rt = kad.rtable
    let past = Moment.now() - 2.hours
    for nodeId in rt.buckets[TestBucket].peers:
      rt.registry.withRecord(nodeId, record):
        record[].lastUsefulAt = Opt.none(Moment)
        record[].lastSeen = past
      rt.registry.tablesByPeer.withValue(nodeId, tables):
        tables[].withValue(rt.selfId, m):
          m[].addedAt = past
    let notUsefulBefore = metricValue(kad_admission_probes_not_useful)

    kad.admitPeers(kad.candidatesInBucket(TestBucket, 1))

    check:
      kad.admissionProbes.len == 1
      metricValue(kad_admission_probes_not_useful) == notUsefulBefore
    await kad.cancelProbes()

  asyncTest "a skipped candidate does not hold an IP slot against another candidate":
    var limits = KadDHTLimits.new(1, DefaultQuorum)
    limits.maxPeersPerIp = 1
    let kad = setupKad(
      KadDHTConfig.new(
        PermissiveValidator(),
        CandSelector(),
        replication = 1,
        beta = 1,
        limits = Opt.some(limits),
      )
    )
    defer:
      await kad.switch.stop()
    kad.fillBucket(TestBucket, count = 1, spendRotation = true)
    let noSeat = kad.peerInBucket(TestBucket)
    let seatFree = kad.peerInBucket(TestBucket + 1)

    kad.admitPeers(
      @[
        PeerInfo(peerId: noSeat, addrs: @[ma("/ip4/8.8.8.8/tcp/4001")]),
        PeerInfo(peerId: seatFree, addrs: @[ma("/ip4/8.8.8.8/tcp/4002")]),
      ]
    )

    check:
      not kad.admissionProbes.hasKey((tableId: kad.rtable.selfId, peerId: noSeat))
      kad.admissionProbes.hasKey((tableId: kad.rtable.selfId, peerId: seatFree))
      kad.switch.peerStore[AddressBook][seatFree].len == 1
    await kad.cancelProbes()

  asyncTest "an inbound requester with no seat in the table gets no probe back":
    let kad = setupKad(testKadConfig(replication = 1, beta = 1))
    defer:
      await kad.switch.stop()
    kad.fillBucket(TestBucket, count = 1, spendRotation = true)
    let requester = kad.candidatesInBucket(TestBucket, 1)[0]
    kad.switch.peerStore[AddressBook][requester.peerId] = requester.addrs

    let stream = RecordingStream.new()
    defer:
      await stream.close()
    stream.peerId = requester.peerId

    let before = metricValue(kad_messages_sent, [$MessageType.findNode])
    let notUsefulBefore = metricValue(kad_admission_probes_not_useful)
    await kad.handleFindNode(
      stream, Message(msgType: MessageType.findNode, key: kad.rtable.selfId)
    )

    check:
      len(stream.writes) == 1
      metricValue(kad_admission_probes_not_useful) == notUsefulBefore + 1
      len(kad.admissionProbes) == 0
      not kad.rtable.contains(requester.peerId.toKey())
      metricValue(kad_messages_sent, [$MessageType.findNode]) == before
