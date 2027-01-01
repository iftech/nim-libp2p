# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/importutils
import std/[net, tables, sequtils]
from std/times import nil
import chronos
import
  ../../libp2p/[
    crypto/crypto,
    multiaddress,
    peerid,
    peerstore,
    protocodec,
    protocols/identify,
    routing_record,
    utils/opt,
  ]
import ../tools/[unittest, crypto, multiaddress]

privateAccess(PeerStore)

type
  GenericBook[T] = ref object of PeerBook[T]
  IntBook = GenericBook[int]

suite "PeerStore":
  # Testvars
  let
    # Peer 1
    keyPair1 = KeyPair.random()
    peerId1 = PeerId.init(keyPair1.seckey).get()
    multiaddrStr1 =
      "/ip4/127.0.0.1/udp/1234/p2p/QmcgpsyWgH8Y8ajJz1Cu72KnS5uo2Aa2LpzU7kinSupNKC"
    multiaddr1 = ma(multiaddrStr1)
    storedMultiaddr1 = ma("/ip4/127.0.0.1/udp/1234")
    testcodec1 = ProtoCodec("/nim/libp2p/test/0.0.1-beta1")
    # Peer 2
    keyPair2 = KeyPair.random()
    peerId2 = PeerId.init(keyPair2.seckey).get()
    multiaddrStr2 =
      "/ip4/0.0.0.0/tcp/1234/ipfs/QmcgpsyWgH8Y8ajJz1Cu72KnS5uo2Aa2LpzU7kinSupNKC"
    multiaddr2 = ma(multiaddrStr2)
    testcodec2 = ProtoCodec("/nim/libp2p/test/0.0.2-beta1")

  proc makeSignedPeerRecord(
      privateKey: PrivateKey, peerId: PeerId, addrs: seq[MultiAddress], seqNo: uint64
  ): SignedPeerRecord =
    SignedPeerRecord.init(privateKey, PeerRecord.init(peerId, addrs, seqNo)).tryGet()

  proc storedPeerRecord(peerStore: PeerStore, peerId: PeerId): PeerRecord =
    let encoded = peerStore[SPRBook][peerId].encode()
    SignedPeerRecord.decode(encoded).tryGet().data

  proc checkStoredPeerRecord(
      peerStore: PeerStore, peerId: PeerId, seqNo: uint64, address: MultiAddress
  ) =
    let stored = peerStore.storedPeerRecord(peerId)
    check:
      stored.seqNo == seqNo
      stored.addresses.len == 1
      stored.addresses[0].address == address

  test "PeerStore API":
    # Set up peer store
    var peerStore = PeerStore.new(nil)

    peerStore[AddressBook][peerId1] = @[multiaddr1]
    peerStore[AddressBook][peerId2] = @[multiaddr2]
    peerStore[ProtoBook][peerId1] = @[testcodec1]
    peerStore[ProtoBook][peerId2] = @[testcodec2]
    peerStore[KeyBook][peerId1] = keyPair1.pubkey
    peerStore[KeyBook][peerId2] = keyPair2.pubkey

    # Test PeerStore::del
    # Delete existing peerId
    peerStore.del(peerId1)
    check peerId1 notin peerStore[AddressBook]
    # Now try and del it again
    peerStore.del(peerId1)

  test "PeerStore API (generics)":
    let peerStore = PeerStore.new(nil)

    peerStore[GenericBook[int]][peerId1] = 1
    peerStore[GenericBook[string]][peerId1] = "a"
    peerStore[GenericBook[Duration]][peerId1] = 2.seconds
    peerStore[GenericBook[times.Duration]][peerId1] = times.initDuration(seconds = 3)
    check:
      peerStore[IntBook][peerId1] == 1
      peerStore[GenericBook[string]][peerId1] == "a"
      peerStore[GenericBook[Duration]][peerId1] == 2.seconds
      peerStore[GenericBook[times.Duration]][peerId1] == times.initDuration(seconds = 3)

    peerStore.del(peerId1)
    check:
      peerId1 notin peerStore[GenericBook[int]]
      peerId1 notin peerStore[GenericBook[string]]
      peerId1 notin peerStore[GenericBook[Duration]]
      peerId1 notin peerStore[GenericBook[times.Duration]]

  test "partial Identify updates preserve omitted protocols":
    let peerStore = PeerStore.new(nil)
    check peerId1 notin peerStore[ProtoBook]
    peerStore.updatePeerInfo(IdentifyInfo(peerId: peerId1, protos: @[testcodec1]))
    check peerStore[ProtoBook][peerId1] == @[testcodec1]
    peerStore.updatePeerInfo(IdentifyInfo(peerId: peerId1))
    check:
      peerId1 in peerStore[ProtoBook]
      peerStore[ProtoBook][peerId1] == @[testcodec1]

  test "updatePeerInfo stores and updates only fresh signed peer records":
    let
      peerStore = PeerStore.new(nil)
      initial = makeSignedPeerRecord(keyPair1.seckey, peerId1, @[multiaddr1], 10)
      lower = makeSignedPeerRecord(keyPair1.seckey, peerId1, @[multiaddr2], 9)
      same = makeSignedPeerRecord(keyPair1.seckey, peerId1, @[multiaddr2], 10)
      higher = makeSignedPeerRecord(keyPair1.seckey, peerId1, @[multiaddr2], 11)

    peerStore.updatePeerInfo(
      IdentifyInfo(peerId: peerId1, signedPeerRecord: Opt.some(initial.envelope))
    )
    peerStore.checkStoredPeerRecord(peerId1, 10, multiaddr1)

    for stale in [lower, same]:
      peerStore.updatePeerInfo(
        IdentifyInfo(peerId: peerId1, signedPeerRecord: Opt.some(stale.envelope))
      )
      peerStore.checkStoredPeerRecord(peerId1, 10, multiaddr1)

    peerStore.updatePeerInfo(
      IdentifyInfo(peerId: peerId1, signedPeerRecord: Opt.some(higher.envelope))
    )
    peerStore.checkStoredPeerRecord(peerId1, 11, multiaddr2)

  test "updatePeerInfo ignores invalid signed peer records":
    let
      peerStore = PeerStore.new(nil)
      valid = makeSignedPeerRecord(keyPair1.seckey, peerId1, @[multiaddr1], 10)
      wrongPeer = makeSignedPeerRecord(keyPair2.seckey, peerId2, @[multiaddr2], 11)
      wrongKey = makeSignedPeerRecord(keyPair2.seckey, peerId1, @[multiaddr2], 12)

    peerStore.updatePeerInfo(
      IdentifyInfo(peerId: peerId1, signedPeerRecord: Opt.some(valid.envelope))
    )

    for invalid in [wrongPeer, wrongKey]:
      peerStore.updatePeerInfo(
        IdentifyInfo(peerId: peerId1, signedPeerRecord: Opt.some(invalid.envelope))
      )
      peerStore.checkStoredPeerRecord(peerId1, 10, multiaddr1)

  test "updatePeerInfo replaces malformed existing signed peer record":
    let
      peerStore = PeerStore.new(nil)
      malformed = makeSignedPeerRecord(keyPair2.seckey, peerId1, @[multiaddr2], 20)
      valid = makeSignedPeerRecord(keyPair1.seckey, peerId1, @[multiaddr1], 1)

    peerStore[SPRBook][peerId1] = malformed.envelope
    peerStore.updatePeerInfo(
      IdentifyInfo(peerId: peerId1, signedPeerRecord: Opt.some(valid.envelope))
    )

    peerStore.checkStoredPeerRecord(peerId1, 1, multiaddr1)

  test "updatePeerInfo caps addresses after the dialable filter":
    let
      peerStore = PeerStore.new(nil)
      undialable = (0 ..< MaxIdentifyAddrs).mapIt(ma("/ip4/0.0.0.0/tcp/" & $(it + 1)))
      dialable = (0 .. MaxIdentifyAddrs).mapIt(ma("/ip4/127.0.0.1/tcp/" & $(it + 1)))

    peerStore.updatePeerInfo(
      IdentifyInfo(peerId: peerId1, addrs: undialable & dialable)
    )

    check peerStore[AddressBook][peerId1] == dialable[0 ..< MaxIdentifyAddrs]

  test "PeerStore listeners":
    # Set up peer store with listener
    var
      peerStore = PeerStore.new(nil)
      addrChanged = false

    proc addrChange(peerId: PeerId) {.gcsafe.} =
      addrChanged = true

    peerStore[AddressBook].addHandler(addrChange)

    # Test listener triggered on adding multiaddr
    peerStore[AddressBook][peerId1] = @[multiaddr1]
    check:
      addrChanged == true

    addrChanged = false
    check:
      peerStore[AddressBook].del(peerId1) == true
      addrChanged == true

  test "AgentBook listeners":
    let peerStore = PeerStore.new(nil)
    var changed: seq[PeerId]
    proc agentChange(peerId: PeerId) {.gcsafe.} =
      changed.add(peerId)

    peerStore[AgentBook].addHandler(agentChange)
    peerStore[AgentBook][peerId1] = "test-agent/1.0"

    check:
      changed == @[peerId1]
      peerStore[AgentBook][peerId1] == "test-agent/1.0"

  test "PeerBook API":
    # Set up address book
    var addressBook = PeerStore.new(nil)[AddressBook]

    # Test AddressBook::add
    addressBook[peerId1] = @[multiaddr1]

    check:
      toSeq(keys(addressBook.book))[0] == peerId1
      addressBook[peerId1] == @[storedMultiaddr1]

    # Test AddressBook::get
    check:
      addressBook[peerId1] == @[storedMultiaddr1]

    # Test AddressBook::del
    check:
      # Try to del peerId that doesn't exist
      addressBook.del(peerId2) == false

      # Delete existing peerId
      addressBook.book.len == 1 # sanity
      addressBook.del(peerId1) == true
      addressBook.book.len == 0

    # Test AddressBook::set
    # Set peerId2 with multiple multiaddrs
    addressBook[peerId2] = @[multiaddr1, multiaddr2]
    check:
      toSeq(keys(addressBook.book))[0] == peerId2
      addressBook[peerId2] == @[storedMultiaddr1, multiaddr2]

  test "Pruner - no capacity":
    let peerStore = PeerStore.new(nil, capacity = 0)
    peerStore[AgentBook][peerId1] = "gds"

    peerStore.cleanup(peerId1)

    check peerId1 notin peerStore[AgentBook]

  test "Pruner - FIFO":
    let peerStore = PeerStore.new(nil, capacity = 1)
    peerStore[AgentBook][peerId1] = "gds"
    peerStore[AgentBook][peerId2] = "gds"
    peerStore.cleanup(peerId2)
    peerStore.cleanup(peerId1)
    check:
      peerId1 in peerStore[AgentBook]
      peerId2 notin peerStore[AgentBook]

  test "Pruner - updatePeerInfo keeps a disconnected peer queued":
    let peerStore = PeerStore.new(nil, capacity = 1)
    peerStore.cleanup(peerId1)

    peerStore.updatePeerInfo(
      IdentifyInfo(peerId: peerId1, agentVersion: Opt.some("agent"))
    )

    check peerStore.toClean == @[peerId1]

    peerStore.cleanup(peerId2)

    check peerId1 notin peerStore[AgentBook]

  test "Pruner - updatePeerInfo does not queue an active peer":
    let peerStore = PeerStore.new(nil, capacity = 1)
    peerStore.updatePeerInfo(
      IdentifyInfo(peerId: peerId1, agentVersion: Opt.some("agent"))
    )
    check peerStore.toClean.len == 0

    peerStore.cleanup(peerId1)
    peerStore.markPeerConnected(peerId1)
    peerStore.updatePeerInfo(
      IdentifyInfo(peerId: peerId1, agentVersion: Opt.some("agent"))
    )

    check peerStore.toClean.len == 0

    peerStore.cleanup(peerId2)

    check peerId1 in peerStore[AgentBook]

  test "Pruner - regular capacity":
    var peerStore = PeerStore.new(nil, capacity = 20)

    for i in 0 ..< 30:
      let randomPeerId = PeerId.init(KeyPair.random().pubkey).get()
      peerStore[AgentBook][randomPeerId] = "gds"
      peerStore.cleanup(randomPeerId)

    check peerStore[AgentBook].len == 20

  test "Pruner - infinite capacity":
    var peerStore = PeerStore.new(nil, capacity = -1)

    for i in 0 ..< 30:
      let randomPeerId = PeerId.init(KeyPair.random().pubkey).get()
      peerStore[AgentBook][randomPeerId] = "gds"
      peerStore.cleanup(randomPeerId)

    check peerStore[AgentBook].len == 30

suite "AddressBook TTL / confidence":
  let
    peerId1 = PeerId.random()
    peerId2 = PeerId.random()
    addr1 = ma("/ip4/1.2.3.4/tcp/1234")
    addr2 = ma("/ip4/5.6.7.8/tcp/5678")

  proc makeBook(low, medium, high: Duration): AddressBook =
    let b = AddressBook.new()
    b.ttls = AddressConfidenceTtls(low: low, medium: medium, high: high)
    b

  proc makeStore(low, medium, high: Duration): PeerStore =
    PeerStore.new(
      nil, addressTtls = AddressConfidenceTtls(low: low, medium: medium, high: high)
    )

  proc newRecorder(book: AddressBook): ref seq[PeerId] =
    ## Record the peerId of every change-handler notification.
    var recorded: ref seq[PeerId]
    new(recorded)
    recorded[] = @[]
    book.addHandler(
      proc(peerId: PeerId) {.gcsafe, raises: [].} =
        recorded[].add(peerId)
    )
    recorded

  privateAccess(AddressBook)

  test "inactive peer cap evicts least recently updated among weakest peers":
    let book = AddressBook(maxInactivePeers: 2)
    let third = PeerId.random()
    book.extend(peerId1, [addr1], AddressConfidence.Low)
    book.extend(peerId2, [addr2], AddressConfidence.Low)
    book.extend(peerId1, [addr1], AddressConfidence.Low)
    let changes = newRecorder(book)
    book.set(third, [addr1])
    check book.len == 2
    check changes[] == @[peerId2, third]
    book.markConnected(peerId1, addr1)
    book.extend(peerId2, [addr2], AddressConfidence.Low)
    check peerId2 notin book
    check changes[] == @[peerId2, third, peerId1]

  test "disconnect eviction notifies subscribers exactly once":
    let store = PeerStore.new(nil, maxInactivePeers = 0)
    let book = store[AddressBook]
    store.markPeerConnected(peerId1)
    book.set(peerId1, [addr1])
    let changes = newRecorder(book)
    store.markPeerDisconnected(peerId1)
    check peerId1 notin book
    check changes[] == @[peerId1]
    store.markPeerDisconnected(peerId1)
    check changes[] == @[peerId1]

  test "constructor configures inactive peer retention independently of cleanup":
    for limit in [-1, 0, 1, 3]:
      let store = PeerStore.new(nil, capacity = 0, maxInactivePeers = limit)
      let book = store[AddressBook]
      for i in 0 ..< 3:
        book.extend(PeerId.random(), [addr1])
      check book.len == (if limit < 0: 3 else: limit)
      store.markPeerConnected(peerId1)
      book.set(peerId1, [addr2])
      check book[peerId1] == @[addr2]

  test "lowered capacity removes existing addresses with notification":
    for useSet in [false, true]:
      let book = AddressBook(maxInactivePeers: 2)
      book.set(peerId1, [addr1])
      book.set(peerId2, [addr2])
      let changes = newRecorder(book)
      book.maxInactivePeers = 0
      if useSet:
        book.set(peerId1, [addr2])
      else:
        book.extend(peerId1, [addr2])
      check book.len == 0
      check changes[] == @[peerId2, peerId1]

  test "releasing an unregistered dial restores zero inactive retention":
    let store = PeerStore.new(nil, maxInactivePeers = 0)
    let book = store[AddressBook]
    book.markConnected(peerId1, addr1)
    book.releasePendingDial(peerId1)
    check book.len == 0
    book.markConnected(peerId1, addr1)
    store.markPeerConnected(peerId1)
    book.releasePendingDial(peerId1)
    check book[peerId1] == @[addr1]

  test "verified dial at zero capacity survives until connection registration":
    let store = PeerStore.new(nil, maxInactivePeers = 0)
    let book = store[AddressBook]
    let changes = newRecorder(book)
    book.markConnected(peerId1, addr1)
    check book[peerId1] == @[addr1]
    check book.entries(peerId1)[0].confidence == AddressConfidence.High
    check changes[] == @[peerId1]
    store.markPeerConnected(peerId1)
    check book[peerId1] == @[addr1]
    store.markPeerDisconnected(peerId1)
    check book.len == 0
    check changes[] == @[peerId1, peerId1]

  test "unrelated writes preserve an earlier pending dial":
    for limit in [0, 1]:
      let book = AddressBook(maxInactivePeers: limit)
      book.markConnected(peerId1, addr1)
      book.set(peerId2, [addr2], AddressConfidence.Infinite)
      book.markConnected(peerId2, addr2)
      check book[peerId1] == @[addr1]
      check peerId2 notin book
      book.releasePendingDial(peerId1)
      book.markConnected(peerId2, addr2)
      check book[peerId2] == @[addr2]
      check peerId1 notin book

  test "ordinary updates preserve a pending dial until unregistered disconnect":
    let store = PeerStore.new(nil, maxInactivePeers = 0)
    let book = store[AddressBook]
    book.markConnected(peerId1, addr1)
    book.extend(peerId1, [addr2])
    book.set(peerId1, [addr2])
    check addr1 in book[peerId1]
    store.markPeerDisconnected(peerId1)
    check peerId1 notin book

  test "pruning skips only the protected peer at the head of a confidence queue":
    let book = AddressBook(maxInactivePeers: 0)
    book.markConnected(peerId1, addr1)
    book.maxInactivePeers = 3
    book.extend(peerId1, [addr2], AddressConfidence.Low)
    book.set(peerId2, [addr1], AddressConfidence.High)
    let strongest = PeerId.random()
    book.set(strongest, [addr1], AddressConfidence.Infinite)
    book.book[peerId1][1].lastUpdated = Moment.now() - 1.hours
    book.maxInactivePeers = 2
    book.pruneExpired()
    check peerId1 in book
    check strongest in book
    check peerId2 notin book

  test "partial expiry preserves the temporary verified dial slot at zero capacity":
    let book = AddressBook(maxInactivePeers: 1)
    book.extend(peerId1, [addr1], AddressConfidence.Low)
    book.maxInactivePeers = 0
    book.markConnected(peerId1, addr2)
    book.book[peerId1][0].lastUpdated = Moment.now() - 1.hours
    book.pruneExpired()
    check book[peerId1] == @[addr2]
    book.releasePendingDial(peerId1)
    check peerId1 notin book

  test "batch pruning cannot restore a peer evicted after lowering capacity":
    let book = AddressBook(maxInactivePeers: 2)
    for id in [peerId1, peerId2]:
      book.set(id, [addr1])
      book.extend(id, [addr2], AddressConfidence.Low)
      book.book[id][1].lastUpdated = Moment.now() - 1.hours
    # Touch the first peer in traversal order so the second is evicted first.
    let order = toSeq(book.book.keys)
    book.extend(order[0], [addr1])
    book.maxInactivePeers = 1
    let changes = newRecorder(book)
    book.pruneExpired()
    check book[order[0]] == @[addr1]
    check order[1] notin book
    check changes[].count(order[1]) == 1

  test "verified dial survives admission before connection registration":
    let store = PeerStore.new(nil)
    let book = store[AddressBook]
    book.maxInactivePeers = 1
    book.set(peerId1, [addr1], AddressConfidence.Infinite)
    let changes = newRecorder(book)
    book.markConnected(peerId2, addr2)
    check changes[] == @[peerId1, peerId2]
    check book.len == 1
    check book[peerId2] == @[addr2]
    store.markPeerConnected(peerId2)
    store.markPeerDisconnected(peerId2)
    check book[peerId2] == @[addr2]

  test "expired high confidence cannot block a live admission":
    for keepLow in [false, true]:
      let book = AddressBook(maxInactivePeers: 1)
      book.set(peerId1, [addr1], AddressConfidence.High)
      if keepLow:
        book.extend(peerId1, [addr2], AddressConfidence.Low)
      let expiredAt = Moment.now() - book.ttls.high - 1.seconds
      book.book[peerId1][0].lastUpdated = expiredAt
      book.oldestTimestamp[AddressConfidence.High] = expiredAt
      require addr1 notin book[peerId1]
      book.set(peerId2, [addr2], AddressConfidence.Medium)
      check:
        peerId1 notin book
        book[peerId2] == @[addr2]
        book.len == 1

  test "pruning frees capacity for a preserved expired verified address":
    let book = AddressBook(maxInactivePeers: 2)
    let expiredAt = Moment.now() - book.ttls.high - 1.seconds
    for id in [peerId1, peerId2]:
      book.set(id, [addr1], AddressConfidence.High)
      book.book[id][0].lastUpdated = expiredAt
    book.oldestTimestamp[AddressConfidence.High] = expiredAt
    book.maxInactivePeers = 1
    book.set(peerId1, [addr2])
    check book.entries(peerId1).anyIt(
      it.address == addr1 and it.lastUpdated == expiredAt
    )
    check book[peerId1] == @[addr2]
    check book.entries(peerId2).len == 0

  test "partial expiry preserves eviction order even when confidence drops":
    for level in [AddressConfidence.Low, AddressConfidence.High]:
      let book = AddressBook(maxInactivePeers: 2)
      book.extend(peerId1, [addr1], AddressConfidence.Medium)
      book.extend(peerId1, [addr2], level)
      book.set(peerId2, [addr2])
      book.book[peerId1][1].lastUpdated = Moment.now() - 25.hours
      book.pruneExpired()
      check book[peerId1] == @[addr1]
      book.set(PeerId.random(), [addr1])
      check peerId1 notin book
      check peerId2 in book

  test "connected peers are exempt until disconnect":
    let store = PeerStore.new(nil)
    let book = store[AddressBook]
    book.maxInactivePeers = 1
    book.set(peerId1, [addr1])
    store.markPeerConnected(peerId1)
    book.extend(peerId2, [addr2], AddressConfidence.Low)
    check book.len == 2
    store.markPeerDisconnected(peerId1)
    check book.len == 1
    check peerId1 in book
    store.del(peerId1)
    book.set(peerId2, [addr2])
    check peerId2 in book

  test "isExpired - Low expires after low TTL":
    let ttls = AddressConfidenceTtls(low: 1.seconds, medium: 1.hours, high: 24.hours)
    let entry = AddressEntry(
      address: addr1,
      confidence: AddressConfidence.Low,
      lastUpdated: Moment.now() - 2.seconds,
    )
    check entry.isExpired(ttls)

  test "isExpired - Low not expired within TTL":
    let ttls = AddressConfidenceTtls(low: 1.hours, medium: 1.hours, high: 24.hours)
    let entry = AddressEntry(
      address: addr1, confidence: AddressConfidence.Low, lastUpdated: Moment.now()
    )
    check not entry.isExpired(ttls)

  test "isExpired - Medium expires after medium TTL":
    let ttls = AddressConfidenceTtls(low: 1.hours, medium: 1.seconds, high: 24.hours)
    let entry = AddressEntry(
      address: addr1,
      confidence: AddressConfidence.Medium,
      lastUpdated: Moment.now() - 2.seconds,
    )
    check entry.isExpired(ttls)

  test "isExpired - High expires after high TTL":
    let ttls = AddressConfidenceTtls(low: 1.hours, medium: 1.hours, high: 1.seconds)
    let entry = AddressEntry(
      address: addr1,
      confidence: AddressConfidence.High,
      lastUpdated: Moment.now() - 2.seconds,
    )
    check entry.isExpired(ttls)

  test "isExpired - Infinite never expires":
    let ttls = AddressConfidenceTtls(low: 0.seconds, medium: 0.seconds, high: 0.seconds)
    let entry = AddressEntry(
      address: addr1,
      confidence: AddressConfidence.Infinite,
      lastUpdated: Moment.now() - 365.days,
    )
    check not entry.isExpired(ttls)

  test "publicIps returns the IPs of connected peers and non-expired addresses":
    let store = makeStore(1.hours, 1.hours, 24.hours)
    let book = store[AddressBook]

    # Ensure that a simple set value is returned.
    book.set(peerId1, @[addr1])
    check book.publicIps(peerId1) == @[parseIpAddress("1.2.3.4")]

    # Ensure that an address added by `markConnected` is returned.
    book.markConnected(peerId2, addr2)
    check book.publicIps(peerId2) == @[parseIpAddress("5.6.7.8")]

    # Ensure that the peer address is not returned when the record expires.
    book.book[peerId1][0].lastUpdated = Moment.now() - 2.hours
    check book.publicIps(peerId1).len == 0

    # Ensure that the same peer address is returned after a connection.
    store.markPeerConnected(peerId1)
    check book.publicIps(peerId1) == @[parseIpAddress("1.2.3.4")]

  test "publicIps ignores private, relay and DNS addresses":
    let book = makeBook(1.hours, 1.hours, 24.hours)
    let privateAddr = ma("/ip4/192.168.1.1/tcp/1234")
    let relayAddr = ma("/ip4/5.6.7.8/tcp/1234/p2p/" & $peerId2 & "/p2p-circuit")
    let dnsAddr = ma("/dns4/example.com/tcp/1234")

    book.set(peerId1, @[privateAddr, relayAddr, dnsAddr])
    check book.publicIps(peerId1).len == 0

  test "publicIps returns the same IP only once":
    # Set two addresses with the same IP and different ports.
    let book = makeBook(1.hours, 1.hours, 24.hours)
    book.set(peerId1, @[addr1, ma("/ip4/1.2.3.4/tcp/5678")])

    check book.publicIps(peerId1) == @[parseIpAddress("1.2.3.4")]

  test "publicIps parses the IP of an address only once":
    # Set a first peer in the address book.
    let book = makeBook(1.hours, 1.hours, 24.hours)
    book.set(peerId1, @[addr1])

    # Get the IP to create it in the cache.
    check book.publicIps(peerId1) == @[parseIpAddress("1.2.3.4")]

    # Replace the address directly in the book, to ensure that the IP comes from
    # the cache: parsing again would return the IP of addr2.
    book.book[peerId1][0].address = addr2

    # Because the IP is in cache, `publicIps` still returns the first IP.
    check book.publicIps(peerId1) == @[parseIpAddress("1.2.3.4")]

  test "publicIps returns the new IP when the address changes":
    let book = makeBook(1.hours, 1.hours, 24.hours)
    book.set(peerId1, @[addr1])
    check book.publicIps(peerId1) == @[parseIpAddress("1.2.3.4")]

    book.set(peerId1, @[addr2])
    check book.publicIps(peerId1) == @[parseIpAddress("5.6.7.8")]

  test "pruneExpired removes only expired entries, keeps live ones":
    let book = makeBook(1.seconds, 1.hours, 24.hours)
    book.set(peerId1, @[addr1], AddressConfidence.Low)
    book.extend(peerId1, @[addr2], AddressConfidence.Medium)
    # Back-date the Low entry so it's expired
    book.book[peerId1][0].lastUpdated = Moment.now() - 2.seconds
    book.pruneExpired()
    let remaining = book[peerId1]
    check:
      addr1 notin remaining
      addr2 in remaining

  test "pruneExpired removes peer from AddressBook when all addresses expire":
    let book = makeBook(1.seconds, 1.seconds, 1.seconds)
    book.set(peerId1, @[addr1], AddressConfidence.Low)
    book.book[peerId1][0].lastUpdated = Moment.now() - 2.seconds
    book.pruneExpired()
    check peerId1 notin book

  test "pruneExpired leaves other PeerStore books intact":
    let peerStore = PeerStore.new(
      nil,
      addressTtls =
        AddressConfidenceTtls(low: 1.seconds, medium: 1.seconds, high: 1.seconds),
    )
    peerStore[AgentBook][peerId1] = "go-libp2p"
    peerStore[KeyBook][peerId1] = peerId1.getPubKey().get()
    peerStore[AddressBook].set(peerId1, @[addr1], AddressConfidence.Low)
    peerStore[AddressBook].book[peerId1][0].lastUpdated = Moment.now() - 2.seconds
    peerStore[AddressBook].pruneExpired()
    check:
      peerId1 notin peerStore[AddressBook]
      peerStore[AgentBook][peerId1] == "go-libp2p"
      peerId1 in peerStore[KeyBook]

  test "markConnected upgrades existing address to High confidence":
    let book = makeBook(1.hours, 1.hours, 24.hours)
    book.set(peerId1, @[addr1], AddressConfidence.Low)
    book.markConnected(peerId1, addr1)
    check book.entries(peerId1)[0].confidence == AddressConfidence.High

  test "markConnected adds address when not already present":
    let book = makeBook(1.hours, 1.hours, 24.hours)
    book.markConnected(peerId1, addr1)
    let entries = book.entries(peerId1)
    check:
      entries.len == 1
      entries[0].address == addr1
      entries[0].confidence == AddressConfidence.High

  test "markConnected refreshes lastUpdated so address is not expired":
    let book = makeBook(1.seconds, 1.hours, 24.hours)
    book.set(peerId1, @[addr1], AddressConfidence.Low)
    book.book[peerId1][0].lastUpdated = Moment.now() - 2.seconds
    # Entry is expired as Low; markConnected should refresh it
    book.markConnected(peerId1, addr1)
    check not book.entries(peerId1)[0].isExpired(book.ttls)

  test "set does not downgrade High confidence to Low":
    let book = makeBook(1.hours, 1.hours, 24.hours)
    book.set(peerId1, @[addr1], AddressConfidence.High)
    book.set(peerId1, @[addr1], AddressConfidence.Low)
    check book.entries(peerId1)[0].confidence == AddressConfidence.High

  test "extend does not downgrade existing confidence":
    let book = makeBook(1.hours, 1.hours, 24.hours)
    book.set(peerId1, @[addr1], AddressConfidence.High)
    book.extend(peerId1, @[addr1], AddressConfidence.Low)
    check book.entries(peerId1)[0].confidence == AddressConfidence.High

  test "set and extend merge stored duplicates using maximum confidence":
    for useExtend in [false, true]:
      for firstConfidence in AddressConfidence:
        for secondConfidence in AddressConfidence:
          let
            book = makeBook(1.hours, 1.hours, 24.hours)
            fullAddr1 = ma($addr1 & "/p2p/" & $peerId1)
            older = Moment.now() - 2.seconds
          book.book[peerId1] = @[
            AddressEntry(
              address: fullAddr1, confidence: firstConfidence, lastUpdated: older
            ),
            AddressEntry(
              address: addr1, confidence: secondConfidence, lastUpdated: older
            ),
          ]
          let recorded = newRecorder(book)

          if useExtend:
            book.extend(peerId1, @[addr1, fullAddr1], AddressConfidence.Low)
          else:
            book.set(peerId1, @[addr1, fullAddr1], AddressConfidence.Low)

          let entries = book.entries(peerId1)
          check:
            entries.len == 1
            entries[0].address == addr1
            entries[0].confidence == max(firstConfidence, secondConfidence)
            entries[0].lastUpdated > older
            recorded[] == @[peerId1]

  test "extend merges stored duplicates absent from incoming list":
    let
      book = makeBook(1.hours, 1.hours, 24.hours)
      fullAddr1 = ma($addr1 & "/p2p/" & $peerId1)
      older = Moment.now() - 2.seconds
      newer = Moment.now() - 1.seconds
    book.book[peerId1] = @[
      AddressEntry(
        address: fullAddr1, confidence: AddressConfidence.Infinite, lastUpdated: older
      ),
      AddressEntry(
        address: addr1, confidence: AddressConfidence.Low, lastUpdated: newer
      ),
    ]

    book.extend(peerId1, @[addr2, addr2], AddressConfidence.Medium)
    let entries = book.entries(peerId1)
    check:
      entries.len == 2
      entries[0].address == addr1
      entries[0].confidence == AddressConfidence.Infinite
      entries[0].lastUpdated == newer
      entries[1].address == addr2
      entries[1].confidence == AddressConfidence.Medium

  test "set preserves High confidence address absent from incoming list":
    let book = makeBook(1.hours, 1.hours, 24.hours)
    book.set(peerId1, @[addr1], AddressConfidence.High)
    book.set(peerId1, @[addr2], AddressConfidence.Medium)
    let entries = book.entries(peerId1)
    check:
      entries.len == 2
      entries.filterIt(it.address == addr1)[0].confidence == AddressConfidence.High
      entries.filterIt(it.address == addr2)[0].confidence == AddressConfidence.Medium

  test "set merges preserved entries that normalize to same address":
    let
      book = makeBook(1.hours, 1.hours, 24.hours)
      fullAddr1 = ma($addr1 & "/p2p/" & $peerId1)
      older = Moment.now() - 2.seconds
      newer = Moment.now() - 1.seconds

    book.book[peerId1] = @[
      AddressEntry(
        address: addr1, confidence: AddressConfidence.High, lastUpdated: older
      ),
      AddressEntry(
        address: fullAddr1, confidence: AddressConfidence.Infinite, lastUpdated: newer
      ),
    ]

    book.set(peerId1, @[addr2], AddressConfidence.Medium)
    let
      entries = book.entries(peerId1)
      preserved = entries.filterIt(it.address == addr1)

    check:
      entries.len == 2
      preserved.len == 1
      preserved[0].confidence == AddressConfidence.Infinite
      preserved[0].lastUpdated == newer

  test "set does not preserve Low/Medium address absent from incoming list":
    let book = makeBook(1.hours, 1.hours, 24.hours)
    book.set(peerId1, @[addr1], AddressConfidence.Medium)
    book.set(peerId1, @[addr2], AddressConfidence.Medium)
    check:
      book.entries(peerId1).len == 1
      book.entries(peerId1)[0].address == addr2

  test "AddressBook strips terminal peer id from direct addresses":
    let
      book = makeBook(1.hours, 1.hours, 24.hours)
      fullAddr1 = ma($addr1 & "/p2p/" & $peerId1)
      fullAddr2 = ma($addr2 & "/p2p/" & $peerId2)

    book.set(peerId1, @[fullAddr1, addr1], AddressConfidence.Low)
    check book[peerId1] == @[addr1]

    book.extend(peerId1, @[fullAddr2], AddressConfidence.Medium)
    check book[peerId1] == @[addr1, addr2]

    book.markConnected(peerId1, fullAddr1)
    check entries(book, peerId1).filterIt(it.address == addr1)[0].confidence ==
      AddressConfidence.High

  test "AddressBook preserves relay peer id and strips destination peer id":
    let
      book = makeBook(1.hours, 1.hours, 24.hours)
      relayAddr = MultiAddress
        .init("/ip4/1.2.3.4/tcp/1234/p2p/" & $peerId2 & "/p2p-circuit")
        .get()
      relayAddrWithDst = ma($relayAddr & "/p2p/" & $peerId1)

    book.set(peerId1, @[relayAddr, relayAddrWithDst], AddressConfidence.Low)
    check book[peerId1] == @[relayAddr]

  test "[] hides expired entries while entries returns them raw":
    let book = makeBook(1.seconds, 1.hours, 24.hours)
    book.set(peerId1, @[addr1, addr2], AddressConfidence.Low)
    # Back-date addr2 past the low TTL, addr1 stays fresh.
    book.book[peerId1][1].lastUpdated = Moment.now() - 2.seconds
    check:
      # [] filters expired entries lazily, without any pruning.
      book[peerId1] == @[addr1]
      # entries returns the raw list, expired entry included.
      book.entries(peerId1).len == 2
      book.entries(peerId1).anyIt(it.address == addr2)

  test "contains reflects only non-expired entries":
    let book = makeBook(1.seconds, 1.hours, 24.hours)
    book.set(peerId1, @[addr1], AddressConfidence.Low)
    book.set(peerId2, @[addr2], AddressConfidence.Low)
    # Expire peerId2's only entry without pruning it.
    book.book[peerId2][0].lastUpdated = Moment.now() - 2.seconds
    check:
      peerId1 in book
      # All expired entries makes 'contains' false, the raw entry remains.
      peerId2 notin book
      book.entries(peerId2).len == 1

  test "connected peer reads include expired entries":
    let peerStore = makeStore(1.seconds, 1.hours, 24.hours)
    peerStore[AddressBook].set(peerId1, @[addr1], AddressConfidence.Low)
    peerStore[AddressBook].book[peerId1][0].lastUpdated = Moment.now() - 2.seconds

    check:
      peerStore[AddressBook][peerId1].len == 0
      peerId1 notin peerStore[AddressBook]

    peerStore.markPeerConnected(peerId1)

    check:
      peerStore[AddressBook][peerId1] == @[addr1]
      peerId1 in peerStore[AddressBook]

  test "pruneExpired refreshes connected expired entries without notifying":
    let peerStore = makeStore(1.seconds, 1.hours, 24.hours)
    let book = peerStore[AddressBook]
    book.set(peerId1, @[addr1], AddressConfidence.Low)
    book.book[peerId1][0].lastUpdated = Moment.now() - 2.seconds

    let recorded = newRecorder(book)
    peerStore.markPeerConnected(peerId1)
    book.pruneExpired()

    check:
      book.entries(peerId1).len == 1
      not book.entries(peerId1)[0].isExpired(book.ttls)
      book[peerId1] == @[addr1]
      recorded[].len == 0

  test "markPeerDisconnected refreshes stale entries before unpinning":
    let peerStore = makeStore(1.seconds, 1.hours, 24.hours)
    let book = peerStore[AddressBook]
    book.set(peerId1, @[addr1], AddressConfidence.Low)

    peerStore.markPeerConnected(peerId1)
    book.book[peerId1][0].lastUpdated = Moment.now() - 2.seconds
    peerStore.markPeerDisconnected(peerId1)

    check:
      book[peerId1] == @[addr1]
      peerId1 in book
      not book.entries(peerId1)[0].isExpired(book.ttls)

    book.book[peerId1][0].lastUpdated = Moment.now() - 2.seconds
    book.pruneExpired()

    check:
      book.entries(peerId1).len == 0
      peerId1 notin book

  test "reads on an absent peer return empty and do not crash":
    let book = makeBook(1.hours, 1.hours, 24.hours)
    check:
      book[peerId1].len == 0
      book.entries(peerId1).len == 0
      peerId1 notin book

  test "extend notifies subscribers":
    let book = makeBook(1.hours, 1.hours, 24.hours)
    let recorded = newRecorder(book)
    book.extend(peerId1, @[addr1], AddressConfidence.Low)
    check recorded[] == @[peerId1]

  test "PeerStore normalizes addresses and refreshes duplicates without notifying subscribers":
    let
      peerStore = makeStore(1.hours, 1.hours, 24.hours)
      book = peerStore[AddressBook]
      fullAddr1 = ma($addr1 & "/p2p/" & $peerId1)
      recorded = newRecorder(book)

    book.set(peerId1, @[fullAddr1, addr1], AddressConfidence.Low)
    check:
      book[peerId1] == @[addr1]
      book.entries(peerId1).len == 1
      recorded[] == @[peerId1]

    # Back-date the entry so a timestamp refresh is observable without sleeping.
    book.book[peerId1][0].lastUpdated = Moment.now() - 1.seconds
    let original = book.entries(peerId1)[0]
    recorded[].setLen(0)

    book.set(peerId1, @[addr1, fullAddr1], AddressConfidence.Low)
    check:
      book[peerId1] == @[addr1]
      book.entries(peerId1)[0].confidence == original.confidence
      book.entries(peerId1)[0].lastUpdated > original.lastUpdated
      recorded[].len == 0

    book.book[peerId1][0].lastUpdated = original.lastUpdated
    recorded[].setLen(0)
    book.extend(peerId1, @[fullAddr1, addr1], AddressConfidence.Low)
    check:
      book[peerId1] == @[addr1]
      book.entries(peerId1)[0].confidence == original.confidence
      book.entries(peerId1)[0].lastUpdated > original.lastUpdated
      recorded[].len == 0

  test "set ignores address order but not replacement at the same length":
    let
      book = makeBook(1.hours, 1.hours, 24.hours)
      fullAddr1 = ma($addr1 & "/p2p/" & $peerId1)
      addr3 = ma("/ip4/9.10.11.12/tcp/5678")
    book.set(peerId1, @[addr1, addr2])
    let recorded = newRecorder(book)

    book.set(peerId1, @[addr2, fullAddr1, addr1])
    check:
      book[peerId1] == @[addr2, addr1]
      recorded[].len == 0

    book.set(peerId1, @[addr2, addr3])
    check:
      book[peerId1] == @[addr2, addr3]
      recorded[] == @[peerId1]

  test "set does not notify when preserved verified addresses shift position":
    for confidence in [AddressConfidence.High, AddressConfidence.Infinite]:
      let book = makeBook(1.hours, 1.hours, 24.hours)
      book.set(peerId1, @[addr1], confidence)
      book.extend(peerId1, @[addr2])
      let
        recorded = newRecorder(book)
        original = book.entries(peerId1)[0]

      book.set(peerId1, @[addr2])
      check:
        book[peerId1] == @[addr2, addr1]
        book.entries(peerId1)[1] == original
        recorded[].len == 0

      book.set(peerId1, @[addr1, addr2])
      check:
        book[peerId1] == @[addr1, addr2]
        book.entries(peerId1)[0].confidence == confidence
        recorded[].len == 0

  test "duplicate addresses refresh timestamps but notify only on confidence upgrades":
    for useExtend in [false, true]:
      let
        book = makeBook(1.hours, 1.hours, 24.hours)
        fullAddr1 = ma($addr1 & "/p2p/" & $peerId1)
      book.set(peerId1, @[addr1], AddressConfidence.Medium)
      book.book[peerId1][0].lastUpdated = Moment.now() - 1.seconds
      let
        original = book.entries(peerId1)[0]
        recorded = newRecorder(book)

      for confidence in [AddressConfidence.Low, AddressConfidence.High]:
        if useExtend:
          book.extend(peerId1, @[fullAddr1, addr1], confidence)
        else:
          book.set(peerId1, @[fullAddr1, addr1], confidence)

        if confidence == AddressConfidence.Low:
          check:
            book[peerId1] == @[addr1]
            book.entries(peerId1)[0].confidence == original.confidence
            book.entries(peerId1)[0].lastUpdated > original.lastUpdated
            recorded[].len == 0
        else:
          let updated = book.entries(peerId1)
          check:
            updated.len == 1
            updated[0].address == addr1
            updated[0].confidence == AddressConfidence.High
            updated[0].lastUpdated > original.lastUpdated
            recorded[] == @[peerId1]

  test "rediscovery refreshes addresses and notifies only when reviving expired entries":
    for useExtend in [false, true]:
      for storedConfidence in [AddressConfidence.Low, AddressConfidence.Medium]:
        for expired in [false, true]:
          let
            book = makeBook(1.hours, 1.hours, 24.hours)
            fullAddr1 = ma($addr1 & "/p2p/" & $peerId1)
          book.set(peerId1, @[addr1], storedConfidence)
          book.book[peerId1][0].lastUpdated =
            Moment.now() - (if expired: 2.hours else: 30.minutes)
          let
            original = book.entries(peerId1)[0]
            recorded = newRecorder(book)
            expectedNotifications =
              if expired:
                @[peerId1]
              else:
                newSeq[PeerId]()
          check (peerId1 in book) == not expired

          if useExtend:
            book.extend(peerId1, @[fullAddr1, addr1], AddressConfidence.Low)
          else:
            book.set(peerId1, @[fullAddr1, addr1], AddressConfidence.Low)

          check:
            book.entries(peerId1).len == 1
            book.entries(peerId1)[0].lastUpdated > original.lastUpdated
            book.entries(peerId1)[0].confidence == storedConfidence
            book[peerId1] == @[addr1]
            peerId1 in book
            recorded[] == expectedNotifications

          book.pruneExpired()
          check:
            book[peerId1] == @[addr1]
            book.entries(peerId1).len == 1
            recorded[] == expectedNotifications

  test "rediscovery notifies when one address revives on an already visible peer":
    for useExtend in [false, true]:
      let book = makeBook(1.hours, 1.hours, 24.hours)
      book.set(peerId1, @[addr1, addr2], AddressConfidence.Low)
      book.book[peerId1][0].lastUpdated = Moment.now() - 2.hours
      let recorded = newRecorder(book)
      check:
        peerId1 in book
        book[peerId1] == @[addr2]

      if useExtend:
        book.extend(peerId1, @[addr1, addr2], AddressConfidence.Low)
      else:
        book.set(peerId1, @[addr1, addr2], AddressConfidence.Low)
      check:
        book[peerId1] == @[addr1, addr2]
        recorded[] == @[peerId1]

  test "rediscovery of stale connected addresses does not notify":
    for useExtend in [false, true]:
      let
        peerStore = makeStore(1.hours, 1.hours, 24.hours)
        book = peerStore[AddressBook]
      book.set(peerId1, @[addr1], AddressConfidence.Low)
      peerStore.markPeerConnected(peerId1)
      book.book[peerId1][0].lastUpdated = Moment.now() - 2.hours
      let
        original = book.entries(peerId1)[0]
        recorded = newRecorder(book)
      check book[peerId1] == @[addr1]

      if useExtend:
        book.extend(peerId1, @[addr1], AddressConfidence.Low)
      else:
        book.set(peerId1, @[addr1], AddressConfidence.Low)
      check:
        book.entries(peerId1)[0].lastUpdated > original.lastUpdated
        book[peerId1] == @[addr1]
        recorded[].len == 0

  test "markConnected notifies subscribers":
    let book = makeBook(1.hours, 1.hours, 24.hours)
    let recorded = newRecorder(book)
    book.markConnected(peerId1, addr1)
    check recorded[] == @[peerId1]

  test "set does not notify when clearing an absent peer":
    let book = makeBook(1.hours, 1.hours, 24.hours)
    let recorded = newRecorder(book)
    book.set(peerId1, newSeq[MultiAddress]())
    check recorded[].len == 0

  test "pruneExpired notifies changed peers and skips untouched ones":
    let
      book = makeBook(1.seconds, 1.hours, 24.hours)
      peerId3 = PeerId.random()
    # peerId1 keeps a fresh address but loses an expired one (partial eviction).
    book.set(peerId1, @[addr1], AddressConfidence.Low)
    book.extend(peerId1, @[addr2], AddressConfidence.Medium)
    book.book[peerId1][0].lastUpdated = Moment.now() - 2.seconds
    # peerId2's only address is expired (full eviction).
    book.set(peerId2, @[addr1], AddressConfidence.Low)
    book.book[peerId2][0].lastUpdated = Moment.now() - 2.seconds
    # peerId3 stays fresh and must not be touched.
    book.set(peerId3, @[addr2], AddressConfidence.Low)

    # Register after setup so only the prune notifications are recorded.
    let recorded = newRecorder(book)
    book.pruneExpired()

    check:
      peerId1 in recorded[]
      peerId2 in recorded[]
      peerId3 notin recorded[]

suite "AddressBook resource limits":
  test "connected addresses replace the oldest lowest-confidence entry":
    let pid = PeerId.random()
    let addrs = (1 .. MaxAddressesPerPeer).toSeq().mapIt(ma("/ip4/8.8.8.8/tcp/" & $it))
    let connected = ma("/ip4/1.1.1.1/tcp/1")
    for confidence in [AddressConfidence.High, AddressConfidence.Infinite]:
      let book = AddressBook.new()
      book.set(pid, addrs, confidence)
      book.book[pid][5].lastUpdated = Moment.now() - 1.hours
      book.markConnected(pid, connected)
      check book[pid].len == MaxAddressesPerPeer
      check connected in book[pid]
      check addrs[5] notin book[pid]
      check addrs[0] in book[pid]

    let book = AddressBook.new()
    book.set(pid, addrs, AddressConfidence.High)
    book.book[pid][0].lastUpdated = Moment.now() - 2.hours
    book.book[pid][5].confidence = AddressConfidence.Medium
    book.book[pid][6].confidence = AddressConfidence.Medium
    book.book[pid][6].lastUpdated = Moment.now() - 1.hours
    book.markConnected(pid, connected)
    check addrs[6] notin book[pid]
    check addrs[0] in book[pid]
    check addrs[5] in book[pid]

  test "set and extend count normalized unique inputs":
    let pid = PeerId.random()
    let expected =
      (1 .. MaxAddressesPerPeer).toSeq().mapIt(ma("/ip4/8.8.8.8/tcp/" & $it))
    var duplicated: seq[MultiAddress]
    for address in expected:
      duplicated.add(address)
      duplicated.add(ma($address & "/p2p/" & $pid))
    for useSet in [true, false]:
      let book = AddressBook.new()
      if useSet:
        book.set(pid, duplicated)
      else:
        book.extend(pid, duplicated)
      check book[pid] == expected

      let sentinel = ma("/ip4/1.1.1.1/tcp/1")
      let flood = repeat(expected[0], MaxAddressesPerPeer * 4) & @[sentinel]
      discard book.del(pid)
      if useSet:
        book.set(pid, flood)
      else:
        book.extend(pid, flood)
      check book[pid] == @[expected[0], sentinel]

  test "set preserves verified addresses when incoming high-confidence addresses fill the book":
    let pid = PeerId.random()
    let incoming =
      (1 .. MaxAddressesPerPeer).toSeq().mapIt(ma("/ip4/8.8.8.8/tcp/" & $it))
    let verified = ma("/ip4/1.1.1.1/tcp/1")
    for confidence in [AddressConfidence.High, AddressConfidence.Infinite]:
      let book = AddressBook.new()
      book.set(pid, @[verified], confidence)
      book.set(pid, incoming, AddressConfidence.High)
      check verified in book[pid]
      check book[pid].len == MaxAddressesPerPeer
      check book.entries(pid).filterIt(it.address == verified)[0].confidence ==
        confidence

  test "extend refreshes stored addresses beyond the capacity cutoff":
    let pid = PeerId.random()
    let stored = ma("/ip4/1.1.1.1/tcp/1")
    let book = AddressBook.new()
    book.set(pid, @[stored], AddressConfidence.High)
    book.book[pid][0].lastUpdated = Moment.now() - 25.hours
    let incoming =
      (1 .. MaxAddressesPerPeer * 4).toSeq().mapIt(ma("/ip4/8.8.8.8/tcp/" & $it))
    let before = Moment.now()
    book.extend(pid, incoming & @[ma($stored & "/p2p/" & $pid)], AddressConfidence.High)
    check stored in book[pid]
    check book.entries(pid)[0].confidence == AddressConfidence.High
    check book.entries(pid)[0].lastUpdated >= before
    check book[pid].len == MaxAddressesPerPeer

suite "AddressBook TTL pruning loop":
  let
    peerId1 = PeerId.random()
    addr1 = ma("/ip4/1.2.3.4/tcp/1234")

  proc makeStore(low, medium, high: Duration): PeerStore =
    PeerStore.new(
      nil, addressTtls = AddressConfidenceTtls(low: low, medium: medium, high: high)
    )

  proc addExpiredLow(peerStore: PeerStore) =
    # Store a Low address and back-date it past any short low TTL.
    peerStore[AddressBook].set(peerId1, @[addr1], AddressConfidence.Low)
    peerStore[AddressBook].book[peerId1][0].lastUpdated = Moment.now() - 1.seconds

  asyncTest "startAddressPruning runs the loop and prunes an expired entry":
    # low is the smallest positive TTL, so the loop interval tracks it.
    # medium and high are large, proving the cadence follows the minimum.
    let peerStore = makeStore(10.milliseconds, 1.hours, 24.hours)
    defer:
      peerStore.close()

    peerStore.addExpiredLow()

    peerStore.startAddressPruning()
    check not peerStore.pruneHandle.isNil

    checkUntilTimeout:
      peerStore[AddressBook].entries(peerId1).len == 0

  asyncTest "startAddressPruning does not start a loop when all TTLs are zero":
    # All-zero TTLs disable expiry, so the loop is never started.
    let peerStore = makeStore(0.seconds, 0.seconds, 0.seconds)
    peerStore.startAddressPruning()
    check peerStore.pruneHandle.isNil

  asyncTest "startAddressPruning is idempotent":
    let peerStore = makeStore(10.milliseconds, 1.hours, 24.hours)
    defer:
      peerStore.close()

    peerStore.startAddressPruning()
    let handle = peerStore.pruneHandle
    check not handle.isNil

    # A second call must not spawn a second loop or replace the handle.
    peerStore.startAddressPruning()
    check peerStore.pruneHandle == handle

  asyncTest "close cancels the loop and clears the handle":
    let peerStore = makeStore(10.milliseconds, 1.hours, 24.hours)
    peerStore.startAddressPruning()
    let handle = peerStore.pruneHandle
    check not handle.isNil

    peerStore.close()
    check peerStore.pruneHandle.isNil
    # cancelSoon only schedules cancellation, so wait until the loop terminates.
    await handle.join()
    check handle.cancelled()

  asyncTest "close on a store that never started is a no-op":
    let peerStore = makeStore(10.milliseconds, 1.hours, 24.hours)
    peerStore.close()
    check peerStore.pruneHandle.isNil
