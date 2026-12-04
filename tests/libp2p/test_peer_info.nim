# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import
  ../../libp2p/crypto/crypto,
  ../../libp2p/address_types,
  ../../libp2p/multicodec,
  ../../libp2p/peerinfo,
  ../../libp2p/peerid,
  ../../libp2p/routing_record
import ../tools/[unittest, crypto, multiaddress]

suite "PeerInfo":
  test "Should init with private key":
    let seckey = PrivateKey.random(ECDSA, rng()).get()
    var peerInfo = PeerInfo.new(seckey)
    var peerId = PeerId.init(seckey).get()

    check peerId == peerInfo.peerId
    check seckey.getPublicKey().get() == peerInfo.publicKey

  test "tryNew returns the peer info without raising":
    let seckey = PrivateKey.random(Ed25519, rng()).get()
    let peerInfo = PeerInfo.tryNew(seckey, protocols = ["/test/1.0.0"]).get()

    check:
      peerInfo.peerId == PeerId.init(seckey).get()
      peerInfo.publicKey == seckey.getPublicKey().get()
      peerInfo.protocols == @["/test/1.0.0"]

  test "Signed peer record":
    const
      ExpectedDomain = $multiCodec("libp2p-peer-record")
      ExpectedPayloadType = @[(byte) 0x03, (byte) 0x01]

    let
      seckey = PrivateKey.random(rng()).tryGet()
      peerId = PeerId.init(seckey).get()
      multiAddresses = @[ma("/ip4/0.0.0.0/tcp/24"), ma("/ip4/0.0.0.0/tcp/25")]
      peerInfo = PeerInfo.new(seckey, multiAddresses)

    discard peerInfo
      .publishAddresses(AddressResolution(revision: 1, addrs: multiAddresses))
      .get()

    let
      env = peerInfo.signedPeerRecord.envelope
      rec = PeerRecord.decode(env.payload()).tryGet()

    # Check envelope fields
    check:
      env.publicKey == peerInfo.publicKey
      env.payloadType == ExpectedPayloadType
      env.verify(ExpectedDomain)

    # Check payload (routing record)
    check:
      rec.peerId == peerId
      rec.seqNo > 0
      rec.addresses.len == 2
      rec.addresses[0].address == multiAddresses[0]
      rec.addresses[1].address == multiAddresses[1]

  test "Publication rejects stale and older address revisions":
    let peerInfo = PeerInfo.new(PrivateKey.random(Ed25519, rng()).get())
    let first = @[ma("/ip4/1.2.3.4/tcp/1")]
    let second = @[ma("/ip4/5.6.7.8/tcp/2")]
    check peerInfo.publishAddresses(AddressResolution(revision: 2, addrs: first)).get()
    let record = peerInfo.signedPeerRecord
    check not peerInfo
      .publishAddresses(AddressResolution(revision: 1, addrs: second))
      .get()
    check not peerInfo
      .publishAddresses(AddressResolution(revision: 3, addrs: second, stale: true))
      .get()
    check:
      peerInfo.addrs == first
      peerInfo.addressRevision == 2
      peerInfo.signedPeerRecord == record
    check not peerInfo
      .publishAddresses(AddressResolution(revision: 4, addrs: first))
      .get()
    check:
      peerInfo.addressRevision == 4
      peerInfo.signedPeerRecord == record

  test "Signing failure preserves the published address snapshot":
    let peerInfo = PeerInfo.new(PrivateKey.random(Ed25519, rng()).get())
    let first = @[ma("/ip4/1.2.3.4/tcp/1")]
    let second = @[ma("/ip4/5.6.7.8/tcp/2")]
    check peerInfo.publishAddresses(AddressResolution(revision: 1, addrs: first)).get()
    let record = peerInfo.signedPeerRecord
    let revision = peerInfo.addressRevision
    var calls = 0
    proc observer(p: PeerInfo) {.gcsafe, raises: [].} =
      inc calls

    peerInfo.addObserver(observer)

    peerInfo.privateKey = PrivateKey(scheme: ECDSA)
    check peerInfo
      .publishAddresses(AddressResolution(revision: 2, addrs: second))
      .isOfError(ErrSigningPeerRecordFailed)

    check:
      peerInfo.addrs == first
      peerInfo.signedPeerRecord == record
      peerInfo.addressRevision == revision
      calls == 0

  test "Empty initial publication creates a signed record":
    let peerInfo = PeerInfo.new(PrivateKey.random(Ed25519, rng()).get())
    check not peerInfo.publishAddresses(AddressResolution(revision: 1)).get()
    let rec = PeerRecord.decode(peerInfo.signedPeerRecord.envelope.payload()).get()
    check:
      rec.peerId == peerInfo.peerId
      rec.addresses.len == 0

  test "Reordered addresses are published and signed in the new order":
    let peerInfo = PeerInfo.new(PrivateKey.random(Ed25519, rng()).get())
    let first = ma("/ip4/1.2.3.4/tcp/1")
    let second = ma("/ip4/5.6.7.8/tcp/2")
    check peerInfo
      .publishAddresses(AddressResolution(revision: 1, addrs: @[first, second]))
      .get()
    let previousSeqNo = peerInfo.signedPeerRecord.data.seqNo
    var calls = 0
    proc observer(p: PeerInfo) {.gcsafe, raises: [].} =
      inc calls

    peerInfo.addObserver(observer)
    check peerInfo
      .publishAddresses(AddressResolution(revision: 2, addrs: @[second, first]))
      .get()
    let record = PeerRecord.decode(peerInfo.signedPeerRecord.envelope.payload()).get()
    check:
      peerInfo.addrs == @[second, first]
      peerInfo.addressRevision == 2
      record.seqNo > previousSeqNo
      record.addresses[0].address == second
      record.addresses[1].address == first
      calls == 1
      not peerInfo
        .publishAddresses(AddressResolution(revision: 3, addrs: @[second, first]))
        .get()
      calls == 1

  test "Changed publications advance the signed record sequence number":
    let key = PrivateKey.random(Ed25519, rng()).get()
    let peerInfo = PeerInfo.new(key)
    let first = @[ma("/ip4/1.2.3.4/tcp/1")]
    let second = @[ma("/ip4/5.6.7.8/tcp/2")]
    # Establish a timestamp-based sequence number before choosing a future one.
    discard peerInfo.publishAddresses(AddressResolution(revision: 0)).get()
    let futureSeqNo = peerInfo.signedPeerRecord.data.seqNo + 1000
    peerInfo.signedPeerRecord = SignedPeerRecord
      .init(key, PeerRecord.init(peerInfo.peerId, @[], futureSeqNo))
      .get()
    check peerInfo.publishAddresses(AddressResolution(revision: 1, addrs: first)).get()
    let firstRecord = peerInfo.signedPeerRecord
    check firstRecord.data.seqNo == futureSeqNo + 1
    check peerInfo.publishAddresses(AddressResolution(revision: 2, addrs: second)).get()
    let secondRecord = peerInfo.signedPeerRecord
    check:
      secondRecord.data.seqNo == firstRecord.data.seqNo + 1
      PeerRecord.decode(secondRecord.envelope.payload()).get().addresses[0].address ==
        second[0]
      not peerInfo.publishAddresses(AddressResolution(revision: 3, addrs: second)).get()
      peerInfo.signedPeerRecord == secondRecord

  test "Observers fire on notifyObservers":
    let
      seckey = PrivateKey.random(ECDSA, rng()).get()
      multiAddresses = @[ma("/ip4/0.0.0.0/tcp/24")]
      peerInfo = PeerInfo.new(seckey, multiAddresses)

    var
      callsA = 0
      callsB = 0

    proc obsA(p: PeerInfo) {.gcsafe, raises: [].} =
      inc callsA

    proc obsB(p: PeerInfo) {.gcsafe, raises: [].} =
      inc callsB

    peerInfo.addObserver(obsA)
    peerInfo.addObserver(obsB)
    peerInfo.addObserver(nil) # nil guard: must be no-op

    peerInfo.notifyObservers()
    check:
      callsA == 1
      callsB == 1

    peerInfo.notifyObservers()
    check:
      callsA == 2
      callsB == 2

    # removed observer is not triggered
    peerInfo.removeObserver(obsA)
    peerInfo.notifyObservers()
    check:
      callsA == 2
      callsB == 3

  test "Observers fire only when published addresses change":
    let
      seckey = PrivateKey.random(ECDSA, rng()).get()
      multiAddresses = @[ma("/ip4/0.0.0.0/tcp/24")]
      peerInfo = PeerInfo.new(seckey)

    var
      calls: int
      seenAddrs: seq[MultiAddress]

    proc obs(p: PeerInfo) {.gcsafe, raises: [].} =
      inc calls
      seenAddrs = p.addrs

    peerInfo.addObserver(obs)

    # A changed snapshot notifies after signing.
    discard peerInfo
      .publishAddresses(AddressResolution(revision: 1, addrs: multiAddresses))
      .get()
    check:
      calls == 1
      seenAddrs == peerInfo.addrs

    # An unchanged snapshot preserves the record and does not notify.
    let recordBefore = peerInfo.signedPeerRecord
    check not peerInfo
      .publishAddresses(AddressResolution(revision: 2, addrs: multiAddresses))
      .get()
    check:
      calls == 1
      peerInfo.addressRevision == 2
      peerInfo.signedPeerRecord == recordBefore
