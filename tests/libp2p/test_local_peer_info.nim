# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import ../../libp2p/[local_peer_info, multicodec]
import ../tools/[unittest, crypto, multiaddress]

const
  p1 = ProtoCodec("/one")
  p2 = ProtoCodec("/two")
  p3 = ProtoCodec("/three")

let
  FirstAddress = ma("/ip4/1.2.3.4/tcp/1")
  SecondAddress = ma("/ip4/5.6.7.8/tcp/2")

type EventRecorder = ref object
  events: seq[PeerInfoChangeKind]
  observedProtocols: seq[seq[ProtoCodec]]
  observer: PeerInfoObserver

proc newEventRecorder(local: LocalPeerInfo): EventRecorder =
  let recorder = EventRecorder()
  recorder.observer = proc(p: PeerInfo, kind: PeerInfoChangeKind) =
    recorder.events.add(kind)
    recorder.observedProtocols.add(p.protocols)
  local.addObserver(recorder.observer)
  recorder

suite "LocalPeerInfo":
  test "constructor accepts an unsigned snapshot":
    let key = PrivateKey.random()
    let snapshot = PeerInfo.newUnsignedPeerInfo(key).get()
    let local = LocalPeerInfo.new(key, snapshot).get()
    check local.current()[] == snapshot[]

  test "constructor reports copy failures":
    let key = PrivateKey.random(Ed25519, rng()).get()
    let snapshot = PeerInfo.newSignedPeerInfo(key).get()
    check LocalPeerInfo.new(PrivateKey(scheme: RSA), snapshot).isErr
    snapshot.publicKey = PublicKey(scheme: RSA)
    check LocalPeerInfo.new(key, snapshot).isErr
    check LocalPeerInfo.new(key, nil).isErr

  test "constructor owns the supplied snapshot and private key":
    let key = PrivateKey.random(ECDSA)
    let snapshot = PeerInfo.newSignedPeerInfo(key, [FirstAddress], [p1]).get()
    let local = LocalPeerInfo.new(key, snapshot).get()
    let previous = local.current()
    let recorder = newEventRecorder(local)

    snapshot.addrs[0] = SecondAddress
    snapshot.protocols[0] = p2
    snapshot.peerId.data[0] = snapshot.peerId.data[0] xor 1
    snapshot.signedPeerRecord.envelope.signature.data[0] = 0
    key.eckey.buffer[0] = key.eckey.buffer[0] xor 1

    check:
      local.current()[] == previous[]
      local.addressRevision == 0
      recorder.events.len == 0
      local
        .publishAddresses(AddressResolution(revision: 1, addrs: @[SecondAddress]))
        .get()
      SignedPeerRecord.decode(local.current().signedPeerRecord.envelope.encode()).isOk

  test "constructs an independent snapshot and owns its key":
    let key = PrivateKey.random()
    var addresses = @[FirstAddress]
    var protocols = @[p1, p2, p1]
    let local = LocalPeerInfo.new(key, PeerInfo.newSignedPeerInfo(key).get()).get()
    let initial = local.current()
    var snapshot: PeerInfo

    check:
      initial.addrs.len == 0
      initial.protocols.len == 0
      initial.protoVersion == ""
      initial.agentVersion == ""
      initial.signedPeerRecord.envelope.verify($multiCodec("libp2p-peer-record"))

    check local.publishAddresses(AddressResolution(revision: 0, addrs: addresses)).get()

    local.setProtocols(protocols)
    local.setMetadata("v1", "nim-test-agent")
    addresses[0] = SecondAddress
    protocols[0] = ProtoCodec("/changed")
    snapshot = local.current()

    check:
      snapshot[] ==
        PeerInfo(
          peerId: PeerId.init(key).get(),
          publicKey: key.getPublicKey().get(),
          addrs: @[FirstAddress],
          protocols: @[p1, p2],
          protoVersion: "v1",
          agentVersion: "nim-test-agent",
          signedPeerRecord: snapshot.signedPeerRecord,
        )[]
      local.peerId == PeerId.init(key).get()
      local.publicKey == key.getPublicKey().get()
      local.privateKey.getBytes().get() == key.getBytes().get()
      local.addressRevision == 0

    snapshot.addrs[0] = addresses[0]
    snapshot.protocols[0] = ProtoCodec("/mutated")
    snapshot.signedPeerRecord.envelope.signature.data[0] = 0
    snapshot.peerId.data[0] = 0
    snapshot.signedPeerRecord.data.peerId.data[0] = 0
    snapshot.signedPeerRecord.data.addresses[0].address = addresses[0]
    snapshot.signedPeerRecord.envelope.payloadType[0] = 0

    check:
      local.current().addrs == @[FirstAddress]
      local.current().protocols == @[p1, p2]
      local.current().peerId == PeerId.init(key).get()
      local.current().signedPeerRecord.data.peerId == PeerId.init(key).get()
      local.current().signedPeerRecord.data.addresses[0].address == FirstAddress
      local.current().signedPeerRecord.envelope.payloadType == PeerRecord.payloadType()
      local.current().signedPeerRecord.envelope.verify(
        $multiCodec("libp2p-peer-record")
      )

  test "protocol and metadata changes notify observers with independent snapshots":
    let key = PrivateKey.random(Ed25519, rng()).get()
    let local = LocalPeerInfo.new(key, PeerInfo.newSignedPeerInfo(key).get()).get()
    let mutating: PeerInfoObserver = proc(p: PeerInfo, kind: PeerInfoChangeKind) =
      p.protocols.add(ProtoCodec("/corruption"))
    var recorder: EventRecorder

    local.addObserver(nil)
    local.addObserver(mutating)
    recorder = newEventRecorder(local)
    local.setProtocols([p1, p1])
    local.addProtocol(p2)
    local.addProtocol(p2)
    local.removeProtocol(p1)
    local.removeProtocol(ProtoCodec("/missing"))
    local.setMetadata("v1", "agent")
    local.setMetadata("v1", "agent")
    local.removeObserver(recorder.observer)
    local.addProtocol(p3)

    check:
      recorder.events ==
        @[
          PeerInfoChangeKind.ProtocolsChanged, PeerInfoChangeKind.ProtocolsChanged,
          PeerInfoChangeKind.ProtocolsChanged, PeerInfoChangeKind.MetadataChanged,
        ]
      recorder.observedProtocols == @[@[p1], @[p1, p2], @[p2], @[p2]]
      local.current().protocols == @[p2, p3]
      (local.current().protoVersion, local.current().agentVersion) == ("v1", "agent")

  test "address publication checks revisions and signs changed addresses":
    let key = PrivateKey.random(Ed25519, rng()).get()
    let local = LocalPeerInfo.new(key, PeerInfo.newSignedPeerInfo(key).get()).get()
    let recorder = newEventRecorder(local)
    var signed, updated: SignedPeerRecord
    var record: PeerRecord

    check local
      .publishAddresses(
        AddressResolution(revision: 2, addrs: @[FirstAddress, SecondAddress])
      )
      .get()
    signed = local.current().signedPeerRecord
    record = PeerRecord.decode(signed.envelope.payload()).get()

    check:
      record ==
        PeerRecord(
          peerId: local.peerId,
          seqNo: record.seqNo,
          addresses:
            @[AddressInfo(address: FirstAddress), AddressInfo(address: SecondAddress)],
        )
      not local
        .publishAddresses(AddressResolution(revision: 1, addrs: @[SecondAddress]))
        .get()
      not local
        .publishAddresses(
          AddressResolution(revision: 3, addrs: @[SecondAddress], stale: true)
        )
        .get()
      not local
        .publishAddresses(
          AddressResolution(revision: 4, addrs: @[FirstAddress, SecondAddress])
        )
        .get()
      local.current().signedPeerRecord == signed
      local.addressRevision == 4
      recorder.events == @[PeerInfoChangeKind.AddressesChanged]

    check local
      .publishAddresses(
        AddressResolution(revision: 5, addrs: @[SecondAddress, FirstAddress])
      )
      .get()
    updated = local.current().signedPeerRecord

    check:
      updated != signed
      updated.data.seqNo > signed.data.seqNo
      updated.data ==
        PeerRecord(
          peerId: local.peerId,
          seqNo: updated.data.seqNo,
          addresses:
            @[AddressInfo(address: SecondAddress), AddressInfo(address: FirstAddress)],
        )
      local.current().addrs == @[SecondAddress, FirstAddress]
      recorder.events ==
        @[PeerInfoChangeKind.AddressesChanged, PeerInfoChangeKind.AddressesChanged]

  test "first publication advances the supplied record sequence number":
    let key = PrivateKey.random(Ed25519, rng()).get()
    let snapshot = PeerInfo.newSignedPeerInfo(key, [FirstAddress]).get()
    let initial =
      signPeerRecord(key, snapshot.peerId, [FirstAddress], high(uint64) - 2).get()
    snapshot.signedPeerRecord = initial
    let local = LocalPeerInfo.new(key, snapshot).get()

    check local
      .publishAddresses(AddressResolution(revision: 1, addrs: @[SecondAddress]))
      .get()
    let updated = local.current().signedPeerRecord
    check:
      updated.data.seqNo == initial.data.seqNo + 1
      SignedPeerRecord.decode(updated.envelope.encode()).get().data == updated.data

  test "unchanged initial address publication reuses the signed record":
    let key = PrivateKey.random(Ed25519, rng()).get()
    let local = LocalPeerInfo.new(key, PeerInfo.newSignedPeerInfo(key).get()).get()
    let recorder = newEventRecorder(local)
    let signed = local.current().signedPeerRecord

    check not local.publishAddresses(AddressResolution(revision: 1)).get()
    check:
      local.current().signedPeerRecord == signed
      signed.data ==
        PeerRecord(peerId: local.peerId, seqNo: signed.data.seqNo, addresses: @[])
      local.addressRevision == 1
      recorder.events == newSeq[PeerInfoChangeKind]()

  test "mismatched signing key leaves the published snapshot unchanged":
    let key = PrivateKey.random(Ed25519, rng()).get()
    let otherKey = PrivateKey.random(Ed25519, rng()).get()
    let local = LocalPeerInfo.new(otherKey, PeerInfo.newSignedPeerInfo(key).get()).get()
    let previous = local.current()
    let recorder = newEventRecorder(local)

    check:
      local
        .publishAddresses(AddressResolution(revision: 1, addrs: @[FirstAddress]))
        .isOfError(ErrSigningPeerRecordFailed)
      local.current()[] == previous[]
      local.addressRevision == 0
      recorder.events.len == 0

  test "signing failure leaves the published snapshot unchanged":
    let key = PrivateKey.random(Ed25519, rng()).get()
    let local = LocalPeerInfo.new(key, PeerInfo.newSignedPeerInfo(key).get()).get()
    var previous: PeerInfo
    var recorder: EventRecorder

    check local
      .publishAddresses(AddressResolution(revision: 1, addrs: @[FirstAddress]))
      .get()

    previous = local.current()
    recorder = newEventRecorder(local)
    local.setTestKey(PrivateKey(scheme: ECDSA))

    check local.publishAddresses(
      AddressResolution(revision: 2, addrs: @[SecondAddress])
    ).isErr

    check:
      local.current()[] == previous[]
      local.addressRevision == 1
      recorder.events == newSeq[PeerInfoChangeKind]()
