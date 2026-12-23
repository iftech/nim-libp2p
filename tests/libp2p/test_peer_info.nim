# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import ../../libp2p/[peerinfo, multicodec]
import ../tools/[unittest, crypto, multiaddress]

suite "PeerInfo snapshot":
  test "copy preserves values and isolates mutable fields":
    let key = PrivateKey.random()
    let original = PeerInfo
      .newSignedPeerInfo(
        key, [ma("/ip4/127.0.0.1/tcp/1234")], [ProtoCodec("/first")], "v1", "agent"
      )
      .get()
    var copied = original.copy().get()
    check:
      copied != original
      copied.peerId == original.peerId
      copied.addrs == original.addrs
      copied.protocols == original.protocols
      copied.protoVersion == original.protoVersion
      copied.agentVersion == original.agentVersion
      copied.signedPeerRecord.data == original.signedPeerRecord.data
      copied.signedPeerRecord.envelope.payloadType ==
        original.signedPeerRecord.envelope.payloadType
      copied.signedPeerRecord.envelope.signature ==
        original.signedPeerRecord.envelope.signature
    copied.peerId.data[0] = copied.peerId.data[0] xor 1
    copied.addrs[0] = ma("/ip4/127.0.0.1/tcp/5678")
    copied.protocols[0] = ProtoCodec("/changed")
    copied.protoVersion = "v2"
    copied.agentVersion = "other"
    copied.signedPeerRecord.data.peerId.data[0] =
      copied.signedPeerRecord.data.peerId.data[0] xor 1
    copied.signedPeerRecord.data.addresses[0].address = copied.addrs[0]
    copied.signedPeerRecord.envelope.payloadType[0] = 0
    copied.signedPeerRecord.envelope.signature.data[0] =
      copied.signedPeerRecord.envelope.signature.data[0] xor 1
    check:
      original.peerId != copied.peerId
      original.addrs == @[ma("/ip4/127.0.0.1/tcp/1234")]
      original.protocols == @[ProtoCodec("/first")]
      original.protoVersion == "v1"
      original.agentVersion == "agent"
      original.signedPeerRecord.data.peerId == original.peerId
      original.signedPeerRecord.data.addresses[0].address == original.addrs[0]
      original.signedPeerRecord.envelope.payloadType == PeerRecord.payloadType()
      original.signedPeerRecord.envelope.verify($multiCodec("libp2p-peer-record"))

  test "constructs an unsigned peer snapshot":
    let
      key = PrivateKey.random()
      peerId = PeerId.init(key).get()
      publicKey = key.getPublicKey().get()
      address = ma("/ip4/127.0.0.1/tcp/1234")
      info = PeerInfo.new(
        peerId,
        publicKey,
        [address],
        [ProtoCodec("/first"), ProtoCodec("/first")],
        "v1",
        "agent",
      )
    check:
      info.peerId == peerId
      info.publicKey == publicKey
      info.addrs == @[address]
      info.protocols == @[ProtoCodec("/first")]
      info.protoVersion == "v1"
      info.agentVersion == "agent"
      info.signedPeerRecord.envelope.signature.data.len == 0
    let copied = info.copy().get()
    check:
      copied != info
      copied[] == info[]
    copied.addrs[0] = ma("/ip4/127.0.0.1/tcp/5678")
    check info.addrs == @[address]

  test "copies an unsigned peer snapshot from a private key":
    let key = PrivateKey.random()
    let info = PeerInfo.newUnsignedPeerInfo(key).get()
    let copied = info.copy().get()
    check:
      copied != info
      copied[] == info[]

  test "copy of nil remains nil":
    let original: PeerInfo = nil
    check original.copy().get().isNil

  test "constructs identity, metadata and unique protocols":
    let key = PrivateKey.random()
    var addresses = @[ma("/ip4/127.0.0.1/tcp/1234")]
    var protocols = @[ProtoCodec("/first"), ProtoCodec("/second"), ProtoCodec("/first")]
    let info = PeerInfo
      .newSignedPeerInfo(
        key, addresses, protocols, protoVersion = "v1", agentVersion = "agent"
      )
      .get()
    addresses[0] = ma("/ip4/127.0.0.1/tcp/5678")
    protocols[0] = ProtoCodec("/changed")
    check info[] ==
      PeerInfo(
        peerId: PeerId.init(key).get(),
        publicKey: key.getPublicKey().get(),
        addrs: @[ma("/ip4/127.0.0.1/tcp/1234")],
        protocols: @[ProtoCodec("/first"), ProtoCodec("/second")],
        protoVersion: "v1",
        agentVersion: "agent",
        signedPeerRecord: info.signedPeerRecord,
      )[]

  test "signing utility signs the initial addresses":
    let key = PrivateKey.random()
    let addresses = @[ma("/ip4/1.2.3.4/tcp/24"), ma("/ip4/5.6.7.8/tcp/25")]
    let peerId = PeerId.init(key).get()
    let signed = signPeerRecord(key, peerId, addresses).get()
    let envelope = signed.envelope
    let record = PeerRecord.decode(envelope.payload()).get()
    check:
      envelope.publicKey == key.getPublicKey().get()
      envelope.payloadType == @[byte 0x03, byte 0x01]
      envelope.verify($multiCodec("libp2p-peer-record"))
      record.seqNo > 0
      record ==
        PeerRecord(
          peerId: peerId,
          seqNo: record.seqNo,
          addresses:
            @[AddressInfo(address: addresses[0]), AddressInfo(address: addresses[1])],
        )

  test "signing advances the previous sequence number and detects exhaustion":
    let key = PrivateKey.random()
    let peerId = PeerId.init(key).get()
    let signed = signPeerRecord(key, peerId, [], high(uint64) - 1).get()
    check:
      signed.data.seqNo == high(uint64)
      signed.envelope.verify($multiCodec("libp2p-peer-record"))
      signPeerRecord(key, peerId, [], high(uint64)).isOfError(
        ErrSignedPeerRecordSeqNoExhausted
      )

  test "signing handles empty addresses and invalid keys":
    let key = PrivateKey.random()
    let peerId = PeerId.init(key).get()
    let signed = signPeerRecord(key, peerId, []).get()
    let record = PeerRecord.decode(signed.envelope.payload()).get()
    check:
      record == PeerRecord(peerId: peerId, seqNo: record.seqNo, addresses: @[])
      signed.envelope.verify($multiCodec("libp2p-peer-record"))
      signPeerRecord(PrivateKey(scheme: ECDSA), peerId, []).isOfError(
        ErrSigningPeerRecordFailed
      )

  test "signing rejects malformed peer records":
    let key = PrivateKey.random()
    let peerId = PeerId.init(key).get()
    let addresses = [ma("/ip4/127.0.0.1/tcp/1234"), MultiAddress()]
    check:
      signPeerRecord(key, PeerId(), []).isOfError(ErrPeerInfoInvalidPeerId)
      signPeerRecord(key, peerId, addresses).isOfError("invalid address")
      PeerInfo.newSignedPeerInfo(key, addresses).isOfError(
        ErrPeerInfoSignedRecordInitFailed
      )

  test "signing rejects a peer ID belonging to another key":
    let key = PrivateKey.random()
    let otherKey = PrivateKey.random()
    check signPeerRecord(key, PeerId.init(otherKey).get(), []).isOfError(
      ErrSigningPeerRecordFailed
    )

  test "empty addresses still produce a signed record":
    let key = PrivateKey.random()
    let info = PeerInfo.newSignedPeerInfo(key).get()
    let record = PeerRecord.decode(info.signedPeerRecord.envelope.payload()).get()
    check:
      info.addrs.len == 0
      info.protocols.len == 0
      info.fullAddrs().get().len == 0
      record == PeerRecord(peerId: info.peerId, seqNo: record.seqNo, addresses: @[])
      info.signedPeerRecord.envelope.verify($multiCodec("libp2p-peer-record"))

  test "invalid private key returns an error":
    let key = PrivateKey(scheme: ECDSA)
    check PeerInfo.newSignedPeerInfo(key).isOfError(ErrPeerInfoInvalidPrivateKey)

  test "full addresses round trip and preserve relay routes":
    let key = PrivateKey.random()
    var info = PeerInfo.newSignedPeerInfo(key).get()
    let relay = PeerId.init(PrivateKey.random()).get()
    let direct = ma("/ip4/127.0.0.1/tcp/1234")
    let route = ma("/ip4/127.0.0.1/tcp/4321/p2p/" & $relay & "/p2p-circuit")
    info.addrs = @[direct, route]
    let full = info.fullAddrs().get()
    check full.len == 2
    for i, address in info.addrs:
      check:
        full[i] == toFullAddress(info.peerId, address).get()
        parseFullAddress(full[i]).get() == (info.peerId, address)
        parseFullAddress($full[i]).get() == (info.peerId, address)

    check:
      parseFullAddress(direct).isOfError(ErrPeerInfoMissingPeerId)
      parseFullAddress("not a multiaddress").isErr
