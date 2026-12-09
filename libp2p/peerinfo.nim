# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import pkg/[chronicles]
import ./results
import ./protocodec
import
  address_types,
  peerid,
  multiaddress,
  multicodec,
  crypto/crypto,
  routing_record,
  peeraddrpolicy,
  errors,
  utils/shortlog

export
  address_types, peerid, multiaddress, crypto, routing_record, peeraddrpolicy, errors,
  results, protocodec

const
  p2pMultiCodec = multiCodec("p2p")
  ErrPeerInfoMissingPeerId* = "missing p2p part from multiaddress"
  ErrPeerInfoInvalidPeerId* = "invalid peerid"
  ErrPeerInfoInvalidPrivateKey* = "Invalid private key: could not derive public key"
  ErrPeerInfoPeerIdDerivationFailed* = "Failed to derive peer ID from key"
  ErrPeerInfoSignedRecordInitFailed* = "Failed to create signed peer record"
  ErrSigningPeerRecordFailed* = "Signing peer record failed"
  ErrSignedPeerRecordSeqNoExhausted* = "Signed peer record sequence number exhausted"

type PeerInfo* = ref object ## A public peer snapshot.
  peerId*: PeerId
  addrs*: seq[MultiAddress]
  protocols*: seq[ProtoCodec]
  protoVersion*: string
  agentVersion*: string
  publicKey*: PublicKey
  signedPeerRecord*: SignedPeerRecord

proc copy*(p: PeerInfo): LPResult[PeerInfo] =
  if p.isNil:
    return ok(PeerInfo(nil))
  # Value assignment copies strings, sequences, and nested value objects.
  var snapshot = PeerInfo(
    peerId: p.peerId,
    addrs: p.addrs,
    protocols: p.protocols,
    protoVersion: p.protoVersion,
    agentVersion: p.agentVersion,
    signedPeerRecord: p.signedPeerRecord,
    publicKey: ?p.publicKey.copy(),
  )
  if p.signedPeerRecord.envelope.signature.data.len > 0:
    snapshot.signedPeerRecord.envelope.publicKey =
      ?p.signedPeerRecord.envelope.publicKey.copy()
  ok(snapshot)

proc uniqueProtocols*(protocols: openArray[ProtoCodec]): seq[ProtoCodec] =
  ## Preserve the first occurrence of each protocol.
  var unique: seq[ProtoCodec]
  for codec in protocols:
    if codec notin unique:
      unique.add(codec)
  unique

func shortLog*(p: PeerInfo): auto =
  (
    peerId: $p.peerId,
    addrs: p.addrs,
    protocols: p.protocols,
    protoVersion: p.protoVersion,
    agentVersion: p.agentVersion,
  )

chronicles.formatIt(PeerInfo):
  shortLog(it)

proc addrs*(p: PeerInfo): seq[MultiAddress] =
  p.addrs

proc fullAddrs*(p: PeerInfo): MaResult[seq[MultiAddress]] =
  let peerIdPart = ?MultiAddress.init(p2pMultiCodec, p.peerId.data)
  var res = newSeqOfCap[MultiAddress](p.addrs.len)
  for address in p.addrs:
    res.add(?concat(address, peerIdPart))
  ok(res)

proc parseFullAddress*(ma: MultiAddress): MaResult[(PeerId, MultiAddress)] =
  let p2pPart = ?ma[^1]
  if ?p2pPart.protoCode != p2pMultiCodec:
    return err(ErrPeerInfoMissingPeerId)

  let peerId = ?PeerId.init(?p2pPart.protoArgument()).orErr(ErrPeerInfoInvalidPeerId)

  ok((peerId, ?ma[0 .. ^2]))

proc parseFullAddress*(ma: string | seq[byte]): MaResult[(PeerId, MultiAddress)] =
  parseFullAddress(?MultiAddress.init(ma))

proc toFullAddress*(peerId: PeerId, ma: MultiAddress): MaResult[MultiAddress] =
  let peerIdPart = ?MultiAddress.init(p2pMultiCodec, peerId.data)
  concat(ma, peerIdPart)

proc signPeerRecord*(
    key: PrivateKey,
    peerId: PeerId,
    addresses: openArray[MultiAddress],
    previousSeqNo: uint64 = 0,
): LPResult[SignedPeerRecord] =
  ## Sign a record with a sequence number greater than the previous one.
  var record = PeerRecord.init(peerId, @addresses)
  if record.peerId.len == 0:
    return err(ErrPeerInfoInvalidPeerId)
  ?record.addresses.checkAddresses()
  if record.seqNo <= previousSeqNo:
    if previousSeqNo == high(uint64):
      return err(ErrSignedPeerRecordSeqNoExhausted)
    record.seqNo = previousSeqNo + 1
  let signed = SignedPeerRecord.init(key, record).valueOr:
    return err(error, ErrSigningPeerRecordFailed)
  signed.checkValid().isOkOr:
    return err(error, ErrSigningPeerRecordFailed)
  ok(signed)

proc newSignedPeerInfo*(
    p: typedesc[PeerInfo],
    key: PrivateKey,
    addrs: openArray[MultiAddress] = [],
    protocols: openArray[ProtoCodec] = [],
    protoVersion: string = "",
    agentVersion: string = "",
): LPResult[PeerInfo] =
  let pubkey = key.getPublicKey().valueOr:
    return err(error, ErrPeerInfoInvalidPrivateKey)
  let peerId = PeerId.init(pubkey).valueOr:
    return err(error, ErrPeerInfoPeerIdDerivationFailed)
  let addresses = @addrs
  let signed = signPeerRecord(key, peerId, addresses).valueOr:
    return err(error, ErrPeerInfoSignedRecordInitFailed)
  ok(
    PeerInfo(
      peerId: peerId,
      publicKey: pubkey,
      addrs: addresses,
      protocols: uniqueProtocols(protocols),
      protoVersion: protoVersion,
      agentVersion: agentVersion,
      signedPeerRecord: signed,
    )
  )

proc tryNew*(
    p: typedesc[PeerInfo],
    key: PrivateKey,
    addrs: openArray[MultiAddress] = [],
    protocols: openArray[ProtoCodec] = [],
    protoVersion = "",
    agentVersion = "",
): LPResult[PeerInfo] {.deprecated: "use newSignedPeerInfo".} =
  p.newSignedPeerInfo(key, addrs, protocols, protoVersion, agentVersion)

proc new*(
    p: typedesc[PeerInfo],
    peerId: PeerId,
    publicKey: PublicKey,
    addrs: openArray[MultiAddress] = [],
    protocols: openArray[ProtoCodec] = [],
    protoVersion = "",
    agentVersion = "",
): PeerInfo {.raises: [].} =
  PeerInfo(
    peerId: peerId,
    publicKey: publicKey,
    addrs: @addrs,
    protocols: uniqueProtocols(protocols),
    protoVersion: protoVersion,
    agentVersion: agentVersion,
  )

proc newUnsignedPeerInfo*(
    p: typedesc[PeerInfo], key: PrivateKey, addrs: openArray[MultiAddress] = []
): LPResult[PeerInfo] =
  ## Construct a peer snapshot without signing a peer record.
  let publicKey = key.getPublicKey().valueOr:
    return err(error, ErrPeerInfoInvalidPrivateKey)
  let peerId = PeerId.init(publicKey).valueOr:
    return err(error, ErrPeerInfoPeerIdDerivationFailed)
  ok(p.new(peerId, publicKey, addrs))

proc new*(
    p: typedesc[PeerInfo],
    key: PrivateKey,
    addrs: openArray[MultiAddress] = [],
    protocols: openArray[ProtoCodec] = [],
    protoVersion = "",
    agentVersion = "",
): PeerInfo {.raises: [LPError], deprecated: "use newSignedPeerInfo".} =
  p.newSignedPeerInfo(key, addrs, protocols, protoVersion, agentVersion).valueOrRaise(
    LPError
  )
