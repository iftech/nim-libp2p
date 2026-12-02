# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import std/sequtils
import pkg/[chronicles]
import ./results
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
  results

logScope:
  topics = "libp2p peer-info"

const
  ErrSigningPeerRecordFailed* = "Signing peer record update failed"
  ErrSignedPeerRecordSeqNoExhausted* = "Signed peer record sequence number exhausted"

const p2pMultiCodec = multiCodec("p2p")

type
  PeerInfoError* = object of LPError

  PeerInfoObserver* = proc(p: PeerInfo) {.gcsafe, raises: [].}
    ## A callback type for observing changes in a `PeerInfo`'s resolved addresses.
    ## `PeerInfo` object passed to the observer contains the updated state at the time of the callback.
    ##
    ## This observer is invoked in two scenarios:
    ## 1. Automatically after a call to `PeerInfo.publishAddresses`, which may change the
    ##    resolved `addrs` list.
    ## 2. Manually when `PeerInfo.notifyObservers` is called explicitly.

  PeerInfo* = ref object ## PeerInfo represents our local peer info
    peerId*: PeerId
    addrs*: seq[MultiAddress]
      ## Published addresses must already be resolved and dialable; their
      ## calculation belongs to AddressManager.
    addressRevision*: uint64
    hasAddressSnapshot: bool
    protocols*: seq[string]
    protoVersion*: string
    agentVersion*: string
    privateKey*: PrivateKey
    publicKey*: PublicKey
    signedPeerRecord*: SignedPeerRecord
    observers: seq[PeerInfoObserver]

func shortLog*(p: PeerInfo): auto =
  (
    peerId: $p.peerId,
    addrs: p.addrs.mapIt($it),
    protocols: p.protocols.mapIt($it),
    protoVersion: p.protoVersion,
    agentVersion: p.agentVersion,
  )

chronicles.formatIt(PeerInfo):
  shortLog(it)

proc addObserver*(p: PeerInfo, observer: PeerInfoObserver) =
  if observer.isNil:
    return
  p.observers.add(observer)

proc removeObserver*(p: PeerInfo, observer: PeerInfoObserver) =
  p.observers.keepItIf(it != observer)

proc notifyObservers*(p: PeerInfo) =
  for observer in p.observers:
    observer(p)

proc publishAddresses*(p: PeerInfo, resolution: AddressResolution): LPResult[bool] =
  ## Sign before replacing any state, so signing failure leaves a consistent snapshot.
  if resolution.stale or resolution.revision < p.addressRevision:
    return ok(false)

  let changed = p.addrs != resolution.addrs
  if not changed and p.hasAddressSnapshot:
    p.addressRevision = resolution.revision
    return ok(false)

  let signed = block:
    var record = PeerRecord.init(p.peerId, resolution.addrs)
    let previousSeqNo = p.signedPeerRecord.data.seqNo
    if record.seqNo <= previousSeqNo:
      if previousSeqNo == high(uint64):
        return err(ErrSignedPeerRecordSeqNoExhausted)
    record.seqNo = previousSeqNo + 1
    SignedPeerRecord.init(p.privateKey, record).valueOr:
      return err(error, ErrSigningPeerRecordFailed)

  p.addrs = resolution.addrs
  p.signedPeerRecord = signed
  p.addressRevision = resolution.revision
  p.hasAddressSnapshot = true

  if changed:
    p.notifyObservers()
  ok(changed)

proc addrs*(p: PeerInfo): seq[MultiAddress] =
  p.addrs

proc fullAddrs*(p: PeerInfo): MaResult[seq[MultiAddress]] =
  let peerIdPart = ?MultiAddress.init(p2pMultiCodec, p.peerId.data)
  var res = newSeqOfCap[MultiAddress](p.addrs.len)
  for address in p.addrs:
    res.add(?concat(address, peerIdPart))
  ok(res)

proc stripPeerId*(ma: MultiAddress): MultiAddress =
  ## Strip a terminal /p2p/<peer-id> suffix from a dial address.
  ## Keeps relay route components like /p2p/<relay>/p2p-circuit intact.
  let maLen = ma.len().valueOr:
    return ma

  if maLen < 2:
    return ma

  let lastPart = ma[^1].valueOr:
    return ma

  let protoCode = lastPart.protoCode().valueOr:
    return ma
  if protoCode != p2pMultiCodec:
    return ma

  let protoArg = lastPart.protoArgument().valueOr:
    return ma

  discard PeerId.init(protoArg).valueOr:
    return ma

  ma[0 .. ^2].valueOr:
    return ma

proc parseFullAddress*(ma: MultiAddress): MaResult[(PeerId, MultiAddress)] =
  let p2pPart = ?ma[^1]
  if ?p2pPart.protoCode != p2pMultiCodec:
    return err("missing p2p part from multiaddress")

  let peerId = ?PeerId.init(?p2pPart.protoArgument()).orErr("invalid peerid")

  ok((peerId, ?ma[0 .. ^2]))

proc parseFullAddress*(ma: string | seq[byte]): MaResult[(PeerId, MultiAddress)] =
  parseFullAddress(?MultiAddress.init(ma))

proc toFullAddress*(peerId: PeerId, ma: MultiAddress): MaResult[MultiAddress] =
  let peerIdPart = ?MultiAddress.init(p2pMultiCodec, peerId.data)
  concat(ma, peerIdPart)

proc tryNew*(
    p: typedesc[PeerInfo],
    key: PrivateKey,
    addrs: openArray[MultiAddress] = [],
    protocols: openArray[string] = [],
    protoVersion: string = "",
    agentVersion: string = "",
): LPResult[PeerInfo] =
  let pubkey = key.getPublicKey().valueOr:
    return err(error, "PeerInfo.tryNew called with invalid private key")
  let peerId = PeerId.init(pubkey).valueOr:
    return err(error, "PeerInfo.tryNew failed to derive peer id from public key")
  # publishAddresses signs a new record when resolved addresses arrive.
  let signed = SignedPeerRecord.init(key, PeerRecord.init(peerId, @addrs)).valueOr:
    return err(error, "Signed peer record initialization failed")
  ok PeerInfo(
    peerId: peerId,
    publicKey: pubkey,
    privateKey: key,
    protoVersion: protoVersion,
    agentVersion: agentVersion,
    addrs: @addrs,
    signedPeerRecord: signed,
    protocols: @protocols,
  )

proc new*(
    p: typedesc[PeerInfo],
    key: PrivateKey,
    addrs: openArray[MultiAddress] = [],
    protocols: openArray[string] = [],
    protoVersion: string = "",
    agentVersion: string = "",
): PeerInfo {.raises: [LPError].} =
  PeerInfo.tryNew(key, addrs, protocols, protoVersion, agentVersion).valueOrRaise(
    PeerInfoError
  )
