# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import std/sequtils
import ./[peerinfo, peerid, results]
import ./crypto/crypto
import ./routing_record

export peerinfo

const LocalPeerInfoMissingSnapshotCause = "missing peer info snapshot"

type
  PeerInfoChangeKind* {.pure.} = enum
    AddressesChanged
    ProtocolsChanged
    MetadataChanged

  PeerInfoObserver* = proc(p: PeerInfo, kind: PeerInfoChangeKind) {.gcsafe, raises: [].}
    ## Receives an independent snapshot and the category of the committed change.

  LocalPeerInfo* = ref object
    ## Owns the signing key and publishes the local peer snapshot.
    snapshot: PeerInfo
    key: PrivateKey
    addressRevision: uint64
    observers: seq[PeerInfoObserver]

proc new*(
    p: typedesc[LocalPeerInfo], key: PrivateKey, snapshot: PeerInfo
): LPResult[LocalPeerInfo] =
  if snapshot.isNil:
    return err(LocalPeerInfoMissingSnapshotCause)

  ok(LocalPeerInfo(key: ?key.copy(), snapshot: ?snapshot.copy()))

proc addressRevision*(p: LocalPeerInfo): uint64 =
  p.addressRevision

proc current*(p: LocalPeerInfo): PeerInfo =
  # Construction checks that the snapshot can be copied; later records are signed locally.
  p.snapshot.copy().expect("failed to copy peer info")

proc peerId*(p: LocalPeerInfo): PeerId =
  p.snapshot.peerId

proc peerAddrs*(p: LocalPeerInfo): seq[MultiAddress] =
  p.snapshot.addrs

proc publicKey*(p: LocalPeerInfo): PublicKey =
  # Construction checks that the snapshot's public key can be copied.
  p.snapshot.publicKey.copy().expect("failed to copy public key")

proc privateKey*(p: LocalPeerInfo): PrivateKey =
  # Construction checks that the private key can be copied.
  p.key.copy().expect("failed to copy private key")

proc emit(p: LocalPeerInfo, kind: PeerInfoChangeKind) =
  let observers = p.observers
  for observer in observers:
    observer(p.current(), kind)

proc addObserver*(p: LocalPeerInfo, observer: PeerInfoObserver) =
  if not observer.isNil:
    p.observers.add(observer)

proc removeObserver*(p: LocalPeerInfo, observer: PeerInfoObserver) =
  p.observers.keepItIf(it != observer)

proc setProtocols*(p: LocalPeerInfo, protocols: openArray[ProtoCodec]) =
  let unique = uniqueProtocols(protocols)
  if p.snapshot.protocols != unique:
    p.snapshot.protocols = unique
    p.emit(PeerInfoChangeKind.ProtocolsChanged)

proc addProtocols*(p: LocalPeerInfo, codecs: openArray[ProtoCodec]) =
  var protocols = p.snapshot.protocols
  protocols.add(codecs)
  p.setProtocols(protocols)

proc addProtocol*(p: LocalPeerInfo, codec: ProtoCodec) =
  p.addProtocols([codec])

proc removeProtocols*(p: LocalPeerInfo, codecs: openArray[ProtoCodec]) =
  var protocols = p.snapshot.protocols
  protocols.keepItIf(it notin codecs)
  p.setProtocols(protocols)

proc removeProtocol*(p: LocalPeerInfo, codec: ProtoCodec) =
  p.removeProtocols([codec])

proc setMetadata*(p: LocalPeerInfo, protoVersion, agentVersion: string) =
  if p.snapshot.protoVersion != protoVersion or p.snapshot.agentVersion != agentVersion:
    p.snapshot.protoVersion = protoVersion
    p.snapshot.agentVersion = agentVersion
    p.emit(PeerInfoChangeKind.MetadataChanged)

proc publishAddresses*(
    p: LocalPeerInfo, resolution: AddressResolution
): LPResult[bool] =
  if resolution.stale or resolution.revision < p.addressRevision:
    return ok(false)

  let changed = p.snapshot.addrs != resolution.addrs
  if not changed:
    p.addressRevision = resolution.revision
    return ok(false)

  let addresses = resolution.addrs
  let signed = ?signPeerRecord(
    p.key, p.snapshot.peerId, addresses, p.snapshot.signedPeerRecord.data.seqNo
  )

  p.snapshot.addrs = addresses
  p.snapshot.signedPeerRecord = signed
  p.addressRevision = resolution.revision
  if changed:
    p.emit(PeerInfoChangeKind.AddressesChanged)
  ok(changed)

when defined(libp2p_testing):
  proc setTestKey*(p: LocalPeerInfo, key: PrivateKey) =
    p.key = key

  proc setTestSignedPeerRecord*(p: LocalPeerInfo, record: SignedPeerRecord) =
    p.snapshot.signedPeerRecord = record
