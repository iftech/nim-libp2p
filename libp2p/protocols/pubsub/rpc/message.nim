# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import chronicles, metrics, stew/[byteutils, endians2]
import
  ./messages,
  ./protobuf,
  ../../../peerid,
  ../../../peerinfo,
  ../../../crypto/crypto,
  ../../../protocols/pubsub/errors

export errors, messages

logScope:
  topics = "libp2p pubsub"

const PubSubPrefix = toBytes("libp2p-pubsub:")

declareCounter(
  libp2p_pubsub_sig_verify_success, "pubsub successfully validated messages"
)
declareCounter(libp2p_pubsub_sig_verify_failure, "pubsub failed validated messages")

func defaultMsgIdProvider*(m: Message): Result[MessageId, ValidationResult] =
  if m.seqno.len > 0 and m.fromPeer.data.len > 0:
    let mid = byteutils.toHex(m.seqno) & $m.fromPeer
    ok mid.toBytes()
  else:
    err ValidationResult.Reject

proc sign*(msg: Message, privateKey: PrivateKey): CryptoResult[seq[byte]] =
  ok((?privateKey.sign(PubSubPrefix & msg.encode(false))).getBytes())

proc extractPublicKey(m: Message): Opt[PublicKey] =
  var pubkey: PublicKey
  if m.fromPeer.extractPublicKey(pubkey):
    discard
  elif not (m.key.len > 0 and pubkey.init(m.key)):
    return Opt.none(PublicKey)

  let derivedPeerId = PeerId.init(pubkey).valueOr:
    trace "could not derive peerId from message public key"
    return Opt.none(PublicKey)

  if derivedPeerId != m.fromPeer:
    trace "peerId derived from message public key is not the same as msg.fromPeer",
      derivedPeerId = derivedPeerId, fromPeer = m.fromPeer
    return Opt.none(PublicKey)
  Opt.some(pubkey)

proc verify*(m: Message): bool =
  var verified = false
  if m.signature.len > 0:
    var msg = m
    msg.signature = @[]
    msg.key = @[]

    var remote: Signature
    let key = m.extractPublicKey().valueOr:
      trace "could not extract public key", msg = m
      return false

    if remote.init(m.signature):
      trace "verifying signature", remoteSignature = remote
      verified = remote.verify(PubSubPrefix & msg.encode(false), key)

  if verified:
    libp2p_pubsub_sig_verify_success.inc()
  else:
    libp2p_pubsub_sig_verify_failure.inc()
  verified

proc init*(
    T: type Message,
    peer: Opt[PeerInfo],
    data: sink seq[byte],
    topic: string,
    seqno: Opt[uint64],
    sign: bool = true,
): Message {.gcsafe, raises: [].} =
  if sign and peer.isNone():
    doAssert(false, "Cannot sign message without peer info")

  var msg = Message(data: move(data), topic: topic)

  # order matters, we want to include seqno in the signature
  seqno.ifValue(seqn):
    msg.seqno = @(seqn.toBytesBE())

  peer.ifValue(peer):
    msg.fromPeer = peer.peerId
    if sign:
      msg.signature = sign(msg, peer.privateKey).expect("Couldn't sign message!")
      msg.key = peer.privateKey.getPublicKey()
        .expect("Invalid private key!")
        .getBytes().valueOr:
          @[]

  msg

proc init*(
    T: type Message,
    peerId: PeerId,
    data: sink seq[byte],
    topic: string,
    seqno: Opt[uint64],
): Message {.gcsafe, raises: [].} =
  var msg = Message(fromPeer: peerId, data: move(data), topic: topic)

  seqno.ifValue(seqn):
    msg.seqno = @(seqn.toBytesBE())
  msg
