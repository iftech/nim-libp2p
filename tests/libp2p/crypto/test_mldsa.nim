# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import nimcrypto/utils
import stew/byteutils
import ../../../libp2p/crypto/[crypto, mldsa]
import ../../../libp2p/peerid
import ../../tools/[unittest, crypto]
import ./mldsa_vectors

const
  Variants = [MlDsa44, MlDsa65, MlDsa87]
  SpkiPrefixes = [MlDsaSpkiPrefix44, MlDsaSpkiPrefix65, MlDsaSpkiPrefix87]
  SpkiLengths = [1334, 1974, 2614]
  SignatureLengths = [2420, 3309, 4627]
  Pkcs8Seeds = [MlDsaPkcs8Seed44, MlDsaPkcs8Seed65, MlDsaPkcs8Seed87]
  Ed25519Spki =
    "302a300506032b6570032100" &
    "0000000000000000000000000000000000000000000000000000000000000000"

proc referenceSeed(): array[MlDsaSeedLen, byte] =
  var seed: array[MlDsaSeedLen, byte]
  for i in 0 ..< MlDsaSeedLen:
    seed[i] = byte(i)
  seed

proc withNullParameters(spki: seq[byte]): seq[byte] =
  ## `30 0d 06 09 <oid> 05 00` in place of `30 0b 06 09 <oid>`, with the outer
  ## length raised by two so the structure stays well formed.
  let outer = spki.len - 4 + 2
  @[0x30'u8, 0x82, byte(outer shr 8), byte(outer and 0xff), 0x30, 0x0d] & spki[6 ..< 17] &
    @[0x05'u8, 0x00] & spki[17 .. ^1]

suite "ML-DSA keys":
  for i, variant in Variants:
    let
      seed = referenceSeed()
      seckey = MlDsaPrivateKey.fromSeed(seed, variant).expect("a key from a seed")
      pubkey = seckey.getPublicKey().expect("a public key")
      spki = pubkey.getBytes()

    test $variant & ": public key is the RFC 9881 SubjectPublicKeyInfo":
      check:
        spki.len == SpkiLengths[i]
        toHex(spki.toOpenArray(0, 21), true) == SpkiPrefixes[i]
        pubkey.variant == variant

    test $variant & ": private key is the seed-only OneAsymmetricKey Go writes":
      let pkcs8 = seckey.getBytes().expect("an encoded private key")
      check toHex(pkcs8, true) == Pkcs8Seeds[i]

    test $variant & ": public key round trips":
      let decoded = MlDsaPublicKey.init(spki).expect("a decoded public key")
      check:
        decoded == pubkey
        decoded.variant == variant
        decoded.getBytes() == spki

    test $variant & ": private key round trips":
      let decoded =
        MlDsaPrivateKey.init(fromHex(Pkcs8Seeds[i])).expect("a decoded private key")
      check:
        decoded == seckey
        decoded.variant == variant
        decoded.getPublicKey().expect("a public key") == pubkey

    test $variant & ": signs and verifies":
      let
        message = "noise-libp2p-static-key:".toBytes()
        signature = seckey.sign(message).expect("a signature")
      check:
        signature.len == SignatureLengths[i]
        pubkey.verify(message, signature)
        not pubkey.verify("another message".toBytes(), signature)

    test $variant & ": rejects a damaged or wrong-length signature":
      let message = "message".toBytes()
      var signature = seckey.sign(message).expect("a signature")
      signature[10] = signature[10] xor 0x01
      check:
        not pubkey.verify(message, signature)
        not pubkey.verify(message, signature[0 ..< signature.len - 1])
        not pubkey.verify(message, signature & @[0'u8])
        not pubkey.verify(message, newSeq[byte]())

    test $variant & ": rejects a public key that is not the canonical encoding":
      check:
        MlDsaPublicKey.init(spki & @[0'u8]).isErr
        MlDsaPublicKey.init(spki[0 ..< spki.len - 1]).isErr
        MlDsaPublicKey.init(withNullParameters(spki)).isErr
        MlDsaPublicKey.init(newSeq[byte]()).isErr

    test $variant & ": rejects a private key that is not the seed-only encoding":
      let pkcs8 = fromHex(Pkcs8Seeds[i])
      check:
        MlDsaPrivateKey.init(pkcs8 & @[0'u8]).isErr
        MlDsaPrivateKey.init(pkcs8[0 ..< pkcs8.len - 1]).isErr
        MlDsaPrivateKey.init(newSeq[byte]()).isErr

  test "rejects an Ed25519 SubjectPublicKeyInfo":
    check MlDsaPublicKey.init(fromHex(Ed25519Spki)).isErr

  test "rejects a seed of the wrong length":
    check MlDsaPrivateKey.fromSeed(newSeq[byte](31), MlDsa65).isErr

  test "random keys differ and default to ML-DSA-65":
    let
      a = MlDsaPrivateKey.random(rng()).expect("a random key")
      b = MlDsaPrivateKey.random(rng()).expect("a random key")
    check:
      a.variant == MlDsa65
      a != b

  test "verifies a signature made by the Go standard library":
    let pubkey = MlDsaPrivateKey
      .fromSeed(referenceSeed(), MlDsa65)
      .expect("a key")
      .getPublicKey()
      .expect("a public key")
    check pubkey.verify(
      MlDsaGoMessage.toBytes(), fromHex(stripSpaces(MlDsaGoSignature65))
    )

when supported(PKScheme.MLDSA):
  suite "ML-DSA libp2p identity keys":
    const PeerIdMultihashes =
      [MlDsaPeerIdMultihash44, MlDsaPeerIdMultihash65, MlDsaPeerIdMultihash87]

    for i, variant in Variants:
      let
        mldsaKey = MlDsaPrivateKey.fromSeed(referenceSeed(), variant).expect("a key")
        seckey = PrivateKey.init(mldsaKey)
        pubkey = seckey.getPublicKey().expect("a public key")

      test $variant & ": key pair reports the MLDSA scheme on both halves":
        check:
          seckey.scheme == PKScheme.MLDSA
          pubkey.scheme == PKScheme.MLDSA

      test $variant & ": public key protobuf uses the PKIX key type":
        let encoded = pubkey.getBytes().expect("an encoded public key")
        check:
          encoded.len == SpkiLengths[i] + 5
          encoded[0 .. 2] == @[0x08'u8, 0x40, 0x12]
          PublicKey.init(encoded).expect("a decoded public key") == pubkey

      test $variant & ": private key protobuf uses the PKCS8 key type":
        let encoded = seckey.getBytes().expect("an encoded private key")
        check:
          toHex(encoded, true) == "08411236" & Pkcs8Seeds[i]
          PrivateKey.init(encoded).expect("a decoded private key") == seckey

      test $variant & ": peer id matches the Go standard library":
        let peerId = PeerId.init(pubkey).expect("a peer id")
        check:
          toHex(peerId.getBytes(), true) == PeerIdMultihashes[i]
          PeerId.init(seckey).expect("a peer id") == peerId

      test $variant & ": signs and verifies through the generic key API":
        let
          message = "message".toBytes()
          signature = seckey.sign(message).expect("a signature")
        check:
          signature.getBytes().len == SignatureLengths[i]
          signature.verify(message, pubkey)
          not signature.verify("another".toBytes(), pubkey)

    test "the wire key types do not cross between public and private keys":
      let
        seckey = PrivateKey.init(
          MlDsaPrivateKey.fromSeed(referenceSeed(), MlDsa65).expect("a key")
        )
        pubkey = seckey.getPublicKey().expect("a public key")
      var asPrivate = pubkey.getBytes().expect("an encoded public key")
      var asPublic = seckey.getBytes().expect("an encoded private key")
      asPrivate[1] = 0x41 # a SubjectPublicKeyInfo labelled PKCS8
      asPublic[1] = 0x40 # a OneAsymmetricKey labelled PKIX
      check:
        PrivateKey.init(pubkey.getBytes().expect("bytes")).isErr # PKIX as a private key
        PublicKey.init(seckey.getBytes().expect("bytes")).isErr # PKCS8 as a public key
        PrivateKey.init(asPrivate).isErr
        PublicKey.init(asPublic).isErr

    test "random generates an ML-DSA-65 identity":
      let pair = KeyPair.random(PKScheme.MLDSA, rng()).expect("a key pair")
      check:
        pair.seckey.scheme == PKScheme.MLDSA
        pair.seckey.getPublicKey().expect("a public key") == pair.pubkey
        pair.pubkey.getRawBytes().expect("bytes").len == 1974

    test "toRawBytes returns the size needed and writes only when it fits":
      let pair = KeyPair.random(PKScheme.MLDSA, rng()).expect("a key pair")

      template checkToRawBytes(key: PrivateKey | PublicKey) =
        let raw = key.getRawBytes().expect("raw bytes")
        var
          fits = newSeq[byte](raw.len)
          short = newSeq[byte](raw.len - 1)
        check:
          key.toRawBytes(fits).expect("size") == raw.len
          fits == raw
          key.toRawBytes(short).expect("size") == raw.len
          short == newSeq[byte](raw.len - 1)

      checkToRawBytes(pair.seckey)
      checkToRawBytes(pair.pubkey)

    test "an uninitialized public key has no encoding":
      let pubkey = PublicKey.init(MlDsaPublicKey())
      var buffer = newSeq[byte](16)
      check:
        pubkey.getRawBytes().isErr
        pubkey.toRawBytes(buffer).isErr
        pubkey.getBytes().isErr
        PeerId.init(pubkey).isErr

    test "existing key types keep their wire encoding":
      let ed = PrivateKey.random(PKScheme.Ed25519, rng()).expect("a key")
      check:
        ed.getBytes().expect("bytes")[0 .. 1] == @[0x08'u8, 0x01]
        ed.getPublicKey().expect("a key").getBytes().expect("bytes")[0 .. 1] ==
          @[0x08'u8, 0x01]
