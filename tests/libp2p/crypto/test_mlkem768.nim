# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[compilesettings, importutils, json, os]
import json_serialization, stew/byteutils
import ../../../libp2p/crypto/mlkem768
import ../../../libp2p/utils/redact
import ../../tools/unittest

const jsonMarker = Json.encode(Redacted)

proc wycheproofDir(): string {.compileTime.} =
  ## The Wycheproof vectors that ship inside the `boringssl` package, found
  ## through the compiler's search paths so that the build fails, rather than
  ## the tests silently running nothing, if a future package drops them.
  for path in querySettingSeq(MultipleValueSetting.searchPaths):
    let dir = path / "boringssl" / "third_party" / "wycheproof_testvectors"
    if dirExists(dir):
      return dir
  raiseAssert "the boringssl package no longer ships third_party/wycheproof_testvectors"

const vectorDir = wycheproofDir()

proc mlkem768PrivateKeyFromSeedC(
  outPrivateKey: pointer, seed: ptr byte, seedLen: csize_t
): cint {.importc: "MLKEM768_private_key_from_seed", cdecl.}

privateAccess(MLKEM768KeyPair)

proc privateKeyFromSeed(seed: openArray[byte], keyPair: var MLKEM768KeyPair): bool =
  ## Derives the private half of `keyPair` from a FIPS 203 `d || z` seed.
  ## `publicKey` is left alone. Test-only: `mlkem768` itself has no
  ## deterministic key generation.
  seed.len > 0 and
    mlkem768PrivateKeyFromSeedC(
      addr keyPair.privateKey, unsafeAddr seed[0], seed.len.csize_t
    ) == 1

proc hexField(test: JsonNode, name: string): seq[byte] =
  hexToSeqByte(test[name].getStr())

proc vectors(fileName: string): tuple[tests: seq[JsonNode], declared: int] =
  let root = parseFile(vectorDir / fileName)
  check root["algorithm"].getStr() == "ML-KEM"
  var tests: seq[JsonNode]
  for group in root["testGroups"]:
    check group["parameterSet"].getStr() == "ML-KEM-768"
    for test in group["tests"]:
      tests.add(test)
  (tests: tests, declared: root["numberOfTests"].getInt())

suite "MLKEM768":
  test "encapsulate/decapsulate round-trip recovers the shared secret":
    var
      keyPair: MLKEM768KeyPair
      ciphertext: MLKEM768CiphertextBytes
      encapSecret, decapSecret: MLKEM768SharedSecret
    mlkem768.generateKeyPair(keyPair)

    check:
      mlkem768.encapsulate(keyPair.publicKey, ciphertext, encapSecret).isOk
      mlkem768.decapsulate(ciphertext, keyPair, decapSecret).isOk
      decapSecret == encapSecret
      encapSecret != default(MLKEM768SharedSecret)

  test "encapsulate rejects a malformed public key length and writes nothing":
    var
      ciphertext: MLKEM768CiphertextBytes
      secret: MLKEM768SharedSecret
    let tooShort: seq[byte] = newSeq[byte](10)

    check:
      mlkem768.encapsulate(tooShort, ciphertext, secret).isErr
      ciphertext == default(MLKEM768CiphertextBytes)
      secret == default(MLKEM768SharedSecret)

  test "decapsulate rejects a malformed ciphertext length and writes nothing":
    var
      keyPair: MLKEM768KeyPair
      secret: MLKEM768SharedSecret
    mlkem768.generateKeyPair(keyPair)
    let tooShort: seq[byte] = newSeq[byte](10)

    check:
      mlkem768.decapsulate(tooShort, keyPair, secret).isErr
      secret == default(MLKEM768SharedSecret)

  test "decapsulate with the wrong key does not crash and yields a different secret":
    # FIPS 203 implicit rejection: a well-formed ciphertext decapsulated with
    # an unrelated private key must not fail, and must not (except with
    # negligible probability) reproduce the original shared secret.
    var
      keyPairA, keyPairB: MLKEM768KeyPair
      ciphertext: MLKEM768CiphertextBytes
      secret, wrongSecret: MLKEM768SharedSecret
    mlkem768.generateKeyPair(keyPairA)
    mlkem768.generateKeyPair(keyPairB)

    check:
      mlkem768.encapsulate(keyPairA.publicKey, ciphertext, secret).isOk
      mlkem768.decapsulate(ciphertext, keyPairB, wrongSecret).isOk
      wrongSecret != secret

  test "two key pairs produce different public keys":
    var keyPairA, keyPairB: MLKEM768KeyPair
    mlkem768.generateKeyPair(keyPairA)
    mlkem768.generateKeyPair(keyPairB)

    check keyPairA.publicKey != keyPairB.publicKey

  test "key pair is redacted via `$`, Chronicles and Json.encode":
    var keyPair: MLKEM768KeyPair
    mlkem768.generateKeyPair(keyPair)

    check:
      $keyPair == Redacted
      Json.encode(keyPair) == jsonMarker
      chroniclesFormatItIMPL(keyPair) == Redacted

  test "shared secret is redacted via `$`, Chronicles and Json.encode":
    var
      keyPair: MLKEM768KeyPair
      ciphertext: MLKEM768CiphertextBytes
      secret: MLKEM768SharedSecret
    mlkem768.generateKeyPair(keyPair)

    check:
      mlkem768.encapsulate(keyPair.publicKey, ciphertext, secret).isOk
      $secret == Redacted
      Json.encode(secret) == jsonMarker
      chroniclesFormatItIMPL(secret) == Redacted

  test "a key pair embedded after a single byte keeps its alignment":
    # BoringSSL's key structs hold uint16 coefficients and need 2-byte
    # alignment. Nim must pad a key pair that follows a single byte to an
    # even offset, and the key pair must work from there.
    type Shifted = object
      pad: byte
      keyPair: MLKEM768KeyPair

    check:
      alignof(MLKEM768KeyPair) >= 2
      offsetOf(Shifted, keyPair) mod 2 == 0

    var
      shifted = Shifted(pad: 1)
      ciphertext: MLKEM768CiphertextBytes
      encapSecret, decapSecret: MLKEM768SharedSecret
    mlkem768.generateKeyPair(shifted.keyPair)

    check:
      mlkem768.encapsulate(shifted.keyPair.publicKey, ciphertext, encapSecret).isOk
      mlkem768.decapsulate(ciphertext, shifted.keyPair, decapSecret).isOk
      decapSecret == encapSecret

suite "MLKEM768 Wycheproof vectors":
  test "mlkem_768_test.json: decapsulation with the seed-derived key":
    # Each vector gives a key generation seed, the encapsulation key `ek`
    # that seed yields, a ciphertext `c` and the shared secret `K` it
    # decapsulates to. A valid vector must give exactly `K`. An invalid one
    # has a seed or a ciphertext of the wrong length and must be refused.
    #
    # `ek` is checked without a serializer on the Nim side: a secret
    # encapsulated to the vector's `ek` must decapsulate with the key
    # derived from the vector's seed, which holds only if the two match.
    let (tests, declared) = vectors("mlkem_768_test.json")
    var
      valid, invalid: int
      failed: seq[int]

    for test in tests:
      let
        tcId = test["tcId"].getInt()
        ciphertext = test.hexField("c")
      var
        keyPair: MLKEM768KeyPair
        secret: MLKEM768SharedSecret
      let
        haveKey = privateKeyFromSeed(test.hexField("seed"), keyPair)
        decapsulated =
          haveKey and mlkem768.decapsulate(ciphertext, keyPair, secret).isOk

      case test["result"].getStr()
      of "valid":
        inc valid
        var
          freshCiphertext: MLKEM768CiphertextBytes
          freshSecret, recovered: MLKEM768SharedSecret
        let matchesEk =
          mlkem768.encapsulate(test.hexField("ek"), freshCiphertext, freshSecret).isOk and
          mlkem768.decapsulate(freshCiphertext, keyPair, recovered).isOk and
          recovered == freshSecret
        if not (decapsulated and @(secret.bytes) == test.hexField("K") and matchesEk):
          failed.add(tcId)
      of "invalid":
        inc invalid
        if decapsulated:
          failed.add(tcId)
      else:
        failed.add(tcId)

    check:
      failed == newSeq[int]()
      tests.len == declared
      valid > 0
      invalid > 0

  test "mlkem_768_encaps_test.json: encapsulation key validation":
    # Encapsulation is randomized, and BoringSSL's fixed-entropy entry point
    # has C++ linkage, out of reach of this binding. So the expected `c` and
    # `K` of these vectors are not compared. What is checked is the part
    # `encapsulate` decides: every valid `ek` is accepted, and every invalid
    # one (wrong length, or coefficients not reduced modulo q, the FIPS 203
    # 7.2 modulus check) is refused.
    let (tests, declared) = vectors("mlkem_768_encaps_test.json")
    var
      valid, invalid: int
      failed: seq[int]

    for test in tests:
      var
        ciphertext: MLKEM768CiphertextBytes
        secret: MLKEM768SharedSecret
      let accepted = mlkem768.encapsulate(test.hexField("ek"), ciphertext, secret).isOk

      case test["result"].getStr()
      of "valid":
        inc valid
        if not accepted:
          failed.add(test["tcId"].getInt())
      of "invalid":
        inc invalid
        if accepted:
          failed.add(test["tcId"].getInt())
      else:
        failed.add(test["tcId"].getInt())

    check:
      failed == newSeq[int]()
      tests.len == declared
      valid > 0
      invalid > 0
