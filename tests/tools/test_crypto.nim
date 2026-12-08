# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import ../../libp2p/[peerid, crypto/crypto]
import ./unittest
import ./crypto {.all.}

suite "PeerId testing tools":
  test "random returns a valid peer id":
    check PeerId.random().validate()

  test "random returns the requested number of valid peer ids":
    let peers = PeerId.random(3)
    check peers.len == 3
    for peer in peers:
      check peer.validate()

  test "random accepts an empty batch":
    check PeerId.random(0).len == 0

suite "PrivateKey testing tools":
  test "randomKeyScheme selects inexpensive schemes and occasionally RSA":
    const inexpensiveSchemes = SupportedSchemes - {PKScheme.RSA}
    when inexpensiveSchemes.card == 0:
      expect AssertionDefect:
        discard randomKeyScheme()
    else:
      let savedCount = randomPrivateKeyCount
      defer:
        randomPrivateKeyCount = savedCount

      randomPrivateKeyCount = 0
      var counts: array[PKScheme, int]
      for _ in 0 ..< inexpensiveSchemes.card:
        inc counts[randomKeyScheme()]

      when supported(PKScheme.RSA):
        randomPrivateKeyCount = 99
        inc counts[randomKeyScheme()]
        check randomPrivateKeyCount == 100 mod (100 * inexpensiveSchemes.card)

      for scheme in SupportedSchemes:
        check counts[scheme] == 1

  test "random generates a key with default scheme":
    let key = PrivateKey.random()
    check key.getPublicKey().isOk()

  test "random key pair has matching keys":
    let pair = KeyPair.random()
    check pair.seckey.getPublicKey().get() == pair.pubkey

  test "random key pair uses the requested scheme":
    for scheme in SupportedSchemes - {PKScheme.RSA}:
      let pair = KeyPair.random(scheme)
      check:
        pair.seckey.scheme == scheme
        pair.pubkey.scheme == scheme
        pair.seckey.getPublicKey().get() == pair.pubkey

  test "random generates keys with the requested scheme":
    when supported(PKScheme.Ed25519):
      check PrivateKey.random(PKScheme.Ed25519).scheme == PKScheme.Ed25519
    when supported(PKScheme.ECDSA):
      check PrivateKey.random(PKScheme.ECDSA).scheme == PKScheme.ECDSA
    when supported(PKScheme.Secp256k1):
      check PrivateKey.random(PKScheme.Secp256k1).scheme == PKScheme.Secp256k1
    when supported(PKScheme.RSA):
      check PrivateKey.random(PKScheme.RSA).scheme == PKScheme.RSA
