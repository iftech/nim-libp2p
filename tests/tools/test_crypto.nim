# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import ../../libp2p/[peerid, crypto/crypto]
import ./[unittest, crypto]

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
  test "random generates one RSA key per 100 calls when supported":
    const inexpensiveSchemes = SupportedSchemes - {PKScheme.RSA}
    when inexpensiveSchemes.card == 0:
      expect AssertionDefect:
        discard PrivateKey.random()
    else:
      var
        counts: array[PKScheme, int]
        previousKey = PrivateKey.random()
      inc counts[previousKey.scheme]
      for i in 1 ..< 100:
        let key = PrivateKey.random()
        check key.getPublicKey().get() != previousKey.getPublicKey().get()
        inc counts[key.scheme]
        previousKey = key
      when supported(PKScheme.RSA):
        check counts[PKScheme.RSA] == 1
      else:
        check counts[PKScheme.RSA] == 0
      for scheme in inexpensiveSchemes:
        check counts[scheme] > 0

  test "random generates keys with the requested scheme":
    when supported(PKScheme.Ed25519):
      check PrivateKey.random(PKScheme.Ed25519).scheme == PKScheme.Ed25519
    when supported(PKScheme.ECDSA):
      check PrivateKey.random(PKScheme.ECDSA).scheme == PKScheme.ECDSA
    when supported(PKScheme.Secp256k1):
      check PrivateKey.random(PKScheme.Secp256k1).scheme == PKScheme.Secp256k1
