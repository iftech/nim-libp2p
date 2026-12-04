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
  test "random cycles through supported inexpensive schemes":
    const expectedSchemes = SupportedSchemes - {PKScheme.RSA}
    when expectedSchemes.card == 0:
      expect AssertionDefect:
        discard PrivateKey.random()
    else:
      var schemes: set[PKScheme]
      var previousKey = PrivateKey.random()
      let firstScheme = previousKey.scheme
      schemes.incl(firstScheme)
      for i in 1 ..< expectedSchemes.card:
        let key = PrivateKey.random()
        check key.scheme notin schemes
        check key.getPublicKey().get() != previousKey.getPublicKey().get()
        schemes.incl(key.scheme)
        previousKey = key
      check schemes == expectedSchemes
      check PrivateKey.random().scheme == firstScheme

  test "random generates keys with the requested scheme":
    when supported(PKScheme.Ed25519):
      check PrivateKey.random(PKScheme.Ed25519).scheme == PKScheme.Ed25519
    when supported(PKScheme.ECDSA):
      check PrivateKey.random(PKScheme.ECDSA).scheme == PKScheme.ECDSA
    when supported(PKScheme.Secp256k1):
      check PrivateKey.random(PKScheme.Secp256k1).scheme == PKScheme.Secp256k1
