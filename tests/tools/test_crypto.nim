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
  test "random uses the default supported scheme and generates fresh keys":
    let
      first = PrivateKey.random()
      second = PrivateKey.random()

    when supported(PKScheme.Ed25519):
      check first.scheme == PKScheme.Ed25519
    elif supported(PKScheme.Secp256k1):
      check first.scheme == PKScheme.Secp256k1
    elif supported(PKScheme.RSA):
      check first.scheme == PKScheme.RSA
    elif supported(PKScheme.ECDSA):
      check first.scheme == PKScheme.ECDSA

    check first.getPublicKey().get() != second.getPublicKey().get()

  test "random generates keys with the requested scheme":
    when supported(PKScheme.Ed25519):
      check PrivateKey.random(PKScheme.Ed25519).scheme == PKScheme.Ed25519
    when supported(PKScheme.ECDSA):
      check PrivateKey.random(PKScheme.ECDSA).scheme == PKScheme.ECDSA
    when supported(PKScheme.Secp256k1):
      check PrivateKey.random(PKScheme.Secp256k1).scheme == PKScheme.Secp256k1
