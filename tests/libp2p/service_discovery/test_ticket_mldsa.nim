# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import ../../../libp2p/crypto/crypto

when supported(PKScheme.MLDSA):
  import chronos, results
  import ../../../libp2p/protocols/kademlia/protobuf
  import ../../tools/[unittest, crypto as cryptoTools]

  suite "Service discovery ticket signed with an ML-DSA identity":
    proc signedTicket(key: PrivateKey): Ticket =
      var ticket = Ticket(
        advertisement: Opt.some(@[1'u8, 2, 3]),
        tInit: Opt.some(1000.UnixTimestamp),
        tMod: Opt.some(1150.UnixTimestamp),
        tWaitFor: Opt.some(0.secs),
        signature: Opt.none(seq[byte]),
      )
      check ticket.sign(key).isOk()
      ticket

    test "verifies with the signer's key, and the signature is 3,309 bytes":
      let key = PrivateKey.random(PKScheme.MLDSA, rng()).expect("a key")
      let ticket = signedTicket(key)

      check:
        ticket.verify(key.getPublicKey().expect("a public key"))
        ticket.signature.get().len == 3309

    test "rejects a changed ticket":
      let key = PrivateKey.random(PKScheme.MLDSA, rng()).expect("a key")
      var ticket = signedTicket(key)
      ticket.tMod = Opt.some(1151.UnixTimestamp)

      check not ticket.verify(key.getPublicKey().expect("a public key"))

    test "rejects the key of another peer":
      let key = PrivateKey.random(PKScheme.MLDSA, rng()).expect("a key")
      let other = PrivateKey.random(PKScheme.MLDSA, rng()).expect("a key")

      check not signedTicket(key).verify(other.getPublicKey().expect("a public key"))
