# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
{.used.}

# Proof for finding 20261209T015655-6d35b5/2.
# Spec, message Ticket field 5:
#   "Ed25519 signature over (TICKET_DOMAIN || SHA256(ad) || t_init || t_mod || t_wait_for)"
# The code signs tickets with whatever scheme the registrar identity key has,
# so a secp256k1 registrar issues tickets whose signature is not Ed25519.

import chronos, results
import ../../../libp2p/[crypto/crypto, crypto/ed25519/ed25519, protocols/kademlia/protobuf]
import ../../tools/[crypto, unittest]
import ./utils

suite "20261209T015655-6d35b5/2 ticket signature scheme":
  test "ticket signed by a secp256k1 registrar key is an Ed25519 signature":
    let key = PrivateKey.random(PKScheme.Secp256k1)
    var t = makeTicket()
    let signed = t.sign(key)
    # Either the ticket code refuses a non-Ed25519 key, or what it emits in
    # field 5 is a 64-byte Ed25519 signature.
    if signed.isOk():
      check t.signature.get().len == EdSignatureSize
    else:
      check signed.isErr()
