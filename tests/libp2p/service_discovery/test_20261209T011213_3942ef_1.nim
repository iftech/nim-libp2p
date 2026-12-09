# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
{.used.}

# Proof for finding 20261209T011213-3942ef/1.
# Spec, `message Ticket`: `uint32 t_wait_for = 4;` and the signature is over
# (TICKET_DOMAIN || SHA256(ad) || t_init || t_mod || t_wait_for).
# The code decodes field 4 as an int64 Duration but signs only `.uint32` of it,
# so the signature does not bind the t_wait_for value the ticket carries.

import chronos, results
import protobuf_serialization
import ../../../libp2p/[crypto/crypto, protocols/kademlia/protobuf]
import ../../tools/[crypto, unittest]
import ./utils

const TwoPow32 = 4_294_967_296'i64

suite "20261209T011213-3942ef/1 - ticket signature binds t_wait_for":
  test "t_wait_for raised by 2^32 seconds must break the signature":
    let key = PrivateKey.random(PKScheme.Ed25519)
    var t = signedTicket(key) # tWaitFor = 3000 s
    t.tWaitFor = Opt.some((3000'i64 + TwoPow32).seconds)
    check not t.verify(key.getPublicKey().get())

  test "negative t_wait_for (outside uint32) must break the signature":
    let key = PrivateKey.random(PKScheme.Ed25519)
    var t = signedTicket(key)
    t.tWaitFor = Opt.some((3000'i64 - TwoPow32).seconds)
    check not t.verify(key.getPublicKey().get())

  test "a wire t_wait_for above uint32.high must not decode into a verifying ticket":
    let key = PrivateKey.random(PKScheme.Ed25519)
    var t = signedTicket(key)
    t.tWaitFor = Opt.some((3000'i64 + TwoPow32).seconds)
    let decoded = Protobuf.decode(Protobuf.encode(t), Ticket)
    check decoded.tWaitFor.get().seconds != 3000'i64
    check not decoded.verify(key.getPublicKey().get())
