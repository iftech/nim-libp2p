# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
{.used.}

# Proof for finding 20261209T015655-6d35b5/1.
# Spec: message Ticket { uint32 t_wait_for = 4; bytes signature = 5; }
#   signature over (TICKET_DOMAIN || SHA256(ad) || t_init || t_mod || t_wait_for)
# The code stores t_wait_for as an int64 Duration (pint64 on the wire) but
# signs only its low 32 bits, so the signature does not bind the field value.

import chronos, results
import protobuf_serialization
import ../../../libp2p/[crypto/crypto, protocols/kademlia/protobuf]
import ../../tools/[crypto, unittest]
import ./utils

suite "20261209T015655-6d35b5/1 ticket signature binds t_wait_for":
  test "t_wait_for altered by 2^32 seconds must not verify":
    let key = PrivateKey.random(PKScheme.Ed25519)
    var t = makeTicket()
    t.tWaitFor = 300.secs
    check t.sign(key).isOk()

    var forged = t
    forged.tWaitFor = (300'i64 + (1'i64 shl 32)).secs
    # A different t_wait_for value must change the signed bytes and fail
    # verification against the registrar's key.
    check forged.toBytes() != t.toBytes()
    check not forged.verify(key.getPublicKey().get())

  test "wire-decoded ticket with t_wait_for beyond uint32 must not verify":
    let key = PrivateKey.random(PKScheme.Ed25519)
    var t = makeTicket()
    t.tWaitFor = 300.secs
    check t.sign(key).isOk()

    var forged = t
    forged.tWaitFor = (300'i64 + (1'i64 shl 32)).secs
    let decoded = Protobuf.decode(Protobuf.encode(forged), Ticket)
    # The field is uint32 in the spec; a value of 2^32 + 300 is not a valid
    # t_wait_for, yet the decoded ticket carries it and its signature checks.
    check decoded.tWaitFor.get().seconds == 300'i64 + (1'i64 shl 32)
    check not decoded.verify(key.getPublicKey().get())
