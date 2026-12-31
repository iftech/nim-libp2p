# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
{.used.}

import chronos, results
import protobuf_serialization
import stew/byteutils
import ../../../libp2p/[crypto/crypto, protocols/kademlia/protobuf]
import ../../tools/[crypto, unittest]
import ./utils

type WideWaitMsg {.proto3.} = object
  tWaitFor {.fieldNumber: 4, pint.}: int64

const Uint32Modulus = 1'i64 shl 32

suite "Ticket - sign and verify":
  test "signing bytes match the specified domain and SHA256 digest":
    let ticket = Ticket(
      advertisement: "abc".toBytes(), tInit: 1'i64, tMod: 2'i64, tWaitFor: 3.seconds
    )
    let expected =
      "logos-service-discovery-ticket-v1".toBytes() &
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".hexToSeqByte() &
      "0000000000000001000000000000000200000003".hexToSeqByte()
    check ticket.toBytes() == expected

  test "sign succeeds and verify passes with matching key":
    let key = PrivateKey.random()
    var t = makeTicket()
    check:
      t.sign(key).isOk()
      t.verify(key.getPublicKey().get())

  test "verify fails with a different key":
    let key = PrivateKey.random()
    let wrongKey = PrivateKey.random()
    let t = signedTicket(key)
    check not t.verify(wrongKey.getPublicKey().get())

  test "verify fails on empty signature (unsigned ticket)":
    let key = PrivateKey.random()
    let t = makeTicket() # never signed → signature = @[]
    check not t.verify(key.getPublicKey().get())

  test "verify fails with corrupted signature bytes":
    let key = PrivateKey.random()
    var t = signedTicket(key)
    var sig = t.signature.get()
    sig[0] = sig[0] xor 0xFF
    t.signature = Opt.some(sig)
    check not t.verify(key.getPublicKey().get())

suite "Ticket - tamper detection":
  # Mutating any covered field must break verification.

  test "tampered advertisement bytes":
    let key = PrivateKey.random()
    var t = signedTicket(key)
    var ad = t.advertisement.get()
    ad[0] = ad[0] xor 0xFF
    t.advertisement = Opt.some(ad)
    check not t.verify(key.getPublicKey().get())

  test "tampered tInit":
    let key = PrivateKey.random()
    var t = signedTicket(key)
    t.tInit = t.tInit.get() + 1
    check not t.verify(key.getPublicKey().get())

  test "tampered tMod":
    let key = PrivateKey.random()
    var t = signedTicket(key)
    t.tMod = t.tMod.get() + 1
    check not t.verify(key.getPublicKey().get())

  test "tampered tWaitFor":
    let key = PrivateKey.random()
    var t = signedTicket(key)
    t.tWaitFor = t.tWaitFor.get() + 1.secs
    check not t.verify(key.getPublicKey().get())

  test "tWaitFor widened past uint32 on the wire decodes to the signed wait":
    # uint32 per https://github.com/logos-co/logos-lips/blob/master/docs/anoncomms/raw/logos-service-discovery.md#base-message-structure
    let key = PrivateKey.random()
    let t = signedTicket(key)
    let wideWait = t.tWaitFor.get().seconds + Uint32Modulus

    check Protobuf.encode(Ticket(tWaitFor: 3.seconds)) == @[0x20'u8, 3] # field 4, varint

    # A repeated field overrides the earlier one, so this replaces tWaitFor.
    let wire = Protobuf.encode(t) & Protobuf.encode(WideWaitMsg(tWaitFor: wideWait))
    let decoded = Protobuf.decode(wire, Ticket)
    check:
      decoded.tWaitFor == t.tWaitFor
      decoded.verify(key.getPublicKey().get())

suite "Ticket - boundary values":
  test "tWaitFor outside uint32 seconds verifies after a round trip":
    let key = PrivateKey.random()
    for wait in [-1.seconds, InfiniteDuration]:
      checkpoint("wait " & $wait)
      var t = makeTicket()
      t.tWaitFor = wait
      check t.sign(key).isOk()

      let decoded = Protobuf.decode(Protobuf.encode(t), Ticket)
      check decoded.verify(key.getPublicKey().get())

  test "all-zero time fields sign and verify correctly":
    # tInit=0, tMod=0, tWaitFor=0 are valid; must not be treated as unsigned
    let key = PrivateKey.random()
    var t = Ticket(
      advertisement: @[0xAB'u8],
      tInit: 0'i64,
      tMod: 0'i64,
      tWaitFor: ZeroDuration,
      signature: Opt.none(seq[byte]),
    )
    check:
      t.sign(key).isOk()
      t.verify(key.getPublicKey().get())

  test "empty advertisement bytes sign and verify correctly":
    let key = PrivateKey.random()
    var t = Ticket(
      advertisement: @[],
      tInit: 1000'i64,
      tMod: 2000'i64,
      tWaitFor: 300.secs,
      signature: Opt.none(seq[byte]),
    )
    check:
      t.sign(key).isOk()
      t.verify(key.getPublicKey().get())

  test "re-signing overwrites previous signature":
    # Signing twice must not leave a ticket that verifies against the first key
    let key1 = PrivateKey.random()
    let key2 = PrivateKey.random()
    var t = makeTicket()
    check:
      t.sign(key1).isOk()
      t.sign(key2).isOk()
      not t.verify(key1.getPublicKey().get())
      t.verify(key2.getPublicKey().get())

suite "Ticket - timestamp encoding":
  test "Unix seconds use int64 varints and survive signing round-trip":
    let key = PrivateKey.random()
    var ticket = Ticket(tInit: 1_700_000_000'i64, tMod: 1_700_000_001'i64)
    check Protobuf.encode(ticket) ==
      @[0x10'u8, 0x80, 0xE2, 0xCF, 0xAA, 0x06, 0x18, 0x81, 0xE2, 0xCF, 0xAA, 0x06]
    check ticket.toBytes()[^20 .. ^1] ==
      @[0'u8, 0, 0, 0, 0x65, 0x53, 0xF1, 0, 0, 0, 0, 0, 0x65, 0x53, 0xF1, 1, 0, 0, 0, 0]
    check ticket.sign(key).isOk()
    let decoded = Protobuf.decode(Protobuf.encode(ticket), Ticket)
    check:
      decoded.tInit == ticket.tInit
      decoded.tMod == ticket.tMod
      decoded.verify(key.getPublicKey().get())

  test "absent timestamps remain distinct from explicit Unix epoch":
    let absent = Protobuf.decode(Protobuf.encode(Ticket()), Ticket)
    let epoch = Protobuf.decode(@[0x10'u8, 0, 0x18, 0], Ticket)
    check:
      absent.tInit.isNone()
      absent.tMod.isNone()
      epoch.tInit == 0'i64
      epoch.tMod == 0'i64
      Protobuf.encode(epoch) == @[0x10'u8, 0, 0x18, 0]
