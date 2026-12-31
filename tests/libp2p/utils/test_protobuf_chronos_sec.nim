# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos
import protobuf_serialization
import ../../../libp2p/utils/protobuf_chronos_sec
import ../../tools/[unittest]

type
  DurationMsg {.proto3.} = object
    dur {.fieldNumber: 1, ext.}: Duration

  DurationSeqMsg {.proto3.} = object
    durs {.fieldNumber: 1, ext.}: seq[Duration]

  IntMsg {.proto3.} = object
    v {.fieldNumber: 1, pint.}: int64

  IntSeqMsg {.proto3.} = object
    vs {.fieldNumber: 1, pint.}: seq[int64]

const
  Uint32Modulus = 1'i64 shl 32
  MaxWireSeconds = Uint32Modulus - 1

suite "protobuf_chronos_sec":
  test "Duration zero round-trips":
    let enc = Protobuf.encode(DurationMsg(dur: 0.seconds))
    let dec = Protobuf.decode(enc, DurationMsg)
    check dec.dur == 0.seconds

  test "Duration 1 second round-trips":
    let enc = Protobuf.encode(DurationMsg(dur: 1.seconds))
    let dec = Protobuf.decode(enc, DurationMsg)
    check dec.dur == 1.seconds

  test "Duration large value round-trips":
    let orig = 24.hours + 30.minutes + 15.seconds
    let enc = Protobuf.encode(DurationMsg(dur: orig))
    let dec = Protobuf.decode(enc, DurationMsg)
    check dec.dur == orig

  test "Duration underlying int64 preserved":
    let ns: int64 = 1_234_567_890
    let enc = Protobuf.encode(DurationMsg(dur: ns.seconds))
    let dec = Protobuf.decode(enc, DurationMsg)
    check dec.dur.seconds == ns

  test "distinct Duration values encode to distinct bytes":
    let enc1 = Protobuf.encode(DurationMsg(dur: 1.seconds))
    let enc2 = Protobuf.encode(DurationMsg(dur: 2.seconds))
    check enc1 != enc2

  test "seq[Duration] empty round-trips":
    let enc = Protobuf.encode(DurationSeqMsg(durs: @[]))
    let dec = Protobuf.decode(enc, DurationSeqMsg)
    check dec.durs.len == 0

  test "seq[Duration] single element round-trips":
    let enc = Protobuf.encode(DurationSeqMsg(durs: @[5.seconds]))
    let dec = Protobuf.decode(enc, DurationSeqMsg)
    check dec.durs == @[5.seconds]

  test "seq[Duration] multiple elements round-trips":
    let orig = @[1.seconds, 2.minutes, 3.hours]
    let enc = Protobuf.encode(DurationSeqMsg(durs: orig))
    let dec = Protobuf.decode(enc, DurationSeqMsg)
    check dec.durs == orig

  test "seq[Duration] large values round-trip":
    let ns1: int64 = 1_234_567_890
    let ns2: int64 = 4_123_456_789
    let orig = @[ns1.seconds, ns2.seconds]
    let enc = Protobuf.encode(DurationSeqMsg(durs: orig))
    let dec = Protobuf.decode(enc, DurationSeqMsg)
    check dec.durs[0].seconds == ns1
    check dec.durs[1].seconds == ns2

  test "seq[Duration] order preserved":
    let orig = @[3.seconds, 1.seconds, 2.seconds]
    let enc = Protobuf.encode(DurationSeqMsg(durs: orig))
    let dec = Protobuf.decode(enc, DurationSeqMsg)
    check dec.durs[0] == 3.seconds
    check dec.durs[1] == 1.seconds
    check dec.durs[2] == 2.seconds

  test "distinct seq[Duration] encode to distinct bytes":
    let enc1 = Protobuf.encode(DurationSeqMsg(durs: @[1.seconds, 2.seconds]))
    let enc2 = Protobuf.encode(DurationSeqMsg(durs: @[2.seconds, 1.seconds]))
    check enc1 != enc2

  test "wire values wider than uint32 keep their low 32 bits":
    # https://protobuf.dev/programming-guides/proto3/#updating
    for (wire, expected) in [
      (MaxWireSeconds, MaxWireSeconds),
      (Uint32Modulus, 0'i64),
      (Uint32Modulus + 1, 1'i64),
      (high(int64), MaxWireSeconds),
      (-1'i64, MaxWireSeconds),
    ]:
      checkpoint("wire value " & $wire)
      check:
        Protobuf.encode(DurationMsg(dur: expected.seconds)) ==
          Protobuf.encode(IntMsg(v: expected))
        Protobuf.decode(Protobuf.encode(IntMsg(v: wire)), DurationMsg).dur ==
          expected.seconds
        Protobuf.decode(Protobuf.encode(IntSeqMsg(vs: @[1'i64, wire])), DurationSeqMsg).durs ==
          @[1.seconds, expected.seconds]

  test "Duration outside uint32 seconds is clamped on encode":
    for (dur, expected) in [
      (-1.seconds, 0'i64),
      (Uint32Modulus.seconds, MaxWireSeconds),
      (InfiniteDuration, MaxWireSeconds),
    ]:
      checkpoint("duration " & $dur)
      check:
        Protobuf.encode(DurationMsg(dur: dur)) == Protobuf.encode(IntMsg(v: expected))
        Protobuf.encode(DurationSeqMsg(durs: @[dur])) ==
          Protobuf.encode(DurationSeqMsg(durs: @[expected.seconds]))
