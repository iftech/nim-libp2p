# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import ../../libp2p/[protocodec]
import ../tools/[unittest]
import stew/byteutils

suite "ProtoCodec":
  test "byte conversions":
    for bytes in [newSeq[byte](), @[byte 0x2f, 0x61, 0x00, 0xff]]:
      let codec = ProtoCodec.fromBytes(bytes)
      check codec.toBytes() == bytes
      check $codec == string.fromBytes(bytes)

  test "string operators":
    let codec = ProtoCodec("/test/1")
    check codec[0] == '/'
    check codec[^1] == '1'
    check codec[1 .. ^3] == ProtoCodec("test")
    check 't' in codec
    check "test" in codec
    check ProtoCodec("/test") in codec
    check codec & '0' == ProtoCodec("/test/10")
    check 'x' & codec == ProtoCodec("x/test/1")
    check codec & ".0" == ProtoCodec("/test/1.0")
    check "/x" & codec == ProtoCodec("/x/test/1")
    check codec & ProtoCodec("/x") == ProtoCodec("/test/1/x")
    check ProtoCodec("a") < ProtoCodec("b")
    check ProtoCodec("a") <= ProtoCodec("a")
    check ProtoCodec("b") > ProtoCodec("a")
    check ProtoCodec("a") != ProtoCodec("b")

    var edited = codec
    edited[1] = 'T'
    edited[^1] = '2'
    edited[1 .. 4] = "new"
    edited[1 .. 3] = ProtoCodec("test")
    edited &= '.'
    edited &= "0"
    edited &= ProtoCodec("/x")
    check edited == ProtoCodec("/test/2.0/x")
    check codec == ProtoCodec("/test/1")

  test "parseDelimitedProtoCodecs":
    proc checkCase(input, delim: string, expected: seq[string]) =
      let res = parseDelimitedProtoCodecs(input, delim)
      check res.len == expected.len
      for i in 0 ..< expected.len:
        check $res[i] == expected[i]

    # table-driven cases
    let cases = @[
      ("a", "\n", @["a"]),
      ("c\na\nb\na", "\n", @["c", "a", "b", "a"]),
      ("aaaaa,bbb,cccccccc", ",", @["aaaaa", "bbb", "cccccccc"]),
      ("a::b::c", "::", @["a", "b", "c"]),
      ("", "\n", @[]),
      ("\n", "\n", @[]),
      ("\n\n\n", "\n", @[]),
      ("\na", "\n", @["a"]),
      ("a\n", "\n", @["a"]),
      ("\naaaaa\nbbb\n", "\n", @["aaaaa", "bbb"]),
      ("a\n\n\nb", "\n", @["a", "b"]),
      ("a;b;", ";", @["a", "b"]),
      (";a;b", ";", @["a", "b"]),
      ("a,b\nc,a", "\n", @["a,b", "c,a"]),
      ("  \n\t", "\n", @["  ", "\t"]),
    ]

    for (input, delim, expected) in cases:
      checkCase(input, delim, expected)
