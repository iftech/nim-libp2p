# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import ../../libp2p/[protocodec]
import ../tools/[unittest]

suite "ProtoCodec":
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
