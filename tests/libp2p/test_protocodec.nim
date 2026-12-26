# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import ../../libp2p/[protocodec]
import ../tools/[unittest]

suite "LPProtocol stream budget":
  test "parseDelimitedProtoCodecs":
    proc checkCase(input, delim: string, expected: seq[string]) =
      let res = parseDelimitedProtoCodecs(input, delim)
      check res.len == expected.len
      for i in 0 ..< expected.len:
        check $res[i] == expected[i]

    # table-driven cases
    let cases = @[
      ("/ip4/127.0.0.1/tcp/8080", "\n", @["/ip4/127.0.0.1/tcp/8080"]),
      ("z\na\nm\nb", "\n", @["z", "a", "m", "b"]),
      ("codec1,codec2,codec3", ",", @["codec1", "codec2", "codec3"]),
      ("a::b::c", "::", @["a", "b", "c"]),
      ("", "\n", @[]),
      ("\n", "\n", @[]),
      ("\n\n\n", "\n", @[]),
      ("\n/ip4/127.0.0.1", "\n", @["/ip4/127.0.0.1"]),
      ("/ip4/127.0.0.1\n", "\n", @["/ip4/127.0.0.1"]),
      ("\n/ip4/127.0.0.1\n/ip6/::1\n", "\n", @["/ip4/127.0.0.1", "/ip6/::1"]),
      ("a\n\n\nb", "\n", @["a", "b"]),
      ("a;b;", ";", @["a", "b"]),
      (";a;b", ";", @["a", "b"]),
      ("a,b\nc,d", "\n", @["a,b", "c,d"]),
      ("  \n\t", "\n", @["  ", "\t"]),
    ]

    for (input, delim, expected) in cases:
      checkCase(input, delim, expected)
