# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
{.used.}

import protobuf_serialization, results
import ../../../libp2p/protocols/kademlia/protobuf
import ../../tools/unittest

suite "20261209T011213-3942ef/4 - unsigned ticket timestamps":
  test "Ticket decodes the full uint64 range for both timestamp fields":
    # Canonical protobuf varint for 2^63, the first value above int64.high.
    let timestamp = @[0x80'u8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01]
    let wire = @[0x10'u8] & timestamp & @[0x18'u8] & timestamp
    let decoded = Protobuf.decode(wire, Ticket)
    check:
      $decoded.tInit.get() == "9223372036854775808"
      $decoded.tMod.get() == "9223372036854775808"
