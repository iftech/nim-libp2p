# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
{.used.}

# Evidence for finding 20261209T015655-6d35b5/4.
# Spec: signature over (TICKET_DOMAIN || SHA256(ad) || t_init || t_mod || t_wait_for).
# The spec fixes TICKET_DOMAIN and SHA256(ad) but not the width or byte order of
# t_init, t_mod and t_wait_for in that input, nor what an absent field signs as.
# This test records the layout the code chose (8/8/4 bytes big-endian, absent
# fields signed as zero). It PASSES on the code as it stands: it is a record of
# observed behaviour, not a failing test.

import chronos, results
import stew/byteutils
import nimcrypto/sha2
import ../../../libp2p/protocols/kademlia/protobuf
import ../../tools/unittest
import ./utils

const domain = "logos-service-discovery-ticket-v1"

suite "20261209T015655-6d35b5/4 ticket signing input layout":
  test "signing input is DOMAIN || SHA256(ad) || u64be || u64be || u32be":
    let t = makeTicket() # ad=[1,2,3,4], tInit=1_000_000, tMod=2_000_000, tWaitFor=3000s
    let b = t.toBytes()
    check b.len == domain.len + 32 + 8 + 8 + 4
    check b[0 ..< domain.len] == domain.toBytes()
    check b[domain.len ..< domain.len + 32] == @(sha256.digest(@[1'u8, 2, 3, 4]).data)
    # 1_000_000 = 0x0F4240, 2_000_000 = 0x1E8480, 3000 = 0x0BB8
    check b[domain.len + 32 ..< domain.len + 40] ==
      @[0'u8, 0, 0, 0, 0, 0x0F, 0x42, 0x40]
    check b[domain.len + 40 ..< domain.len + 48] ==
      @[0'u8, 0, 0, 0, 0, 0x1E, 0x84, 0x80]
    check b[domain.len + 48 ..< domain.len + 52] == @[0'u8, 0, 0x0B, 0xB8]

  test "an absent timing field signs the same bytes as an explicit zero":
    var absent = makeTicket()
    absent.tWaitFor = Opt.none(Duration)
    var zero = makeTicket()
    zero.tWaitFor = Opt.some(ZeroDuration)
    check absent.toBytes() == zero.toBytes()
