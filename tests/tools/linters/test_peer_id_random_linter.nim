# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/unittest
import ../../../tools/linters/peer_id_random_linter
import ./ast_helpers

suite "PeerId Random Linter":
  test "RNG overloads, not the shared helper":
    const input = """import ../../../../libp2p/peerid
import ../../../../libp2p/crypto/rng
proc random(T: type PeerId): PeerId = default(PeerId)
let randomSource = default(Rng)
discard PeerId.random(randomSource)
discard PeerId.random()
"""
    let findings = peerIdRandom.evaluateSnippet(input)

    require findings.len == 1
    check findings[0].line == 5
    check findings[0].col == 14
