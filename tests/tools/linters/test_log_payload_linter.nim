# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/unittest
import ../../../tools/linters/log_payload_linter
import ./ast_helpers

suite "Log Payload Linter":
  test "Raw payload, not a formatter or explicit bound":
    const input = """import chronicles
type Raw = object
  bytes: seq[byte]
type Formatted = object
  bytes: seq[byte]
chronicles.formatIt(Formatted):
  it.bytes.len
debug "Raw", payload = Raw(bytes: @[1.byte])
debug "Formatted", payload = Formatted(bytes: @[1.byte])
debug "Bounded", payload = @[1.byte].len
"""
    let findings = boundedLogPayloads.evaluateSnippet(input)

    require findings.len == 1
    check findings[0].line == 8
    check findings[0].col == 26
