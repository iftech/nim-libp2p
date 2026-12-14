# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/unittest
import ../../../tools/linters/chronicles_linter
import ./ast_helpers

suite "Chronicles Linter":
  test "Message punctuation":
    const input = """info "Started"
info "Started."
"""
    let findings = messageEndsWithPunctuation.evaluateSnippet(input)

    require findings.len == 1
    check findings[0].line == 2
    check findings[0].col == 5

  test "Message sentence count":
    const input = """info "Started listening"
info "Started. Listening"
"""
    let findings = messageMaxSentences.evaluateSnippet(input)

    require findings.len == 1
    check findings[0].line == 2
    check findings[0].col == 5

  test "Field name length and exceptions":
    const input = """info "Started", peer = value, id = value
info "Started", x = value
"""
    let findings = fieldNameLength.evaluateSnippet(input)

    require findings.len == 1
    check findings[0].line == 2
    check findings[0].col == 20

  test "Exception text field":
    const input = """warn "Failed", err = exc.msg
warn "Failed", message = exc.msg
"""
    let findings = errForException.evaluateSnippet(input)

    require findings.len == 1
    check findings[0].line == 2
    check findings[0].col == 28

  test "Payloads at elevated levels":
    const input = """debug "Received", data = packet
warn "Received", count = packet.len
warn "Received", data = packet
"""
    let findings = noPayloadWhenElevated.evaluateSnippet(input)

    require findings.len == 1
    check findings[0].line == 3
    check findings[0].col == 24

  test "Explicit payload bounds":
    const input = """debug "Received", data = packet.shortLog
debug "Received", data = packet.len
debug "Received", data = packet
"""
    let findings = unboundedFields.evaluateSnippet(input)

    require findings.len == 1
    check findings[0].line == 3
    check findings[0].col == 25
