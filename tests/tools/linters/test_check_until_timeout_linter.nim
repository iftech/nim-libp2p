# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/unittest
import ../../../tools/linters/check_until_timeout_linter
import ./ast_helpers

suite "CheckUntilTimeout Linter":
  test "Polling calls":
    const input = """checkUntilTimeout(condition)
checkUntilTimeoutCustom(condition)
"""
    let findings = checkUntilTimeout.evaluateSnippet(input)

    require findings.len == 2
    check findings[0].line == 1
    check findings[0].col == 17
    check findings[1].line == 2
    check findings[1].col == 23

  test "Awaiting an event":
    const input = "await signal.wait()"
    let findings = checkUntilTimeout.evaluateSnippet(input)

    check findings.len == 0
