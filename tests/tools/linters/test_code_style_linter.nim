# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/unittest
import ../../../tools/linters/code_style_linter
import ./ast_helpers

suite "Code Style Linter":
  test "Implicit result":
    const input = """proc value(): int =
  result = 1
"""
    let findings = implicitResult.evaluateSnippet(input)

    require findings.len == 1
    check findings[0].line == 2
    check findings[0].col == 2

  test "Explicit result and return":
    const input = """proc value(): int =
  var result: int
  result = 1
proc other(): int =
  return 1
"""
    let findings = implicitResult.evaluateSnippet(input)

    check findings.len == 0
