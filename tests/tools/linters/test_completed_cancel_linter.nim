# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/unittest
import ../../../tools/linters/completed_cancel_linter
import ./ast_helpers

suite "Completed Cancel Linter":
  test "Redundant guard":
    const input = """if not future.completed():
  future.cancel()
"""
    let findings = completedCancel.evaluateSnippet(input)

    require findings.len == 1
    check findings[0].line == 1
    check findings[0].col == 0

  test "Unconditional cancellation and guards with other work":
    const input = """future.cancel()
if not future.completed():
  cleanup()
  future.cancel()
"""
    let findings = completedCancel.evaluateSnippet(input)

    check findings.len == 0
