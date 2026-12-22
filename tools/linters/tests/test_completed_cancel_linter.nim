# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/unittest
import ../completed_cancel_linter
import ./ast_helpers

suite "Completed Cancel Linter":
  test "Redundant guards, suppression, and allowed cancellation":
    const input = staticRead("fixtures/completed_cancel.nim")
    let findings = completedCancel.evaluateSnippet(input)

    require findings.len == 2
    check findings[0].line == 2
    check findings[0].col == 0
    check findings[1].line == 6
    check findings[1].col == 0
