# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/[os, unittest]
import lint
import lint/evaluation
import ../err_cause_linter

suite "Err Cause Linter":
  test "Free-form causes, named causes, and suppression":
    var config = lintConfig:
      step "Error causes":
        check errCause:
          severity = hint
    config.sources = @[currentSourcePath().parentDir / "fixtures/err_cause.nim"]
    let outcome = evaluate(config)

    require outcome.complete
    check outcome.exitMode == ExitMode.emClean
    check outcome.report.checksRun == 1
    check outcome.report.checksSkipped == 0
    require outcome.report.fileReports.len == 1
    require outcome.report.fileReports[0].stepReports.len == 1
    let findings = outcome.report.fileReports[0].stepReports[0].findings

    const expected =
      [(2, 4), (3, 22), (4, 12), (5, 12), (6, 14), (7, 7), (8, 4), (9, 4)]
    require findings.len == expected.len
    for i, (line, col) in expected:
      check findings[i].finding.line == line
      check findings[i].finding.col == col
