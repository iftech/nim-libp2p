# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/[os, unittest]
import lint
import lint/evaluation
import ../completed_cancel_linter

suite "Completed Cancel Linter":
  test "Redundant guards, suppression, and allowed cancellation":
    var config = lintConfig:
      step "Cancellation":
        check completedCancel:
          severity = hint
    config.sources = @[currentSourcePath().parentDir / "fixtures/completed_cancel.nim"]
    let outcome = evaluate(config)

    require outcome.complete
    check outcome.exitMode == ExitMode.emClean
    check outcome.report.checksRun == 1
    check outcome.report.checksSkipped == 0
    require outcome.report.fileReports.len == 1
    require outcome.report.fileReports[0].stepReports.len == 1
    let findings = outcome.report.fileReports[0].stepReports[0].findings

    require findings.len == 2
    check findings[0].finding.line == 2
    check findings[0].finding.col == 0
    check findings[1].finding.line == 6
    check findings[1].finding.col == 0
