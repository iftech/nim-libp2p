# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/[os, tempfiles]
import compiler/ast
import lint
import lint/evaluation

# Keep snippets beside the fixture config so semantic checks inherit the
# project's dependencies and a supported Chronicles output configuration.
proc evaluateSnippet(source: string, setting: StepSetting): seq[Finding] =
  let (file, path) =
    createTempFile("linter_", ".nim", currentSourcePath().parentDir / "fixtures")
  defer:
    removeFile(path)
  try:
    file.write(source)
  finally:
    file.close()

  let outcome = evaluate(
    Config(sources: @[path], steps: @[Step(label: "test", checks: @[setting])]),
    semantic = setting.isSemantic,
  )
  for event in outcome.events:
    if event.kind in {
      RunEventKind.diagnostic, RunEventKind.semanticUnavailable,
      RunEventKind.checkFailed,
    }:
      raise newException(ValueError, event.file & ": " & event.message)
  if not outcome.complete or outcome.exitMode != ExitMode.emClean or
      outcome.report.checksRun != 1 or outcome.report.checksSkipped != 0:
    raise newException(ValueError, "Snippet evaluation did not complete successfully")
  for fileReport in outcome.report.fileReports:
    for stepReport in fileReport.stepReports:
      for reported in stepReport.findings:
        result.add reported.finding

proc evaluateSnippet*[S](check: Check[S], source: string): seq[Finding] =
  evaluateSnippet(
    source,
    StepSetting(
      name: "test",
      severity: Severity.hint,
      isSemantic: false,
      run: proc(source: string, ast: PNode): seq[Finding] =
        check.run(source, ast, check.defaults),
    ),
  )

proc evaluateSnippet*[S](check: SemCheck[S], source: string): seq[Finding] =
  evaluateSnippet(
    source,
    StepSetting(
      name: "test",
      severity: Severity.hint,
      isSemantic: true,
      semRun: proc(source: string, ast, typed: PNode): seq[Finding] =
        check.run(source, ast, typed, check.defaults),
    ),
  )
