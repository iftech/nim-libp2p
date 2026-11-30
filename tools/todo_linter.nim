# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Require issue references in task-marker comment lines.

import std/strutils
import compiler/ast
import lint

type TodoSettings* = object ## TODO comments must reference an issue on the same line.

proc issueNumber(text: string, start: int): bool =
  var index = start
  var positive = false
  while index < text.len and text[index] in Digits:
    positive = positive or text[index] != '0'
    inc index
  index > start and positive and (index == text.len or text[index] notin IdentChars)

proc hasIssue(text: string): bool =
  let suffix = text.strip()
  if suffix.startsWith(":"):
    var index = 1
    while index < suffix.len and suffix[index] in Whitespace:
      inc index
    if issueNumber(suffix, index):
      return true
  for index in 0 ..< suffix.len:
    if suffix[index] == '#' and issueNumber(suffix, index + 1):
      return true
    if suffix.continuesWith("/issues/", index) and issueNumber(suffix, index + 8):
      return true

proc runTodoWithIssue(
    source: string, ast: PNode, settings: TodoSettings
): seq[Finding] =
  var findings: seq[Finding]
  var lineNumber = 0
  for line in source.splitLines():
    inc lineNumber
    let comment = line.strip(leading = true, trailing = false)
    let lower = comment.toLowerAscii()
    if not comment.startsWith("#") or not lower.contains("todo"):
      continue
    let column = line.toLowerAscii().find("todo")
    if not hasIssue(line[column + 4 .. ^1]):
      findings.add Finding(
        line: lineNumber,
        col: column,
        msg: "TODO comment must reference an issue (e.g. TODO:1234)",
      )
  findings

let comments* = Linter()
let todoWithIssue* = comments.addCheck(runTodoWithIssue)
