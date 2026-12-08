# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Require issue references in task-marker comment lines.

import std/strutils
import compiler/ast
import lint

type TodoSettings* = object
  ## TODO comments must reference an issue on the same line. #nolint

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
  var insideComment = false
  for line in source.splitLines():
    inc lineNumber
    let stripped = line.strip()
    let blockComment =
      insideComment or stripped.startsWith("#[") or stripped.startsWith("##[")
    insideComment =
      blockComment and not (stripped.endsWith("]#") or stripped.endsWith("]##"))
    let commentStart =
      if blockComment:
        0
      else:
        line.find('#')
    if commentStart < 0:
      continue
    let searchStart =
      if blockComment:
        0
      else:
        commentStart + 1
    let column = line.toLowerAscii().find("todo", searchStart)
    if column < 0:
      continue
    if not hasIssue(line[column + 4 .. ^1]):
      findings.add Finding(
        line: lineNumber,
        col: column,
        msg: "TODO comment must reference an issue (e.g. TODO:1234)",
      )
  findings

let comments* = Linter()
let todoWithIssue* = comments.addCheck(runTodoWithIssue)
