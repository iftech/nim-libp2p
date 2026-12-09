# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Prefer awaiting a signal over polling with checkUntilTimeout.

import compiler/ast
import lint

type CheckUntilTimeoutSettings* = object

func isCheckUntilTimeout(s: string): bool =
  s == "checkUntilTimeout" or s == "checkUntilTimeoutCustom"

const msg =
  "Consider avoiding `checkUntilTimeout`: polling hides the event being awaited, adds latency, " &
  "and can make tests depend on timing. Prefer awaiting a future, `AsyncEvent`, " &
  "or `AsyncQueue` (or other future-based synchronization) that signals the expected outcome."

proc runCheckUntilTimeout(
    source: string, ast: PNode, s: CheckUntilTimeoutSettings
): seq[Finding] =
  var stack = @[ast]
  while stack.len > 0:
    let node = stack.pop()
    if node == nil:
      continue
    if node.kind in {nkCall, nkCommand} and node.len > 0 and node[0].kind == nkIdent and
        node[0].ident.s.isCheckUntilTimeout():
      result.add node.toFinding(msg)
    if node.kind in {nkNone .. nkNilLit}:
      continue
    for i in countdown(node.safeLen - 1, 0):
      stack.add node[i]

let polling* = Linter()
let checkUntilTimeout* = polling.addCheck(runCheckUntilTimeout)
