# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Require a named cause in each `err` call, not a free-form string.

import compiler/ast
import lint

type ErrCauseSettings* = object
  ## A named cause lets callers match the error with `isOfError`.

proc identIs(node: PNode, name: string): bool =
  node.kind == nkIdent and node.ident.s == name

proc isStringExpr(node: PNode): bool =
  case node.kind
  of nkStrLit, nkRStrLit, nkTripleStrLit, nkCallStrLit:
    true
  of nkPar:
    len(node) == 1 and isStringExpr(node[0])
  of nkPrefix:
    len(node) == 2 and identIs(node[0], "&") and isStringExpr(node[1])
  of nkInfix:
    len(node) == 3 and identIs(node[0], "&") and
      (isStringExpr(node[1]) or isStringExpr(node[2]))
  of nkCall, nkCommand:
    len(node) > 0 and identIs(node[0], "fmt")
  else:
    false

proc isErrCallee(node: PNode): bool =
  identIs(node, "err") or
    (node.kind == nkDotExpr and len(node) == 2 and identIs(node[1], "err"))

proc causeArg(node: PNode): PNode =
  if node.kind == nkCallStrLit and len(node) == 2 and isErrCallee(node[0]):
    return node[1]
  if node.kind notin {nkCall, nkCommand} or len(node) notin 2 .. 3 or
      not isErrCallee(node[0]):
    return nil

  for i in 1 ..< len(node):
    let arg = node[i]
    if arg.kind == nkExprEqExpr and len(arg) == 2 and
        (identIs(arg[0], "cause") or identIs(arg[0], "outer")):
      return arg[1]

  let last = node[^1]
  if last.kind == nkExprEqExpr: nil else: last

proc runErrCause(source: string, ast: PNode, s: ErrCauseSettings): seq[Finding] =
  var findings: seq[Finding]
  var stack = @[ast]
  while len(stack) > 0:
    let node = stack.pop()
    if node.isNil():
      continue
    let cause = causeArg(node)
    if not cause.isNil() and isStringExpr(cause):
      findings.add(
        cause.toFinding(
          "`err` cause is a free-form string; declare a `const XxxCause` and call `err(detail, XxxCause)`"
        )
      )
    if node.kind in {nkNone .. nkNilLit}:
      continue
    for i in countdown(node.safeLen - 1, 0):
      stack.add(node[i])
  findings

let errCause* = initCheck(runErrCause) ## Flags `err` calls with a string cause.
