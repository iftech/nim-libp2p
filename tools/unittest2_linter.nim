# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Linter for unittest2 usage.
##
## Prefer an explicit failure with an explanation over `check false`.
## The latter always fails, but does not explain why execution reached an
## unexpected path or why the test is intended to fail.

import compiler/ast

import lint

type CheckFalseSettings* = object
  ## Settings for the check that forbids `check false`.
  ##
  ## Use `raiseAssert` with a message explaining an intentional failure or
  ## unexpected execution path, rather than an unconditional false check.

# --- AST helpers ----------------------------------------------------------

proc isFalse(node: PNode): bool =
  node.kind == nkIdent and node.ident.s == "false"

proc isCheckFalse(node: PNode): bool =
  ## True for `check false` and `check(false)`.
  ##
  ## `check` is a template, so it parses as a command or a call with the
  ## condition as its first argument.
  node.kind in {nkCommand, nkCall} and node.len == 2 and node[0].kind == nkIdent and
    node[0].ident.s == "check" and isFalse(node[1])

iterator nodes(ast: PNode): PNode =
  ## Yields every node in the tree, at any depth.
  var stack = @[ast]
  while stack.len > 0:
    let node = stack.pop()
    if node == nil:
      continue
    yield node
    if node.kind in {nkNone .. nkNilLit}:
      continue
    for i in countdown(node.safeLen - 1, 0):
      stack.add node[i]

# --- checks ---------------------------------------------------------------

proc runCheckFalse(source: string, ast: PNode, s: CheckFalseSettings): seq[Finding] =
  for node in nodes(ast):
    if isCheckFalse(node):
      result.add(
        node.toFinding(
          "`check false` never passes; use `raiseAssert` with an explanation, " &
            "or remove the test"
        )
      )

# --- linter ---------------------------------------------------------------

let unittest2* = Linter()

let checkFalse* = unittest2.addCheck(runCheckFalse)
