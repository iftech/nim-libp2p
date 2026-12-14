# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import compiler/ast
import std/unittest
import ../todo_linter

suite "TODO Linter":
  test "Valid issue links":
    const input = """# Ordinary comment
discard "Not a comment
# TODO https://github.com/iftech/nim-libp2p/issues/123
# TODO Do stuff in this issue: https://github.com/iftech/nim-libp2p/issues/123
# Some text ahead. TODO: Do stuff in this issue: https://github.com/iftech/nim-libp2p/issues/123
"""

    let findings = todoWithIssue.run(input, PNode(), TodoSettings())

    check len(findings) == 0

  test "Missing issue links":
    const input = """# Ordinary comment
discard "Not a comment
# TODO
# TODO Do stuff in this issue: 123
# TODO Do stuff (but no issue)
"""

    let findings = todoWithIssue.run(input, PNode(), TodoSettings())

    check len(findings) == 3
    check findings[0].line == 3
    check findings[1].line == 4
    check findings[2].line == 5

  test "Case-tolerance":
    const input = """
# todo https://github.com/iftech/nim-libp2p/issues/123
# toDo https://github.com/iftech/nim-libp2p/issues/123
# todo
# toDo Do stuff (but no issue)
"""

    let findings = todoWithIssue.run(input, PNode(), TodoSettings())

    check len(findings) == 2

    check findings[0].line == 3
    check findings[1].line == 4
