# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import lint
import lint/checks

import tools/linters/chronicles_linter
import tools/linters/log_payload_linter
import tools/linters/check_until_timeout_linter
import tools/linters/completed_cancel_linter
import tools/linters/peer_id_random_linter
import tools/linters/todo_linter
import tools/linters/code_style_linter

const fileHeader = """# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
"""

runLint:
  sources = ["."]
  ignoredPatterns =
    ["**/nimbledeps/**/*", "**/nimcache*/**", "./build/**/*", "./nim_runtime/**/*"]

  step "License headers":
    ignoredPatterns = ["./examples/**/*"]
    check header:
      severity = error
      settings:
        header = fileHeader
        findingMsg = "missing or incorrect license header"

  step "Check TODO issue references":
    check todoWithIssue:
      severity = error

  step "Check future cancellation":
    check completedCancel:
      severity = hint

  step "Check code style":
    ignoredPatterns = ["./tools/**/*"]
    check implicitResult:
      severity = hint

  step "Forbidden patterns across project":
    check patterns:
      severity = hint
      settings:
        forbidden = [r"\bsleepAsync\s+\S+\b", r"\bsleepAsync\(\S+\)"]
        findingMsg =
          "Consider avoiding `sleepAsync`. However in cases where it must be used add explanation with #nolint."

  # -------------------------------
  # library source linter

  step "Chronicles usage":
    # only for library code (disabled others)
    ignoredPatterns = [
      "./examples/**/*", "./tools/**/*", "./tests/benchmarks/**/*", "./tests/**/*",
      "./interop/**/*",
    ]
    # messages
    check messageEndsWithPunctuation:
      severity = error
    check messageMaxSentences:
      severity = error
    # fields
    check fieldNameLength:
      severity = error
      settings:
        minLength = 3
        exceptions = ["id", "ip"]
    check errForException:
      severity = error
      settings:
        field = "err"
        aliases = ["description", "error", "message", "msg"]
    check noPayloadWhenElevated:
      severity = error
      settings:
        levels = ["warn", "error"]
        fields = [
          "msg", "message", "buffer", "record", "reply", "response", "rpcMsg", "data",
          "encoded", "certificate", "ticket", "key",
        ]
    semCheck boundedLogPayloads:
      severity = error
      settings:
        ignoredTypes =
          @["Duration", "MultiAddress", "IpAddress", "GroupId", "RateLimit"]
    check patterns:
      severity = error
      settings:
        forbidden = [r"\becho\s+\S+\b", r"\becho\(\S+\)"]
        findingMsg = "Use chronicles library for logs."

  # -------------------------------
  # test source linters
  step "Tests lints":
    ignoredPatterns = [
      "./libp2p/**/*", "./examples/**/*", "./tools/**/*", "./interop/**/*",
      "./linter.nim", "./tests/benchmarks/**/*",
    ]
    check checkUntilTimeout:
      severity = hint
    semCheck peerIdRandom:
      severity = error
    check patterns:
      severity = error
      settings:
        forbidden = [r"\bcheck\s+false\b", r"\bcheck\(false\)"]
        findingMsg = "Use `raiseAssert \"msg\"` instead of $forbiddenMatch"
    check patterns:
      severity = error
      settings:
        forbidden = [
          r"\bwait\s+\d+\.\w+\b", r"\bwait\(\s*\d+\.\w+\s*\)",
          r"\bwait\(\s*\w+\s*,\s*\d+\.\w+\s*\)",
        ]
    check patterns:
      severity = error
      settings:
        forbidden = [r"\bwithTimeout\s+\S+\b", r"\bwithTimeout\(\S+\)"]
    check patterns:
      severity = error
      settings:
        forbidden = [r"\becho\s+\S+\b", r"\becho\(\S+\)"]
        findingMsg =
          "std output in tests should not be commited. all debugging output should use `checkpoint` or be propagated via errors"
