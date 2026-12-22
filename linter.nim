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
import tools/linters/err_cause_linter

const fileHeader = """# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
"""

runLint:
  sources = ["."]
  ignoredPatterns = [
    "**/nimbledeps/**/*", "**/nimcache*/**", "./build/**/*", "./nim_runtime/**/*",
    "linter.nim",
  ]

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
    check globals:
      severity = error
      settings:
        forbidden = {vars}
    check globals:
      severity = hint
      settings:
        forbidden = {lets}

  step "Forbidden patterns across project":
    check patterns:
      severity = hint
      settings:
        forbidden = [r"\.peerInfo\.peerId\b"]
        findingMsg = "Use `.peerId` instead of `.peerInfo.peerId`."
    check patterns:
      severity = hint
      settings:
        forbidden = [r"\.peerInfo\.peerAddrs\b"]
        findingMsg = "Use `.peerAddrs` instead of `.peerInfo.peerAddrs`."
    check patterns:
      severity = hint
      settings:
        forbidden = [r"\bsleepAsync\s+\S+\b", r"\bsleepAsync\(\S+\)"]
        findingMsg =
          "Avoid `sleepAsync`, especially to work around races. If it is necessary, explain why and use #nolint."

  # -------------------------------
  # library source linter
  step "Chronicles usage":
    # only for library code (disabled others)
    ignoredPatterns =
      ["./examples/**/*", "./tools/**/*", "./tests/**/*", "./interop/**/*"]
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
        forbidden = [r"^\s*echo\s+\S+\b", r"^\s*echo\(\S+\)"]
        findingMsg = "Use Chronicles for logging instead of `echo`."

  step "Named error causes":
    ignoredPatterns = [
      "./examples/**/*", "./tools/**/*", "./tests/**/*", "./interop/**/*",
      "./cbind/**/*", "./libp2p/results.nim",
    ]
    check errCause:
      severity = error

  # -------------------------------
  # test source linters
  step "Tests lints":
    ignoredPatterns = [
      "./libp2p/**/*", "./examples/**/*", "./tools/**/*", "./interop/**/*",
      "./linter.nim", "./tests/benchmarks/**/*", "./cbind/libp2p.nim",
      "./cbind/libp2p/**/*",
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
        findingMsg =
          "Avoid `wait` with a timeout; `asyncTest` already has an execution timeout. If needed to cancel a future that would otherwise never finish, explain why and use #nolint."
    check patterns:
      severity = error
      settings:
        forbidden = [r"\bwithTimeout\s+\S+\b", r"\bwithTimeout\(\S+\)"]
        findingMsg =
          "Avoid `withTimeout`; `asyncTest` already has an execution timeout. If needed to cancel a future that would otherwise never finish, explain why and use #nolint."
    check patterns:
      severity = error
      settings:
        forbidden = [r"^\s*echo\s+\S+\b", r"^\s*echo\(\S+\)"]
        findingMsg =
          "Do not commit test output to stdout; use `checkpoint` for debugging or propagate errors."
    check patterns:
      severity = error
      settings:
        forbidden = [r"\bnewRng\s*\(\s*\)"]
        findingMsg = "Use `rng()` from `tools/crypto` instead of `newRng()`."
