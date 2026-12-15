# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import lint
import lint/checks

import tools/linters/chronicles_linter
import tools/linters/log_payload_linter
import tools/linters/completed_cancel_linter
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
        findingMsg = "Missing or incorrect license header."

  step "Check TODO issue references":
    ignoredPatterns = ["./tools/linters/tests/test_todo_linter.nim"]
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
        forbidden = [r"\bsleepAsync\s+\S+\b", r"\bsleepAsync\(\S+\)"]
        findingMsg =
          "Avoid `sleepAsync`, especially to work around races. Await a future, `AsyncEvent`, " &
          "or `AsyncQueue` that signals the expected outcome instead. If a delay is necessary, " &
          "explain why and use #nolint."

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

  # -------------------------------
  # test source linters
  step "Tests lints":
    ignoredPatterns = [
      "./libp2p/**/*", "./examples/**/*", "./tools/**/*", "./interop/**/*",
      "./linter.nim", "./tests/benchmarks/**/*",
    ]

    # Polling with checkUntilTimeout or checkUntilTimeoutCustom.
    check patterns:
      severity = hint
      settings:
        forbidden = [
          r"\bcheckUntilTimeout\b(?:\s*[:(]|[ \t]+\S)",
          r"\bcheckUntilTimeoutCustom\b(?:\s*[:(]|[ \t]+\S)",
        ]
        findingMsg =
          "Consider avoiding `checkUntilTimeout`: polling hides the event being awaited, adds latency, " &
          "and can make tests depend on timing. Prefer awaiting a future, `AsyncEvent`, " &
          "or `AsyncQueue` (or other future-based synchronization) that signals the expected outcome."

    # RNG-taking PeerId.random calls instead of shared test helpers.
    check patterns:
      severity = error
      settings:
        forbidden =
          [r"\bPeerId\.random\s*\(\s*rng\b", r"\bPeerId\.random\s*\([^(),\r\n]+,\s*\S"]
        findingMsg =
          "Use the shared `PeerId.random` test helper without the RNG " &
          "argument; keep the count argument for batches."

    # Unconditional failures written as check false.
    check patterns:
      severity = error
      settings:
        forbidden = [r"\bcheck\s+false\b", r"\bcheck\(false\)"]
        findingMsg = "Use `raiseAssert \"msg\"` instead of $forbiddenMatch."

    # Explicit duration arguments to wait.
    check patterns:
      severity = error
      settings:
        forbidden = [
          r"\bwait\s+\d+\.\w+\b", r"\bwait\(\s*\d+\.\w+\s*\)",
          r"\bwait\(\s*\w+\s*,\s*\d+\.\w+\s*\)",
        ]
        findingMsg =
          "Avoid `wait` with a timeout; remove the timeout argument and rely on the " &
          "`asyncTest` execution timeout instead. If needed to cancel a future that would " &
          "otherwise never finish, explain why and use #nolint."

    # Per-future timeouts via withTimeout.
    check patterns:
      severity = error
      settings:
        forbidden = [r"\bwithTimeout\s+\S+\b", r"\bwithTimeout\(\S+\)"]
        findingMsg =
          "Avoid `withTimeout`; await the future directly and rely on the `asyncTest` " &
          "execution timeout instead. If needed to cancel a future that would otherwise " &
          "never finish, explain why and use #nolint."

    # Debug output written directly to stdout.
    check patterns:
      severity = error
      settings:
        forbidden = [r"^\s*echo\s+\S+\b", r"^\s*echo\(\S+\)"]
        findingMsg =
          "Do not commit test output to stdout; use `checkpoint` for debugging or propagate errors."
