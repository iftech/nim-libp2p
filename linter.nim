# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import lint
import lint/checks
import lint/checks/chronicles
import tools/linters/completed_cancel_linter
import tools/linters/err_cause_linter

const fileHeader = """# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
"""

runLint:
  sources = ["."]
  ignoredPatterns = [
    "**/nimbledeps/**/*", "**/nimcache*/**", "./build/**/*", "./nim_runtime/**/*",
    "linter.nim", "./tools/linters/tests/fixtures/**/*",
  ]

  step "License headers":
    ignoredPatterns = ["./examples/**/*"]
    check header:
      severity = error
      settings:
        header = fileHeader
        findingMsg = "Missing or incorrect license header."

  step "Check TODO issue references":
    check todo:
      severity = error

  step "Check future cancellation":
    check completedCancel:
      severity = hint

  step "Check code style":
    ignoredPatterns = ["./tools/**/*"]
    check result:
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
          "Avoid `sleepAsync`, especially to work around races. Await a future, `AsyncEvent`, " &
          "or `AsyncQueue` that signals the expected outcome instead. If a delay is necessary, " &
          "explain why and use #nolint."

  # -------------------------------
  # library source linter
  step "Chronicles usage":
    # only for library code (disabled others)
    ignoredPatterns =
      ["./examples/**/*", "./tools/**/*", "./tests/**/*", "./interop/**/*"]
    # logging messages length and punctuation
    check chronicles.messages:
      severity = error
    # logged fields length
    check chronicles.fields:
      severity = error
      settings:
        exceptions = ["id", "ip"]
        exceptionAliases = ["description", "error", "message", "msg"]
    check chronicles.payloads:
      severity = error
      settings:
        elevatedFields = [
          "msg", "message", "buffer", "record", "reply", "response", "rpcMsg", "data",
          "encoded", "certificate", "ticket", "key",
        ]
    semCheck chronicles.bounds:
      severity = error
      settings:
        boundingCalls = ["len", "shortLog"]
        valueFindingMsg =
          "Potentially unbounded log field `$field` of type `$type`: implement `chronicles.formatIt` for this type, or use `shortLog` for a one-off representation."
        collectionFindingMsg =
          "Potentially unbounded log field `$field` of type `$type`: implement `chronicles.formatIt` for this collection type or log its `.len`; alternatively, use `shortLog` for a one-off representation."
        ignoredTypes =
          @["Duration", "MultiAddress", "IpAddress", "GroupId", "RateLimit"]

    # `echo` used for logging.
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

    # Allow only no-argument or decimal integer literal PeerId.random calls.
    # Count variables and expressions are intentionally flagged by this text check.
    check patterns:
      severity = error
      settings:
        forbidden = [
          r"\bPeerId\.random\s*\([^,)\r\n]*\)",
          r"\bPeerId\.random\s*\([^(),\r\n]+,\s*\S",
        ]
        allowed =
          [r"^PeerId\.random\s*\(\s*\)$", r"^PeerId\.random\s*\(\s*[0-9]+\s*\)$"]
        findingMsg =
          "Use the shared `PeerId.random` test helper with no arguments or a decimal integer literal count."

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
    check patterns:
      severity = error
      settings:
        forbidden = [r"\bnewRng\s*\(\s*\)"]
        findingMsg = "Use `rng()` from `tools/crypto` instead of `newRng()`."
