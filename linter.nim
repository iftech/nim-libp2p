# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import lint
import lint/checks

# import tools/chronicles_linter
# import tools/log_payload_linter
# import tools/check_until_timeout_linter
# import tools/completed_cancel_linter
# import tools/peer_id_random_linter
# import tools/todo_linter
# import tools/code_style_linter

runLint:
  sources = ["."]
  ignoredPatterns =
    ["**/nimbledeps/**/*", "**/nimcache*/**", "./build/**/*", "./nim_runtime/**/*"]

  #   step "Check chronicles messages":
  #     check messageEndsWithPunctuation:
  #       severity = error
  #     check messageMaxSentences:
  #       severity = error

  #   step "Check chronicles fields":
  #     check fieldNameLength:
  #       severity = error
  #       settings:
  #         minLength = 3
  #         exceptions = ["id", "ip"]
  #     check errForException:
  #       severity = error
  #       settings:
  #         field = "err"
  #         aliases = ["description", "error", "message", "msg"]
  #     check noPayloadWhenElevated:
  #       severity = error
  #       settings:
  #         levels = ["warn", "error"]
  #         fields = [
  #           "msg", "message", "buffer", "record", "reply", "response", "rpcMsg", "data",
  #           "encoded", "certificate", "ticket", "key",
  #         ]

  #   step "Check polling assertions":
  #     check checkUntilTimeout:
  #       severity = hint

  #   step "Check future cancellation":
  #     check completedCancel:
  #       severity = hint

  #   step "Check license headers":
  #     ignoredPatterns = ["./examples/**/*"]
  #     check header:
  #       severity = error
  #       settings:
  #         header = """# SPDX-License-Identifier: Apache-2.0 OR MIT
  # # Copyright (c) Status Research & Development GmbH
  # """
  #         findingMsg = "missing or incorrect license header"

  #   step "Check TODO issue references":
  #     check todoWithIssue:
  #       severity = error

  #   step "Check code style":
  #     ignoredPatterns = ["./tools/**/*"]
  #     check implicitResult:
  #       severity = hint

  #   step "Unbounded log payloads":
  #     semCheck boundedLogPayloads:
  #       severity = error
  #       settings:
  #         ignoredTypes =
  #           @["Duration", "MultiAddress", "IpAddress", "GroupId", "RateLimit"]

  #   step "PeerId.random usage":
  #     ignoredPatterns = ["./libp2p/**/*"]
  #     semCheck peerIdRandom:
  #       severity = error

  # step "Forbidden patterns across project":
  #   check patterns:
  #     severity = hint
  #     settings:
  #       forbidden = [r"\bsleepAsync\s+\S+\b", r"\bsleepAsync\(\S+\)"]
  #       findingMsg = "Avoid using `sleepAsync`, especially as a way to solve races"

  # step "Forbidden patterns across project":
  #   ignoredPatterns = ["./examples/**/*", "./tools/**/*", "./tests/benchmarks/*", "./tests/interop/*"]
  #   check patterns:
  #     severity = error
  #     settings:
  #       forbidden = [r"\becho\s+\S+\b", r"\becho\(\S+\)"]

  step "Forbidden patterns in tests":
    ignoredPatterns = [
      "./libp2p/**/*", "./examples/**/*", "./tools/**/*", "./interop/**/*",
      "./linter.nim",
    ]
    check patterns:
      severity = error
      settings:
        forbidden = [r"\bcheck\s+false\b", r"\bcheck\(false\)"]
        findingMsg = "Use `raiseAssert \"msg\"` instead of $forbiddenMatch"
    check patterns:
      severity = hint
      settings:
        forbidden = [
          r"\bwait\s+\d+\.\w+\b", r"\bwait\(\s*\d+\.\w+\s*\)",
          r"\bwait\(\s*\w+\s*,\s*\d+\.\w+\s*\)",
        ]
    check patterns:
      severity = hint
      settings:
        forbidden = [r"\bwithTimeout\s+\S+\b", r"\bwithTimeout\(\S+\)"]
