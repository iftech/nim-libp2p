# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/strutils
import chronos, metrics
import ../../../libp2p/utils/metrics_helpers
import ../../tools/unittest

suite "metric duration helpers":
  test "observes fractional seconds with labels":
    let registry = newRegistry()
    let duration = newHistogram("test_duration_seconds", "duration", ["kind"], registry)
    duration.observeDuration(Moment.now() - 20.milliseconds, ["write"])
    let output = registry.toText()
    var found = false
    for line in output.splitLines():
      if line.startsWith("test_duration_seconds_sum{kind=\"write\"} "):
        let value = parseFloat(line.splitWhitespace()[1])
        check value > 0.019
        check value < 1.0
        found = true
    check found
