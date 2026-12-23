# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/strutils
import metrics
import ../../../libp2p/utils/linked_metrics
import ../../tools/unittest

suite "linked counters":
  test "increments both named series with matching labels":
    let registry = newRegistry()
    let current = newCounter("linked_requests", "requests", ["kind"], registry)
    let legacy = newCounter("linked_requests_total", "requests", ["kind"], registry)
    let linked = linkCounters(current, legacy)

    linked.inc(labelValues = ["one"])
    linked.inc(2, ["one"])
    linked.inc(4, ["two"])

    let output = registry.toText()
    check "# TYPE linked_requests counter" in output
    check "# TYPE linked_requests_total counter" in output
    check "linked_requests_total{kind=\"one\"} 3" in output
    check "linked_requests_total_total{kind=\"one\"} 3" in output
    check "linked_requests_total{kind=\"two\"} 4" in output
    check "linked_requests_total_total{kind=\"two\"} 4" in output
    check "linked_requests_created{kind=\"one\"}" in output
    check "linked_requests_total_created{kind=\"one\"}" in output

  test "increments counters without labels":
    let registry = newRegistry()
    let current = newCounter("linked_cycles", "cycles", registry = registry)
    let legacy = newCounter("linked_cycles_total", "cycles", registry = registry)
    let linked = linkCounters(current, legacy)
    linked.inc(2)
    let output = registry.toText()
    check "linked_cycles_total 2" in output
    check "linked_cycles_total_total 2" in output
