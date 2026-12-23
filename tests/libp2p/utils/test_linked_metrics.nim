# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/strutils

import metrics
import ../../../libp2p/utils/linked_metrics
import ../../tools/unittest

const scrapeFile {.strdefine.} = ""

suite "legacy counter aliases":
  test "exposes distinct families with and without labels":
    let registry = newRegistry()
    let requests = newCounter("linked_requests", "requests", ["kind"], registry)
    declareLegacyCounter(requests, registry)

    requests.inc(labelValues = ["one"])
    requests.inc(2, ["one"])
    requests.inc(4, ["two"])

    let cycles = newCounter("linked_cycles", "cycles", registry = registry)
    declareLegacyCounter(cycles, registry)
    cycles.inc(2)
    let output = registry.toText()
    when scrapeFile != "":
      writeFile(scrapeFile, output)
    check "# TYPE linked_requests_total counter" notin output
    check "# HELP linked_requests_total " notin output
    check "# TYPE linked_requests_total_created gauge" in output
    check "# TYPE linked_requests counter" in output
    check "# TYPE linked_requests_total_total counter" in output
    check "linked_requests_total{kind=\"one\"} 3" in output
    check "linked_requests_total_total{kind=\"one\"} 3" in output
    check "linked_requests_total{kind=\"two\"} 4" in output
    check "linked_requests_total_total{kind=\"two\"} 4" in output
    check "linked_requests_created{kind=\"one\"}" in output
    check "linked_requests_total_created{kind=\"one\"}" in output

    check "# TYPE linked_cycles_total counter" notin output
    check "# TYPE linked_cycles_total_total counter" in output
    check "linked_cycles_total 2" in output
    check "linked_cycles_total_total 2" in output
