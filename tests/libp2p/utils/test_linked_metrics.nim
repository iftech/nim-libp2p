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

suite "legacy metric aliases":
  test "forwards counter and gauge samples":
    let registry = newRegistry()
    let bytes = newCounter("linked_sent_bytes", "sent bytes", ["kind"], registry)
    declareLegacyMetric(bytes, "linked_bytes_sent", registry)
    bytes.inc(5, ["one"])
    let size = newGauge("linked_max_bytes", "maximum bytes", registry = registry)
    declareLegacyMetric(size, "linked_bytes_max", registry)
    size.set(7)
    let output = registry.toText()
    for name in ["linked_sent_bytes", "linked_bytes_sent"]:
      check "# HELP " & name & " sent bytes" in output
      check "# TYPE " & name & " counter" in output
      check name & "_total{kind=\"one\"} 5" in output
      check name & "_created{kind=\"one\"}" in output
    for name in ["linked_max_bytes", "linked_bytes_max"]:
      check "# HELP " & name & " maximum bytes" in output
      check "# TYPE " & name & " gauge" in output
      check name & " 7" in output

suite "legacy histogram aliases":
  test "forwards histogram samples and labels":
    let registry = newRegistry()
    let sizes = newHistogram(
      "linked_size_bytes", "size in bytes", ["kind"], registry, [1.0, 10.0]
    )
    declareLegacyHistogram(sizes, "linked_size", registry)
    sizes.observe(2, ["one"])
    sizes.observe(8, ["one"])
    sizes.observe(1, ["two"])
    let output = registry.toText()
    for name in ["linked_size_bytes", "linked_size"]:
      check "# TYPE " & name & " histogram" in output
      check name & "_sum{kind=\"one\"} 10" in output
      check name & "_count{kind=\"one\"} 2" in output
      check name & "_bucket{kind=\"one\",le=\"10.0\"} 2" in output
      check name & "_count{kind=\"two\"} 1" in output
      check name & "_created{kind=\"one\"}" in output
