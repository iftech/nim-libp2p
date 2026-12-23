# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

when defined(metrics):
  import std/times
  import metrics

  type LegacySample = ref object of Collector
    source: Counter
    sampleName: string

  method collect(alias: LegacySample, output: MetricHandler) {.raises: [].} =
    proc forward(
        name: string,
        value: float64,
        labels, labelValues: openArray[string],
        timestamp: Time,
    ) {.gcsafe, raises: [].} =
      if name == alias.sampleName:
        output(alias.name, value, labels, labelValues, timestamp)

    alias.source.collect(forward)

  proc declareLegacyCounter*(source: Counter, registry = defaultRegistry) =
    ## Preserve samples from counters previously declared with a redundant _total.
    ## Metadata for the old base name would shadow the new counter's total.
    for (suffix, kind, help) in [
      ("_total", "counter", "Legacy alias for "),
      ("_created", "gauge", "Legacy creation timestamp for "),
    ]:
      let alias = LegacySample.newCollector(
        source.name & "_total" & suffix,
        help & source.name,
        source.labels,
        registry,
        kind,
      )
      alias.source = source
      alias.sampleName = source.name & suffix

else:
  template declareLegacyCounter*(source: untyped) =
    discard
