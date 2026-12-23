# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

when defined(metrics):
  import std/[locks, times]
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

  proc declareLegacyCounter*(
      source: Counter, registry = defaultRegistry
  ) {.raises: [RegistrationError].} =
    ## Preserve samples from counters previously declared with a redundant _total.
    ## Metadata for the old base name would shadow the new counter's total.
    for (suffix, kind, help) in [
      ("_total", "counter", "Legacy alias for "),
      ("_created", "gauge", "Legacy creation timestamp for "),
    ]:
      # newCollector registers immediately. Build from the validated source
      # name and labels so scrapes can only see a fully initialized alias.
      let name = source.name & "_total" & suffix
      let alias = LegacySample(
        name: name,
        help: "# HELP " & name & " " & help & source.name & "\n",
        typ: "# TYPE " & name & " " & kind & "\n",
        labels: source.labels,
        source: source,
        sampleName: source.name & suffix,
      )
      alias.lock.initLock()
      alias.register(registry)

else:
  template declareLegacyCounter*(source: untyped, registry: untyped = nil) =
    discard
