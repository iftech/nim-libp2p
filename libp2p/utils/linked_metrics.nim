# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

when defined(metrics):
  import std/[locks, times, strutils]
  import metrics

  type LegacySample = ref object of Collector
    source: Counter
    sampleName: string

  type LegacyHistogram = ref object of Collector
    source: Histogram

  type LegacyMetric = ref object of Collector
    source: SimpleCollector
    suffixes: seq[string]

  method collect(alias: LegacyMetric, output: MetricHandler) {.raises: [].} =
    proc forward(
        name: string,
        value: float64,
        labels, labelValues: openArray[string],
        timestamp: Time,
    ) {.gcsafe, raises: [].} =
      for suffix in alias.suffixes:
        if name == alias.source.name & suffix:
          output(alias.name & suffix, value, labels, labelValues, timestamp)
          break

    alias.source.collect(forward)

  proc declareLegacyMetric*(
      source: Counter or Gauge, name: string, registry = defaultRegistry
  ) {.raises: [RegistrationError].} =
    when source is Counter:
      const kind = "counter"
      let suffixes = @["_total", "_created"]
    else:
      const kind = "gauge"
      let suffixes = @[""]
    let alias = LegacyMetric(
      name: name,
      help: source.help.replace("# HELP " & source.name & " ", "# HELP " & name & " "),
      typ: "# TYPE " & name & " " & kind & "\n",
      labels: source.labels,
      source: source,
      suffixes: suffixes,
    )
    alias.lock.initLock()
    alias.register(registry)

  method collect(alias: LegacyHistogram, output: MetricHandler) {.raises: [].} =
    proc forward(
        name: string,
        value: float64,
        labels, labelValues: openArray[string],
        timestamp: Time,
    ) {.gcsafe, raises: [].} =
      for suffix in ["_bucket", "_sum", "_count", "_created"]:
        if name == alias.source.name & suffix:
          output(alias.name & suffix, value, labels, labelValues, timestamp)
          break

    alias.source.collect(forward)

  proc declareLegacyHistogram*(
      source: Histogram, name: string, registry = defaultRegistry
  ) {.raises: [RegistrationError].} =
    ## Export the same histogram samples under their previous family name.
    let alias = LegacyHistogram(
      name: name,
      help: source.help.replace("# HELP " & source.name & " ", "# HELP " & name & " "),
      typ: "# TYPE " & name & " histogram\n",
      labels: source.labels,
      source: source,
    )
    alias.lock.initLock()
    alias.register(registry)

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

  template declareLegacyHistogram*(
      source: untyped, name: untyped, registry: untyped = nil
  ) =
    discard

  template declareLegacyMetric*(
      source: untyped, name: untyped, registry: untyped = nil
  ) =
    discard
