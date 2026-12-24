# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

when defined(metrics):
  import pkg/[chronos, metrics]

template observeDuration*(collector, started: untyped, labelValues: untyped = []) =
  ## Observe the time since `started` in seconds using the monotonic clock.
  when defined(metrics) and collector is not IgnoredCollector:
    collector.observe(
      (Moment.now() - started).nanoseconds.float64 / 1_000_000_000.0, labelValues
    )
