# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import metrics

when defined(metrics):
  type LinkedCounter* = object
    current*, legacy*: Counter

  func linkCounters*(current, legacy: Counter): LinkedCounter =
    ## Keep a renamed counter and its historical series in sync on updates.
    LinkedCounter(current: current, legacy: legacy)

  proc incLinked(
      counter: LinkedCounter,
      amount: int64 | float64 = 1,
      labelValues: openArray[string] = [],
  ) =
    counter.current.inc(amount, labelValues)
    counter.legacy.inc(amount, labelValues)

  template inc*(
      counter: LinkedCounter,
      amount: int64 | float64 = 1,
      labelValues: openArray[string] = [],
  ) =
    {.gcsafe.}:
      incLinked(counter, amount, labelValues)

else:
  type LinkedCounter* = object

  template linkCounters*(current, legacy: untyped): LinkedCounter =
    LinkedCounter()

  template inc*(
      counter: LinkedCounter,
      amount: int64 | float64 = 1,
      labelValues: openArray[string] = [],
  ) =
    discard
