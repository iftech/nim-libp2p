# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import chronos
import std/tables

type
  MulticastLimit = object
    pending: bool
    nextResponse: Moment

  MulticastLimits* = object
    families: array[bool, MulticastLimit]

  InterfaceLimits* = object
    entries: Table[uint32, ref MulticastLimits]

  InboundLimits* = object
    entries: Table[uint32, Moment]

proc newInterfaceLimits*(): ref InterfaceLimits =
  new(InterfaceLimits)

proc newInboundLimits*(): ref InboundLimits =
  new(InboundLimits)

proc get*(limits: ref InterfaceLimits, index: uint32): ref MulticastLimits =
  var entry = limits.entries.getOrDefault(index)
  if entry.isNil:
    entry = new(MulticastLimits)
    limits.entries[index] = entry
  return entry

proc prune*(limits: ref InterfaceLimits, indices: openArray[uint32], now: Moment) =
  var removed: seq[uint32]
  for index, entry in limits.entries.pairs:
    # Keep in-flight replies and cooldowns across transient interface/socket loss.
    if index notin indices and not entry.families[false].pending and
        not entry.families[true].pending and now >= entry.families[false].nextResponse and
        now >= entry.families[true].nextResponse:
      removed.add(index)
  for index in removed:
    limits.entries.del(index)

proc clear*(limits: ref InterfaceLimits) =
  limits.entries.clear()

proc acquire*(limits: var MulticastLimits, ipv6: bool, now: Moment): bool =
  if limits.families[ipv6].pending or now < limits.families[ipv6].nextResponse:
    return false
  limits.families[ipv6].pending = true
  true

proc finish*(
    limits: var MulticastLimits, ipv6: bool, sent: bool, now: Moment, interval: Duration
) =
  if sent:
    limits.families[ipv6].nextResponse = now + interval
  limits.families[ipv6].pending = false

proc acquire*(
    limits: ref InboundLimits, index: uint32, now: Moment, interval: Duration
): bool =
  if interval <= ZeroDuration:
    return true
  if limits.entries.hasKey(index) and now < limits.entries[index]:
    return false
  limits.entries[index] = now + interval
  true

proc prune*(limits: ref InboundLimits, indices: openArray[uint32], now: Moment) =
  var removed: seq[uint32]
  for index, nextAccept in limits.entries.pairs:
    if index notin indices and now >= nextAccept:
      removed.add(index)
  for index in removed:
    limits.entries.del(index)

proc clear*(limits: ref InboundLimits) =
  limits.entries.clear()
