# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import stew/byteutils
import ./opt

const ShortDumpMax = 12
const ShortCollectionMax* = 5
const Ellipsis = "..."

func shortLogBytes(item: openArray[byte]): string =
  if item.len <= ShortDumpMax:
    return item.toHex()

  const
    split = ShortDumpMax div 2
    dumpLen = (ShortDumpMax * 2) + Ellipsis.len
  var s = newStringOfCap(dumpLen)
  s &= item.toOpenArray(0, split - 1).toHex()
  s &= Ellipsis
  s &= item.toOpenArray(item.len - split, item.high).toHex()
  s

func shortLog*(item: seq[byte]): string =
  shortLogBytes(item)

func shortLog*(item: openArray[byte]): string =
  shortLogBytes(item)

func shortLog*(item: string, limit: Natural = ShortDumpMax + Ellipsis.len): string =
  doAssert limit >= 5, "shortLog limit must be at least 5"
  if item.len <= limit:
    return item

  let
    prefixLength = (limit - Ellipsis.len) div 2
    suffixLength = limit - Ellipsis.len - prefixLength
  var s = newStringOfCap(limit)
  s &= item[0 ..< prefixLength]
  s &= Ellipsis
  s &= item[(item.len - suffixLength) .. item.high]
  s

func shortLog*[T](item: Opt[T]): string =
  if item.isNone:
    return "<unset>"

  let value = item.get()
  when compiles(shortLog(value)):
    $shortLog(value)
  else:
    $value

func shortLog*[T](
    items: openArray[T], maxItems = ShortCollectionMax, averageItemLength = ShortDumpMax
): string =
  ## Render a bounded collection preview without falling back to an unbounded
  ## ``$items`` representation. Elements with their own ``shortLog`` overload
  ## retain a useful preview.
  let limit = min(items.len, maxItems)
  var res = newStringOfCap(limit * averageItemLength)
  res.add('[')
  for i in 0 ..< limit:
    if i > 0:
      res.add(", ")
    when compiles(shortLog(items[i])):
      res.add($shortLog(items[i]))
    else:
      res.add($items[i])
  res.add(']')
  if items.len > maxItems:
    res.add("...(+")
    res.add($(items.len - maxItems))
    res.add(" more)")
  res
