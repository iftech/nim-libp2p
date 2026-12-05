# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos
import ../../../libp2p/[results, utils/blockingpool]
import ../../tools/[unittest]

type SumJob = object
  buf: SharedBuf
  sum: int

proc sumBytes(job: var SumJob): bool {.nimcall, gcsafe, raises: [].} =
  for b in toSeq(job.buf):
    job.sum += int(b)
  true

suite "SharedBuf":
  test "round-trip":
    let src = @[byte 1, 2, 3, 4, 5]
    var buf = SharedBuf.alloc(len(src))
    defer:
      buf.free()
    buf.copyFrom(src)
    check:
      len(buf) == len(src)
      buf.toSeq() == src

  test "empty buffer":
    var buf = SharedBuf.alloc(0)
    buf.copyFrom(newSeq[byte]())
    check:
      buf.data.isNil()
      len(buf.toSeq()) == 0
    buf.free()

  test "free resets the buffer":
    var buf = SharedBuf.alloc(1)
    buf.free()
    check:
      buf.data.isNil()
      len(buf) == 0
    buf.free()

  test "copyFrom rejects a source of another length":
    var buf = SharedBuf.alloc(3)
    defer:
      buf.free()
    var empty = SharedBuf.alloc(0)
    expect AssertionDefect:
      buf.copyFrom(@[byte 1, 2])
    expect AssertionDefect:
      empty.copyFrom(@[byte 1])

  asyncTest "worker reads a SharedBuf inside a pool payload":
    let pool = BlockingPool[SumJob].new(sumBytes)
    var buf = SharedBuf.alloc(3)
    defer:
      buf.free()
    buf.copyFrom(@[byte 1, 2, 3])

    let res = await pool.submit(SumJob(buf: buf))
    check res == LPResult[SumJob].ok(SumJob(buf: buf, sum: 6))

    await pool.stop()
