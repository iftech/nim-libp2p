# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[atomics, importutils, sequtils, tables]
import chronos, chronos/threadsync
import ../../../libp2p/[results, utils/blockingpool]
import ../../tools/[unittest]

const
  ReleasePoll = 5.milliseconds
  MaxReleasePolls = 400
  StopProbe = 10.milliseconds
  ConcurrentJobs = 16
  StopWorkers = 2
  QueuedJobs = 4
  SpawnWorkers = 3
  ReopenCycles = 2
  SpawnFailure = "test spawn failure"

type
  Gate = object
    entered, release: ThreadSignalPtr
    stalls, enteredCount, runs: Atomic[int]
    released, stallTimedOut: Atomic[bool]

  TestJob = object
    gate: ptr Gate
    input, output: int

proc gatedWork(job: var TestJob): bool {.nimcall, gcsafe, raises: [].} =
  let gate = job.gate
  discard gate[].runs.fetchAdd(1)
  if gate[].stalls.fetchSub(1) > 0:
    discard gate[].enteredCount.fetchAdd(1)
    discard gate[].entered.fireSync()
    for _ in 0 ..< MaxReleasePolls:
      if gate[].released.load():
        break
      discard gate[].release.waitSync(ReleasePoll)
    if not gate[].released.load():
      gate[].stallTimedOut.store(true)
  job.output = job.input * 2
  job.input >= 0

proc newGate(stalls = 0): ptr Gate =
  let gate = cast[ptr Gate](allocShared0(sizeof(Gate)))
  gate[].entered = ThreadSignalPtr.new().expect("create worker-entered signal")
  gate[].release = ThreadSignalPtr.new().expect("create worker-release signal")
  gate[].stalls.store(stalls)
  gate

proc releaseWorkers(gate: ptr Gate) =
  gate[].released.store(true)
  discard gate[].release.fireSync()

template free(gate: ptr Gate) =
  # A template so the check fails the test that owns the gate.
  check not gate[].stallTimedOut.load()
  discard gate[].entered.close()
  discard gate[].release.close()
  deallocShared(gate)

proc waitEntered(gate: ptr Gate, count: int) {.async.} =
  while gate[].enteredCount.load() < count:
    await gate[].entered.wait()

func job(gate: ptr Gate, input: int): TestJob =
  TestJob(gate: gate, input: input)

func doubled(job: TestJob): LPResult[TestJob] =
  ok(TestJob(gate: job.gate, input: job.input, output: job.input * 2))

proc failingSpawn[S](failAt: int): auto =
  var calls = 0
  proc spawn(
      worker: var Thread[S], entry: proc(shared: S) {.thread, nimcall.}, shared: S
  ) {.closure, gcsafe, raises: [ResourceExhaustedError].} =
    let index = calls
    inc calls
    if index == failAt:
      raise newException(ResourceExhaustedError, SpawnFailure)
    createThread(worker, entry, shared)

  spawn

func newPool(workers: int): BlockingPool[TestJob] =
  BlockingPool[TestJob].new(gatedWork, workers)

privateAccess(BlockingPool[TestJob])

suite "BlockingPool":
  teardown:
    checkTrackers()

  asyncTest "submit completes with the work output":
    let gate = newGate()
    let pool = newPool(workers = 2)
    defer:
      await pool.stop()
      gate.free()

    let input = gate.job(21)
    check (await pool.submit(input)) == input.doubled()

  asyncTest "work that returns false completes with JobDiscarded":
    let gate = newGate()
    let pool = newPool(workers = 2)
    defer:
      await pool.stop()
      gate.free()

    let res = await pool.submit(gate.job(-1))
    check res.isErr()
    check res.error == JobDiscarded

  asyncTest "more concurrent submits than workers all complete":
    let gate = newGate()
    let pool = newPool(workers = 2)
    defer:
      await pool.stop()
      gate.free()

    let inputs = (0 ..< ConcurrentJobs).mapIt(gate.job(it))
    let futures = inputs.mapIt(pool.submit(it))
    for i, fut in futures:
      check (await fut) == inputs[i].doubled()
    check gate[].runs.load() == ConcurrentJobs

  asyncTest "cancel before a worker takes the job skips the work":
    let gate = newGate(stalls = 1)
    let pool = newPool(workers = 1)
    defer:
      gate.releaseWorkers()
      await pool.stop()
      gate.free()

    let first = gate.job(1)
    let inFlight = pool.submit(first)
    await gate.waitEntered(1)
    let queued = pool.submit(gate.job(2))
    await queued.cancelAndWait()
    check queued.cancelled()

    gate.releaseWorkers()
    check (await inFlight) == first.doubled()
    # One worker runs the queue in order, so the cancelled job is gone before this one ends.
    let last = gate.job(3)
    check (await pool.submit(last)) == last.doubled()
    check gate[].runs.load() == 2
    check len(pool.pending) == 0

  asyncTest "cancel while the worker runs drops the result":
    let gate = newGate(stalls = 1)
    let pool = newPool(workers = 1)
    defer:
      gate.releaseWorkers()
      await pool.stop()
      gate.free()

    let inFlight = pool.submit(gate.job(1))
    await gate.waitEntered(1)
    await inFlight.cancelAndWait()
    check inFlight.cancelled()

    gate.releaseWorkers()
    let next = gate.job(2)
    check (await pool.submit(next)) == next.doubled()
    check gate[].runs.load() == 2
    check len(pool.pending) == 0

  asyncTest "cancel after the worker finishes keeps the result":
    let gate = newGate()
    let pool = newPool(workers = 1)
    defer:
      await pool.stop()
      gate.free()

    let input = gate.job(1)
    let fut = pool.submit(input)
    check (await fut) == input.doubled()
    await fut.cancelAndWait()
    check fut.completed()
    check fut.value() == input.doubled()

  asyncTest "stop finishes in-flight jobs and discards queued jobs":
    let gate = newGate(stalls = StopWorkers)
    let pool = newPool(workers = StopWorkers)
    defer:
      gate.releaseWorkers()
      await pool.stop()
      gate.free()

    let inFlightJobs = (0 ..< StopWorkers).mapIt(gate.job(it))
    let inFlight = inFlightJobs.mapIt(pool.submit(it))
    await gate.waitEntered(len(inFlightJobs))
    let queued = (0 ..< QueuedJobs).mapIt(pool.submit(gate.job(StopWorkers + it)))

    let closing = pool.stop()
    # The timer fires while stop waits on the stalled workers, so the loop stays responsive.
    await sleepAsync(StopProbe)
    check not closing.finished()

    gate.releaseWorkers()
    await closing
    for i, fut in inFlight:
      check (await fut) == inFlightJobs[i].doubled()
    for fut in queued:
      let res = await fut
      check res.isErr()
      check res.error == JobDiscarded
    check gate[].runs.load() == len(inFlightJobs)
    check:
      pool.isStopped()
      pool.shared.isNil()
      len(pool.workers) == 0
      len(pool.pending) == 0

  asyncTest "concurrent stop callers share one stopFut":
    let gate = newGate(stalls = 1)
    let pool = newPool(workers = 1)
    defer:
      gate.releaseWorkers()
      await pool.stop()
      gate.free()

    let input = gate.job(1)
    let inFlight = pool.submit(input)
    await gate.waitEntered(1)

    let first = pool.stop()
    let stopFut = pool.stopFut
    let second = pool.stop()
    check:
      not stopFut.isNil()
      pool.stopFut == stopFut
      not first.finished()
      not second.finished()

    gate.releaseWorkers()
    await first
    await second
    check stopFut.completed()
    check (await inFlight) == input.doubled()

  asyncTest "submit after stop returns JobDiscarded until start":
    let gate = newGate()
    let pool = newPool(workers = StopWorkers)
    defer:
      await pool.stop()
      gate.free()

    await pool.stop()
    let res = await pool.submit(gate.job(0))
    check res.isErr()
    check res.error == JobDiscarded

    for cycle in 1 .. ReopenCycles:
      pool.start()
      check:
        not pool.isStopped()
        pool.stopFut.isNil()
      let input = gate.job(cycle)
      check (await pool.submit(input)) == input.doubled()
      await pool.stop()
      check:
        pool.isStopped()
        pool.shared.isNil()
        len(pool.workers) == 0
    check gate[].runs.load() == ReopenCycles

  asyncTest "spawn failure returns the error and leaves the pool reusable":
    let gate = newGate()
    let pool = newPool(workers = SpawnWorkers)
    defer:
      await pool.stop()
      gate.free()

    let input = gate.job(1)
    for index in 0 ..< SpawnWorkers:
      checkpoint "spawn fails at worker " & $index
      pool.spawn = failingSpawn[typeof(pool.shared)](index)
      let res = await pool.submit(input)
      check res.isErr()
      check res.error == "Failed to spawn pool worker: " & SpawnFailure
      check:
        pool.shared.isNil()
        len(pool.workers) == 0
        len(pool.pending) == 0

    pool.spawn = failingSpawn[typeof(pool.shared)](SpawnWorkers)
    check (await pool.submit(input)) == input.doubled()
    check gate[].runs.load() == 1

  asyncTest "start during a stop in progress keeps the pool stopped":
    let gate = newGate(stalls = 1)
    let pool = newPool(workers = 1)
    defer:
      gate.releaseWorkers()
      await pool.stop()
      gate.free()

    let input = gate.job(1)
    let inFlight = pool.submit(input)
    await gate.waitEntered(1)

    let closing = pool.stop()
    let stopFut = pool.stopFut
    pool.start()
    check:
      pool.isStopped()
      pool.stopFut == stopFut
      not pool.shared.isNil()

    let res = await pool.submit(gate.job(2))
    check res.isErr()
    check res.error == JobDiscarded

    gate.releaseWorkers()
    await closing
    check (await inFlight) == input.doubled()
    check gate[].runs.load() == 1

  asyncTest "stop frees cancelled queued and in-flight jobs":
    let gate = newGate(stalls = 1)
    let pool = newPool(workers = 1)
    defer:
      gate.releaseWorkers()
      await pool.stop()
      gate.free()

    let inFlight = pool.submit(gate.job(1))
    await gate.waitEntered(1)
    let queued = pool.submit(gate.job(2))
    await inFlight.cancelAndWait()
    await queued.cancelAndWait()

    let closing = pool.stop()
    gate.releaseWorkers()
    await closing
    check:
      inFlight.cancelled()
      queued.cancelled()
      gate[].runs.load() == 1
      pool.shared.isNil()
      len(pool.pending) == 0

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
