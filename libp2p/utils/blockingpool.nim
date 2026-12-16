# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Run blocking calls on worker threads and complete chronos futures on the
## event-loop thread.
##
## - `T` is fixed-size plain data. Variable-size data crosses as a `SharedBuf`
##   inside `T`.
## - The submitter owns each `SharedBuf`: it allocates the buffer before `submit`
##   and frees it after the future completes, also on a `JobDiscarded` error. A
##   cancelled future completes before a worker that took the job returns, so
##   free the buffer of a cancelled job only after `stop` returns.
## - `work` returns true for Done and false for Discarded. Done completes the
##   future with the payload, Discarded completes it with a `JobDiscarded` error.
## - A cancel of the future flips the job to Discarded and completes the future
##   at once. A worker that already took the job runs it to the end and the pool
##   drops the result.
## - `stop` waits for the in-flight jobs and discards the queued ones, then
##   joins the threads and frees the shared heap. Concurrent `stop` callers
##   await the same cleanup, and the event loop stays responsive.
## - Workers spawn on the first `submit`. `start` reopens a stopped pool.
## - Await `stop` before you drop the last reference to a started pool. Else the
##   threads block forever and the shared heap leaks.

{.push raises: [].}

import std/[atomics, locks, tables, typetraits]
import chronos, chronos/threadsync
import ../results

const JobDiscarded* = "Pool job discarded"
  ## Error cause when `work` returned false, the pool stopped, or the job was queued at stop.

type
  SharedBuf* = object
    ## Bytes on the shared heap. Plain data, so it can sit inside a pool payload.
    data*: ptr UncheckedArray[byte]
    size: int

  WorkProc*[T] = proc(payload: var T): bool {.nimcall, gcsafe, raises: [].}

  JobState {.pure.} = enum
    Pending
    Done
    Discarded

  # Workers touch only this shared-heap plain data, never GC'd Nim types.
  Job[T] = object
    next: ptr Job[T]
    state: Atomic[int] # JobState
    payload: T

  SharedState[T] = object
    lock: Lock
    queueHead, queueTail: ptr Job[T]
    completedHead: ptr Job[T] # singly-linked via `next`
    running: Atomic[bool]
    workersRunning: Atomic[int]
    requestSignal, responseSignal: ThreadSignalPtr
    work: WorkProc[T]

  JobFuture[T] = InternalRaisesFuture[LPResult[T], (CancelledError,)]

  SpawnProc[S] = proc(
    worker: var Thread[S], entry: proc(shared: S) {.thread, nimcall.}, shared: S
  ) {.closure, gcsafe, raises: [ResourceExhaustedError].}

  BlockingPoolObj[T] = object
    work: WorkProc[T]
    shared: ptr SharedState[T]
    workers: seq[Thread[ptr SharedState[T]]]
    spawn: SpawnProc[ptr SharedState[T]]
    workerCount: int
    pending: Table[ptr Job[T], JobFuture[T]]
    dispatcherFut: Future[void].Raising([])
    stopFut: Future[void].Raising([])
    stopped: bool

  BlockingPool*[T] = ref BlockingPoolObj[T]

proc alloc*(_: type SharedBuf, size: Natural): SharedBuf =
  ## Allocate `size` bytes on the shared heap; the caller must `free` them.
  if size == 0:
    return SharedBuf()
  SharedBuf(data: cast[ptr UncheckedArray[byte]](allocShared(size)), size: size)

func len*(buf: SharedBuf): int =
  ## Number of bytes in `buf`.
  buf.size

proc copyFrom*(buf: var SharedBuf, src: openArray[byte]) =
  ## Copy `src` into `buf`; `src` must have the length of `buf`.
  doAssert len(src) == buf.size,
    "SharedBuf size mismatch: " & $len(src) & " != " & $buf.size
  if buf.size > 0:
    copyMem(buf.data, unsafeAddr(src[0]), buf.size)

func toSeq*(buf: SharedBuf): seq[byte] =
  ## Copy the bytes of `buf` into a new seq.
  var bytes = newSeq[byte](buf.size)
  if buf.size > 0:
    copyMem(addr(bytes[0]), buf.data, buf.size)
  bytes

proc free*(buf: var SharedBuf) =
  ## Release the bytes of `buf`. A second call does nothing.
  if not buf.data.isNil():
    deallocShared(buf.data)
  buf = SharedBuf()

proc spawnThread[S](
    worker: var Thread[S], entry: proc(shared: S) {.thread, nimcall.}, shared: S
) {.raises: [ResourceExhaustedError].} =
  createThread(worker, entry, shared)

proc settle[T](job: ptr Job[T], state: JobState) =
  var expected = ord(JobState.Pending)
  discard job.state.compareExchange(expected, ord(state))

proc destroy[T](shared: ptr SharedState[T]) =
  if not shared[].requestSignal.isNil:
    discard shared[].requestSignal.close()
  if not shared[].responseSignal.isNil:
    discard shared[].responseSignal.close()
  deinitLock(shared[].lock)
  deallocShared(shared)

proc workerLoop[T](shared: ptr SharedState[T]) {.thread.} =
  {.cast(gcsafe).}:
    while shared[].running.load():
      discard shared[].requestSignal.waitSync()
      while true:
        var
          job: ptr Job[T]
          more = false
        withLock shared[].lock:
          if shared[].running.load():
            job = shared[].queueHead
            if not job.isNil:
              shared[].queueHead = job.next
              if shared[].queueHead.isNil:
                shared[].queueTail = nil
              more = not shared[].queueHead.isNil
        if job.isNil:
          break

        # The eventfd coalesces fires, so hand the rest of the queue to an idle worker.
        if more:
          discard shared[].requestSignal.fireSync()

        if JobState(job.state.load()) == JobState.Pending:
          let done = shared[].work(job.payload)
          job.settle(if done: JobState.Done else: JobState.Discarded)

        withLock shared[].lock:
          job.next = shared[].completedHead
          shared[].completedHead = job
        discard shared[].responseSignal.fireSync()

    # Wake the next idle worker, then tell the loop this worker is gone.
    discard shared[].requestSignal.fireSync()
    discard shared[].workersRunning.fetchSub(1)
    discard shared[].responseSignal.fireSync()

proc finishRequest[T](p: BlockingPool[T], job: ptr Job[T]) =
  ## Complete the future of `job` unless cancelled, then free `job`. Loop thread only.
  var fut: JobFuture[T]
  if p.pending.pop(job, fut):
    if not fut.finished():
      let res =
        if JobState(job.state.load()) == JobState.Done:
          LPResult[T].ok(job.payload)
        else:
          LPResult[T].err(LPResultError.init(JobDiscarded))
      fut.complete(res)
  deallocShared(job)

proc finishRequests[T](p: BlockingPool[T], head: ptr Job[T]) =
  var cur = head
  while not cur.isNil:
    let job = cur
    cur = job.next
    p.finishRequest(job)

proc drainCompleted[T](p: BlockingPool[T]) =
  let shared = p.shared
  var head: ptr Job[T]
  withLock shared[].lock:
    head = shared[].completedHead
    shared[].completedHead = nil
  p.finishRequests(head)

template awaitPoolFuture(future: typed): untyped =
  # Bind error propagation here so generic callers do not need to import Chronos.
  let pending = future
  discard awaitne(pending)
  type PendingFuture = typeof(pending)
  chronos.internalRaiseIfError(pending, PendingFuture.E, pending)
  when PendingFuture.T isnot void:
    chronos.value(pending)

proc nonCancellable(future: Future[void].Raising([])): Future[void].Raising([]) =
  noCancel(future)

proc dispatchLoop[T](p: BlockingPool[T]) {.async: (raises: []).} =
  while not p.stopped:
    try:
      awaitPoolFuture(p.shared[].responseSignal.wait())
    except AsyncError, CancelledError:
      continue
    p.drainCompleted()

proc startWorkers[T](p: BlockingPool[T]): LPResult[void] =
  # Allocate workers lazily so unused pools consume no threads.
  if not p.shared.isNil:
    return ok()

  let shared = cast[ptr SharedState[T]](allocShared0(sizeof(SharedState[T])))
  initLock(shared[].lock)
  shared[].running.store(true)
  shared[].workersRunning.store(0)
  shared[].work = p.work
  shared[].requestSignal = ThreadSignalPtr.new().valueOr:
    shared.destroy()
    return err(error, "Failed to create request signal")
  shared[].responseSignal = ThreadSignalPtr.new().valueOr:
    shared.destroy()
    return err(error, "Failed to create response signal")

  # createThread hands pthread the Thread address, so spawn into the final
  # storage and never resize it while threads run.
  p.workers = newSeq[Thread[ptr SharedState[T]]](p.workerCount)
  var started = 0
  try:
    for i in 0 ..< p.workers.len:
      p.spawn(p.workers[i], workerLoop[T], shared)
      discard shared[].workersRunning.fetchAdd(1)
      inc started
  except ResourceExhaustedError as e:
    shared[].running.store(false)
    discard shared[].requestSignal.fireSync()
    joinThreads(p.workers.toOpenArray(0, started - 1))
    p.workers = @[]
    shared.destroy()
    return err(e, "Failed to spawn pool worker")

  p.shared = shared
  p.dispatcherFut = p.dispatchLoop()
  ok()

proc new*[T](_: type BlockingPool[T], work: WorkProc[T], workers = 2): BlockingPool[T] =
  ## Create a pool which starts `workers` threads running `work` on first use.
  when not supportsCopyMem(T):
    {.error: "BlockingPool payload must be plain data".}
  doAssert workers >= 1
  doAssert not work.isNil
  BlockingPool[T](
    work: work, workerCount: workers, spawn: spawnThread[ptr SharedState[T]]
  )

func isStopped*[T](p: BlockingPool[T]): bool =
  p.stopped

proc submit*[T](
    p: BlockingPool[T], payload: T
): Future[LPResult[T]] {.async: (raises: [CancelledError]).} =
  ## Run `work` on a copy of `payload`; a stopped pool returns `JobDiscarded`.
  if p.stopped:
    return err(LPResultError.init(JobDiscarded))

  ?p.startWorkers()

  let
    shared = p.shared
    job = cast[ptr Job[T]](allocShared0(sizeof(Job[T])))
    fut = JobFuture[T].init("blockingpool.submit")
  job.payload = payload
  job.state.store(ord(JobState.Pending))

  proc cancellation(udata: pointer) {.gcsafe, raises: [].} =
    job.settle(JobState.Discarded)

  chronos.`cancelCallback=`(fut, cancellation)
  p.pending[job] = fut

  withLock shared[].lock:
    if shared[].queueTail.isNil:
      shared[].queueHead = job
    else:
      shared[].queueTail.next = job
    shared[].queueTail = job
  discard shared[].requestSignal.fireSync()

  return awaitPoolFuture(fut)

proc start*[T](p: BlockingPool[T]) =
  ## Reopen a stopped pool. Workers spawn on the next `submit`.
  if p.shared.isNil:
    p.stopped = false
    p.stopFut = nil

proc stopWorkers[T](p: BlockingPool[T]) {.async: (raises: []).} =
  p.stopped = true

  if p.shared.isNil:
    return

  let shared = p.shared
  withLock shared[].lock:
    shared[].running.store(false)
  discard shared[].requestSignal.fireSync()

  # Stop the dispatcher before using its signal to await worker exits.
  if not p.dispatcherFut.isNil:
    discard shared[].responseSignal.fireSync()
    awaitPoolFuture(nonCancellable(p.dispatcherFut))
    p.dispatcherFut = nil

  # Each worker fires responseSignal after the decrement, so the wait yields.
  while shared[].workersRunning.load() > 0:
    try:
      awaitPoolFuture(shared[].responseSignal.wait())
    except AsyncError, CancelledError:
      continue
    p.drainCompleted()

  # All workers have exited, so joining only releases their thread handles.
  joinThreads(p.workers)

  # No worker remains: finish completed jobs and discard the queue.
  p.drainCompleted()
  p.finishRequests(shared[].queueHead)
  shared.destroy()
  p.shared = nil
  p.workers = @[]

proc stop*[T](p: BlockingPool[T]) {.async: (raises: []).} =
  ## Wait for in-flight jobs, discard queued jobs, and release workers.
  if p.stopFut.isNil:
    p.stopFut = p.stopWorkers()
  awaitPoolFuture(nonCancellable(p.stopFut))
