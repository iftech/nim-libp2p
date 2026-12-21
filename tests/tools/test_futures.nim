# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos
import ./[unittest, futures]

suite "Test future helpers":
  asyncTest "waitForCancellation stays pending and propagates cancellation":
    var cleanedUp = false
    proc wait() {.async: (raises: [CancelledError]).} =
      try:
        await waitForCancellation()
      finally:
        cleanedUp = true

    let pending = wait()
    # Let the event loop run so helper that completes asynchronously
    # would be detected by the pending check below.
    await sleepAsync(1.milliseconds)
    check not pending.finished()
    await pending.cancelAndWait()
    check pending.cancelled()
    check cleanedUp

  asyncTest "isBlockedAfter observes pending and completed futures":
    let pending = waitForCancellation()
    check await pending.isBlockedAfter(1.milliseconds)
    check not pending.finished()
    await pending.cancelAndWait()

    let completed =
      Future[void].Raising([CancelledError]).init("test_futures.completed")
    completed.complete()
    check not await completed.isBlockedAfter(1.milliseconds)

  asyncTest "isBlockedAfter with cancel cancels only a pending future":
    let pending = waitForCancellation()
    check await pending.isBlockedAfter(1.milliseconds, cancel = true)
    check pending.cancelled()

    let completed =
      Future[void].Raising([CancelledError]).init("test_futures.completedNotCancelled")
    completed.complete()
    check not await completed.isBlockedAfter(1.milliseconds, cancel = true)
    check completed.completed()

  asyncTest "allFuturesRaising propagates a cancelled child":
    let child = waitForCancellation()
    await child.cancelAndWait()
    expect CancelledError:
      await allFuturesRaising(child)
