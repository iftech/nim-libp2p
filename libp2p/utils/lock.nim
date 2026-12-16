# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import chronos

export AsyncLock

template withLock*(a: AsyncLock, body: untyped) =
  ## Acquires the given lock, executes the statements in body and
  ## releases the lock after the statements finish executing.
  await a.acquire()
  try:
    body
  finally:
    when compiles(a.release2()):
      a.release2()
    else:
      try:
        a.release()
      except AsyncLockError as exc:
        raiseAssert "AsyncLock release failed: " & exc.msg
