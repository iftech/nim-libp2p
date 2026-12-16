# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import pkg/chronos
import connection, bufferstream
import ../utils/lock

export connection

export Future

type
  WriteHandler = proc(data: sink seq[byte]): Future[void] {.
    async: (raises: [CancelledError, LPStreamError])
  .}

  BridgeStream* = ref object of BufferStream
    writeHandler: WriteHandler
    closeHandler: proc(): Future[void] {.async: (raises: []).}
    writeLock: AsyncLock

method write*(
    s: BridgeStream, msg: sink seq[byte]
): Future[void] {.async: (raises: [CancelledError, LPStreamError]).} =
  if s.writeLock.isNil:
    await s.writeHandler(move(msg))
  else:
    s.writeLock.withLock:
      await s.writeHandler(move(msg))

method closeImpl*(s: BridgeStream): Future[void] {.async: (raises: [], raw: true).} =
  if not isNil(s.closeHandler):
    discard s.closeHandler()

  procCall BufferStream(s).closeImpl()

method getWrapped*(s: BridgeStream): Connection =
  nil

proc bridgedConnections*(
    closeTogether: bool = true,
    dirA = Direction.In,
    dirB = Direction.In,
    serializeWrites = false,
): (BridgeStream, BridgeStream) =
  let connA = BridgeStream()
  let connB = BridgeStream()
  connA.dir = dirA
  connB.dir = dirB
  if serializeWrites:
    connA.writeLock = newAsyncLock()
    connB.writeLock = newAsyncLock()
  connA.initStream()
  connB.initStream()

  connA.writeHandler = proc(
      data: sink seq[byte]
  ) {.async: (raises: [CancelledError, LPStreamError], raw: true).} =
    connB.pushData(move(data))
  connB.writeHandler = proc(
      data: sink seq[byte]
  ) {.async: (raises: [CancelledError, LPStreamError], raw: true).} =
    connA.pushData(move(data))

  if closeTogether:
    connA.closeHandler = proc(): Future[void] {.async: (raises: []).} =
      await noCancel connB.close()
    connB.closeHandler = proc(): Future[void] {.async: (raises: []).} =
      await noCancel connA.close()

  return (connA, connB)
