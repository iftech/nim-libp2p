# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Frame delivery and subscription-scoped writes, independent of reconciliation.

{.push raises: [], gcsafe.}

import chronos
import ../../stream/connection, ../../results, ../../utils/lock
import ./[messages, shard]

const
  WaggleInvalidDataCause* = "Invalid Waggle data"
  WaggleWriteFailedCause* = "Waggle write failed"
  WaggleMessageTooLongCause* = "Waggle message exceeds maximum length"

type
  PiecesHandler* = proc(peer: PeerId, topicId: TopicId, msg: ObjectPieces) {.
    async: (raises: [CancelledError]), gcsafe
  .}

  PieceSender* = ref object
    stream: Stream
    lock: AsyncLock
    maxMessageSize: int

proc newPieceSender*(stream: Stream, maxMessageSize: int): PieceSender =
  PieceSender(stream: stream, lock: newAsyncLock(), maxMessageSize: maxMessageSize)

proc retire*(sender: PieceSender) =
  # A stored event must not retain a closed stream or its connection.
  if sender != nil:
    sender.stream = nil

func isRetired(sender: PieceSender): bool =
  sender == nil or sender.stream == nil

proc send*(
    target: PieceSender, msg: ObjectPieces
): Future[LPResult[bool]] {.async: (raises: [CancelledError]).} =
  ## Write to this subscription only. A retired sender returns ok(false).
  ## Concurrent writes serialize. Cancellation during a write resets the stream.
  if target.isRetired():
    return ok(false)
  if msg.encodedSize() > target.maxMessageSize:
    return err(WaggleMessageTooLongCause)
  target.lock.withLock:
    let stream = target.stream
    if stream == nil or stream.closed:
      return ok(false)
    try:
      await stream.writeLp(msg.encode())
    except CancelledError as exc:
      await noCancel stream.reset()
      raise exc
    except LPStreamError as exc:
      await noCancel stream.reset()
      return err(exc, WaggleWriteFailedCause)
    return ok(true)

proc readPieces*(
    stream: Stream, topicId: TopicId, handler: PiecesHandler, maxMessageSize: int
): Future[LPResult[void]] {.async: (raises: [CancelledError, LPStreamError]).} =
  while true:
    let decoded = ObjectPieces.decode(await stream.readLp(maxMessageSize))
    if decoded.isErr:
      return err(decoded.error, WaggleInvalidDataCause)
    await handler(stream.peerId, topicId, decoded.get())
