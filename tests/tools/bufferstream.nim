# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import chronos
import ../../libp2p/stream/[chronosstream, bufferstream, lpstream]

type
  WriteHandler* = proc(data: sink seq[byte]): Future[void] {.
    async: (raises: [CancelledError, LPStreamError])
  .}

  TestBufferStream* = ref object of BufferStream
    writeHandler*: WriteHandler

  ReadSignallingStream* = ref object of BufferStream
    reads*: AsyncQueue[int]

method write*(
    s: TestBufferStream, msg: sink seq[byte]
): Future[void] {.async: (raises: [CancelledError, LPStreamError], raw: true).} =
  s.writeHandler(move(msg))

method getWrapped*(s: TestBufferStream): Connection =
  nil

proc new*(T: typedesc[TestBufferStream], writeHandler: WriteHandler): T =
  let testBufferStream = T(writeHandler: writeHandler)
  testBufferStream.initStream()
  testBufferStream

method readOnce*(
    s: ReadSignallingStream, pbytes: pointer, nbytes: int
): Future[int] {.async: (raises: [CancelledError, LPStreamError]).} =
  let reading = procCall BufferStream(s).readOnce(pbytes, nbytes)
  await s.reads.addLast(nbytes)
  return await reading

proc noopWrite*(
    data: sink seq[byte]
) {.async: (raises: [CancelledError, LPStreamError]).} =
  ## Drops the data.
  discard

proc new*(T: typedesc[TestBufferStream]): T =
  ## Creates an open stream that drops each write.
  T.new(noopWrite)

proc failOnWrite*(T: typedesc[TestBufferStream], reason: string): T =
  ## Creates an open stream that fails the test with `reason` on a write.
  T.new(
    proc(data: sink(seq[byte])) {.async: (raises: [CancelledError, LPStreamError]).} =
      raiseAssert reason
  )

type
  RecordingStream* = ref object of TestBufferStream
    ## Keeps each write in order. Reads come from `pushData`.
    writes*: seq[seq[byte]]

  ReplyStream* = ref object of TestBufferStream
    ## Each write goes to `replies`, so a test reads what a handler sent.
    replies*: BufferStream

method write*(
    s: RecordingStream, msg: sink seq[byte]
): Future[void] {.async: (raises: [CancelledError, LPStreamError]).} =
  ## Appends `msg` to `writes`.
  s.writes.add(msg)

method write*(
    s: ReplyStream, msg: sink seq[byte]
): Future[void] {.async: (raises: [CancelledError, LPStreamError]).} =
  ## Pushes `msg` to `replies`.
  await s.replies.pushData(msg)

proc new*(T: typedesc[RecordingStream]): T =
  ## Creates an open stream with no writes.
  let stream = T()
  stream.initStream()
  stream

proc new*(T: typedesc[ReplyStream]): T =
  ## The caller closes `replies`, because a close clears the data that no one read.
  let stream = T(replies: BufferStream.new())
  stream.initStream()
  stream
