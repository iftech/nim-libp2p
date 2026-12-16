# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## `Perf <https://github.com/libp2p/specs/blob/master/perf/perf.md>`_ protocol specification

import chronos, chronicles, sequtils
import stew/endians2
import ./core, ../../stream/connection

export Duration, Future, Stream

logScope:
  topics = "libp2p perf"

type Stats* = object
  isFinal*: bool
  uploadBytes*: uint
  downloadBytes*: uint
  duration*: Duration

type PerfClient* = ref object
  stats: Stats

proc new*(T: typedesc[PerfClient]): T =
  return T()

proc currentStats*(p: PerfClient): Stats =
  return p.stats

proc perf*(
    p: PerfClient, stream: Stream, sizeToWrite: uint64 = 0, sizeToRead: uint64 = 0
): Future[Duration] {.async: (raises: [CancelledError, LPStreamError]).} =
  trace "starting performance benchmark", stream, sizeToWrite, sizeToRead

  p.stats = Stats()

  try:
    var
      size = sizeToWrite
      buf: array[PerfSize, byte]

    let start = Moment.now()

    await stream.write(toSeq(toBytesBE(sizeToRead)))
    while size > 0:
      let toWrite = min(size, PerfSize)
      await stream.write(buf[0 ..< toWrite])
      size -= toWrite.uint

      # set stats using copy value to avoid race condition
      var statsCopy = p.stats
      statsCopy.duration = Moment.now() - start
      statsCopy.uploadBytes += toWrite.uint
      p.stats = statsCopy

    # Close write side of the stream (half-close) to signal EOF to server
    await stream.closeWrite()

    size = sizeToRead

    while size > 0:
      let toRead = min(size, PerfSize)
      await stream.readExactly(addr buf[0], toRead.int)
      size = size - toRead.uint

      # set stats using copy value to avoid race condition
      var statsCopy = p.stats
      statsCopy.duration = Moment.now() - start
      statsCopy.downloadBytes += toRead.uint
      p.stats = statsCopy

    # Close the connection after reading
    await stream.close()
  except CancelledError as e:
    raise e
  except LPStreamError as e:
    raise e
  finally:
    p.stats.isFinal = true

  trace "finishing performance benchmark", duration = p.stats.duration

  return p.stats.duration
