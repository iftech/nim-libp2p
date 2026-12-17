# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/importutils
import sugar
import
  ../../../libp2p/[
    stream/bridgestream,
    stream/bufferstream,
    muxers/yamux/yamux,
    multistream,
    utils/future,
  ]
import ../../tools/unittest

privateAccess(YamuxChannel)

include ../../../libp2p/muxers/yamux/yamux

proc newBlockerFut(): Future[void] {.async: (raises: [], raw: true).} =
  newFuture[void]()

type TimeoutCase = object
  name: string
  inTo: Duration
  outTo: Duration

proc blockedThenClose(
    blocker: Future[void].Raising([]), started: Future[void].Raising([])
): proc(stream: MuxedStream) {.async: (raises: []).} =
  proc(stream: MuxedStream) {.async: (raises: []).} =
    started.complete()
    await blocker
    try:
      await stream.close()
    except CancelledError, LPStreamError:
      return

suite "Yamux":
  teardown:
    checkTrackers()

  template mSetup(
      ws: int = YamuxDefaultWindowSize,
      inTo: Duration = 5.minutes,
      outTo: Duration = 5.minutes,
      startHandlera = true,
      startHandlerb = true,
  ) {.inject.} =
    # A template avoids threadvar for the injected connections and muxers.
    let
      (conna {.inject.}, connb {.inject.}) = bridgedConnections(
        closeTogether = false, dirA = Direction.Out, dirB = Direction.In
      )
      yamuxa {.inject.} =
        Yamux.new(conna, windowSize = ws, inTimeout = inTo, outTimeout = outTo)
      yamuxb {.inject.} =
        Yamux.new(connb, windowSize = ws, inTimeout = inTo, outTimeout = outTo)
    var
      handlera = newFutureCompleted[void]()
      handlerb = newFutureCompleted[void]()

    if startHandlera:
      handlera = yamuxa.handle()
    if startHandlerb:
      handlerb = yamuxb.handle()

    defer:
      await allFutures(
        conna.close(), connb.close(), yamuxa.close(), yamuxb.close(), handlera, handlerb
      )

  suite "Simple Reading/Writing yamux messages":
    asyncTest "Roundtrip of small messages":
      mSetup()

      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        try:
          check (await stream.readLp(100)) == fromHex("1234")
          await stream.writeLp(fromHex("5678"))
        except CancelledError, LPStreamError:
          return
        finally:
          await stream.close()

      let streamA = await yamuxa.newStream()
      check streamA == yamuxa.getStreams()[0]

      await streamA.writeLp(fromHex("1234"))
      check (await streamA.readLp(100)) == fromHex("5678")
      await streamA.close()

    asyncTest "Data after the stream handler returned resets the stream":
      mSetup()

      let handlerDone = newFuture[void]("test_yamux.handlerDone")
      var channelB: YamuxChannel
      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        channelB = YamuxChannel(stream)
        await stream.close()
        handlerDone.complete()

      let streamA = await yamuxa.newStream()
      await streamA.write(fromHex("00"))
      await handlerDone
      await channelB.handlerFut
      check yamuxb.channels.len == 1

      await streamA.write(fromHex("01"))

      await channelB.closedRemotely.wait()
      check channelB.isReset
      check channelB.recvQueue.len == 0
      check channelB.recvWindow == YamuxDefaultWindowSize - 2
      checkUntilTimeoutCustom(1.seconds, 10.millis):
        YamuxChannel(streamA).remoteReset
      await streamA.close()

    asyncTest "Data left unread when the stream handler returns is dropped":
      mSetup()

      var channelB: YamuxChannel
      let handlerStarted = newFuture[void]("test_yamux.handlerStarted")
      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        channelB = YamuxChannel(stream)
        handlerStarted.complete()
        var buf: array[1, byte]
        try:
          discard await stream.readOnce(addr buf[0], buf.len)
        except CancelledError, LPStreamError:
          raiseAssert(getCurrentExceptionMsg())
        await stream.close()

      let streamA = await yamuxa.newStream()
      await streamA.write(fromHex("00010203"))
      await handlerStarted
      await channelB.handlerFut
      check:
        channelB.recvQueue.len == 0
        not channelB.isReset
      await streamA.close()

    asyncTest "Handler returning during a data body read drops the frame":
      mSetup()

      let
        handlerStarted = newBlockerFut()
        handlerBlocker = newBlockerFut()
      var channelB: YamuxChannel
      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        channelB = YamuxChannel(stream)
        handlerStarted.complete()
        await handlerBlocker
        await stream.close()

      let streamA = await yamuxa.newStream()
      await streamA.write(fromHex("00"))
      await handlerStarted
      let header = YamuxHeader.data(channelB.id, 2).encode()
      await conna.write(@header & @[1'u8])
      # Wait until the body read is blocked on its missing second byte.
      checkUntilTimeoutCustom(1.seconds, 10.millis):
        connb.len == 1 and connb.readQueue.empty() and connb.reading
      handlerBlocker.complete()
      await channelB.handlerFut
      check channelB.recvQueue.len == 0

      await conna.write(@[2'u8])
      await channelB.closedRemotely.wait()
      check:
        channelB.isReset
        channelB.recvQueue.len == 0
        channelB.recvWindow == YamuxDefaultWindowSize - 3
      await streamA.close()

    asyncTest "Continuing read after close":
      mSetup()
      let
        readerBlocker = newBlockerFut()
        handlerBlocker = newBlockerFut()
      var numberOfRead = 0
      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        await readerBlocker
        try:
          var buffer: array[25600, byte]
          while (await stream.readOnce(addr buffer[0], 25600)) > 0:
            numberOfRead.inc()
        except CancelledError, LPStreamError:
          return
        finally:
          await stream.close()
        handlerBlocker.complete()

      let streamA = await yamuxa.newStream()
      check streamA == yamuxa.getStreams()[0]

      await wait(streamA.write(newSeq[byte](256000)), 1.seconds) # shouldn't block
      await streamA.close()
      readerBlocker.complete()
      await handlerBlocker
      check:
        numberOfRead == 10

  suite "Window exhaustion":
    asyncTest "Basic exhaustion blocking":
      mSetup()
      let readerBlocker = newBlockerFut()
      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        await readerBlocker
        try:
          var buffer: array[160000, byte]
          discard await stream.readOnce(addr buffer[0], 160000)
        except CancelledError, LPStreamError:
          return
        finally:
          await stream.close()

      let streamA = await yamuxa.newStream()
      check streamA == yamuxa.getStreams()[0]

      await wait(streamA.write(newSeq[byte](YamuxDefaultWindowSize)), 1.seconds)
        # shouldn't block

      let secondWriter = streamA.write(newSeq[byte](20))
      await sleepAsync(10.milliseconds)
      check:
        not secondWriter.finished()

      readerBlocker.complete()
      await secondWriter

      await streamA.close()

    asyncTest "Exhaustion doesn't block other channels":
      mSetup()
      let readerBlocker = newBlockerFut()
      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        await readerBlocker
        try:
          var buffer: array[160000, byte]
          discard await stream.readOnce(addr buffer[0], 160000)
        except CancelledError, LPStreamError:
          return
        finally:
          await stream.close()

      let streamA = await yamuxa.newStream()
      check streamA == yamuxa.getStreams()[0]

      await wait(streamA.write(newSeq[byte](YamuxDefaultWindowSize)), 1.seconds)
        # shouldn't block

      let secondWriter = streamA.write(newSeq[byte](20))
      await sleepAsync(10.milliseconds)

      # Now that the secondWriter is stuck, create a second stream
      # and exchange some data
      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        try:
          check (await stream.readLp(100)) == fromHex("1234")
          await stream.writeLp(fromHex("5678"))
        except CancelledError, LPStreamError:
          return
        finally:
          await stream.close()

      let streamB = await yamuxa.newStream()
      await streamB.writeLp(fromHex("1234"))
      check (await streamB.readLp(100)) == fromHex("5678")
      check:
        not secondWriter.finished()
      readerBlocker.complete()

      await secondWriter
      await streamA.close()
      await streamB.close()

    asyncTest "Can set custom window size":
      mSetup()

      let writerBlocker = newBlockerFut()
      var numberOfRead = 0
      const newWindow = 20
      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        YamuxChannel(stream).maxRecvWindow = newWindow
        try:
          var buffer: array[YamuxDefaultWindowSize, byte]
          while (await stream.readOnce(addr buffer[0], YamuxDefaultWindowSize)) > 0:
            numberOfRead.inc()
          writerBlocker.complete()
        except CancelledError, LPStreamError:
          return
        finally:
          await stream.close()

      let streamA = await yamuxa.newStream()
      check streamA == yamuxa.getStreams()[0]

      # Need to exhaust initial window first
      await wait(streamA.write(newSeq[byte](YamuxDefaultWindowSize)), 1.seconds)
        # shouldn't block
      const extraBytes = 160
      await streamA.write(newSeq[byte](extraBytes))
      await streamA.close()

      await writerBlocker

      # 1 for initial exhaustion + (160 / 20) = 9
      check numberOfRead == 1 + (extraBytes / newWindow).int

    asyncTest "Saturate until reset":
      mSetup()
      let writerBlocker = newBlockerFut()
      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        await writerBlocker
        try:
          var buffer: array[256, byte]
          check:
            (await stream.readOnce(addr buffer[0], 256)) == 0
        except CancelledError, LPStreamError:
          return
        finally:
          await stream.close()

      let streamA = await yamuxa.newStream()
      check streamA == yamuxa.getStreams()[0]

      await streamA.write(newSeq[byte](YamuxDefaultWindowSize))
      let wrFut = collect(newSeq):
        for _ in 0 .. 3:
          streamA.write(newSeq[byte](100000))
      for i in 0 .. 3:
        expect(LPStreamEOFError):
          await wrFut[i]
      writerBlocker.complete()
      await streamA.close()

    asyncTest "Increase window size":
      mSetup(512000)
      let readerBlocker = newBlockerFut()
      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        await readerBlocker
        try:
          var buffer: array[260000, byte]
          discard await stream.readOnce(addr buffer[0], 260000)
        except CancelledError, LPStreamError:
          return
        finally:
          await stream.close()

      let streamA = await yamuxa.newStream()
      check streamA == yamuxa.getStreams()[0]

      await wait(streamA.write(newSeq[byte](512000)), 1.seconds) # shouldn't block

      let secondWriter = streamA.write(newSeq[byte](10000))
      await sleepAsync(10.milliseconds)
      check:
        not secondWriter.finished()

      readerBlocker.complete()
      await secondWriter

      await streamA.close()

    asyncTest "Reduce window size":
      mSetup(64000)
      let readerBlocker1 = newBlockerFut()
      let readerBlocker2 = newBlockerFut()
      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        try:
          await readerBlocker1
          var buffer: array[YamuxDefaultWindowSize, byte]
          # For the first roundtrip, the default send window size is assumed.
          discard await stream.readOnce(addr buffer[0], YamuxDefaultWindowSize)
          await readerBlocker2
          discard await stream.readOnce(addr buffer[0], 40000)
        except CancelledError, LPStreamError:
          return
        finally:
          await stream.close()

      let streamA = await yamuxa.newStream()
      check streamA == yamuxa.getStreams()[0]

      await wait(streamA.write(newSeq[byte](YamuxDefaultWindowSize)), 1.seconds)
        # shouldn't block

      let secondWriter = streamA.write(newSeq[byte](64000))
      await sleepAsync(10.milliseconds)
      check:
        not secondWriter.finished()

      readerBlocker1.complete()
      await secondWriter

      let thirdWriter = streamA.write(newSeq[byte](10))
      await sleepAsync(10.milliseconds)
      check:
        not thirdWriter.finished()

      readerBlocker2.complete()
      await thirdWriter
      await streamA.close()

  suite "Send window bounds":
    const streamId = 5'u32

    asyncTest "WindowUpdate is clamped to the maximum":
      mSetup(startHandlera = false)
      let blocker = newBlockerFut()
      let started = newBlockerFut()
      yamuxb.streamHandler = blockedThenClose(blocker, started)

      await conna.write(YamuxHeader.windowUpdate(streamId, delta = 0, {Syn}))
      await started

      await conna.write(YamuxHeader.windowUpdate(streamId, delta = high(uint32)))
      checkUntilTimeoutCustom(1.seconds, 10.milliseconds):
        yamuxb.channels[streamId].sendWindow == MaxSendWindow

      blocker.complete()

    asyncTest "Cumulative WindowUpdates saturate without overflow":
      mSetup(startHandlera = false)
      let blocker = newBlockerFut()
      let started = newBlockerFut()
      yamuxb.streamHandler = blockedThenClose(blocker, started)

      await conna.write(YamuxHeader.windowUpdate(streamId, delta = 0, {Syn}))
      await started

      for _ in 0 ..< 8:
        await conna.write(YamuxHeader.windowUpdate(streamId, delta = high(uint32)))

      checkUntilTimeoutCustom(1.seconds, 10.milliseconds):
        yamuxb.channels[streamId].sendWindow == MaxSendWindow

      blocker.complete()

    asyncTest "Send path tolerates a non-positive sendWindow":
      mSetup(startHandlera = false, startHandlerb = false)
      let channel =
        yamuxb.createStream(streamId, false, YamuxDefaultWindowSize, MaxSendQueueSize)
      channel.sendWindow = -100000

      let writer = channel.write(newSeq[byte](10))
      await sleepAsync(50.milliseconds)
      check:
        not writer.finished()

      await channel.reset()
      expect(LPStreamError):
        await writer

  suite "Timeout testing":
    asyncTest "Idle timeout closes both streams":
      const
        IdleTimeout = 1.seconds
        NoTimeout = 5.minutes

      for tc in [
        TimeoutCase(name: "inTimeout", inTo: IdleTimeout, outTo: NoTimeout),
        TimeoutCase(name: "outTimeout", inTo: NoTimeout, outTo: IdleTimeout),
      ]:
        checkpoint tc.name
        mSetup(inTo = tc.inTo, outTo = tc.outTo)
        let connBlocker = newBlockerFut()

        yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
          try:
            check (await stream.readLp(100)) == fromHex("1234")
            await stream.writeLp(fromHex("5678"))
            await stream.join()
            check stream.isClosed
            connBlocker.complete()
          except CancelledError, LPStreamError:
            await stream.close()

        let streamA = await yamuxa.newStream()
        check streamA == yamuxa.getStreams()[0]
        await streamA.writeLp(fromHex("1234"))
        check (await streamA.readLp(100)) == fromHex("5678")
        await streamA.join()
        check streamA.isClosed
        await connBlocker

  suite "Exception testing":
    asyncTest "Local & Remote close":
      mSetup()

      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        try:
          check (await stream.readLp(100)) == fromHex("1234")
        except CancelledError, LPStreamError:
          return
        finally:
          await stream.close()
        expect LPStreamClosedError:
          await stream.writeLp(fromHex("102030"))
        try:
          check (await stream.readLp(100)) == fromHex("5678")
        except CancelledError, LPStreamError:
          return

      let streamA = await yamuxa.newStream()
      check streamA == yamuxa.getStreams()[0]

      await streamA.writeLp(fromHex("1234"))
      expect LPStreamRemoteClosedError:
        discard await streamA.readLp(100)
      await streamA.writeLp(fromHex("5678"))
      await streamA.close()

    asyncTest "Local & Remote reset":
      mSetup()
      let blocker = newBlockerFut()

      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        await blocker
        try:
          expect LPStreamResetError:
            discard await stream.readLp(100)
          expect LPStreamResetError:
            await stream.writeLp(fromHex("1234"))
        except CancelledError, LPStreamError:
          return
        finally:
          await stream.close()

      let streamA = await yamuxa.newStream()
      check streamA == yamuxa.getStreams()[0]

      await yamuxa.close()
      expect LPStreamClosedError:
        await streamA.writeLp(fromHex("1234"))
      expect LPStreamClosedError:
        discard await streamA.readLp(100)
      blocker.complete()
      await streamA.close()

    asyncTest "Connection.reset aborts the initiator stream":
      mSetup()

      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        await stream.reset()

      let streamA = await yamuxa.newStream()
      check streamA == yamuxa.getStreams()[0]

      expect LPStreamResetError:
        discard await streamA.readLp(100)
      expect LPStreamResetError:
        await streamA.writeLp(fromHex("1234"))

      check streamA.remoteResetCode.isNone
      await streamA.close()

    asyncTest "coded reset carries the full u32 without granting window credit":
      mSetup()
      let blocker = newBlockerFut()
      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        await blocker
        await stream.reset(0x8ef53bcf'u32)

      let stream = await yamuxa.newStream()
      let pending = stream.readLp(100)
      blocker.complete()
      expect LPStreamResetError:
        discard await pending
      check stream.remoteResetCode == Opt.some(0x8ef53bcf'u32)
      check stream.muxerStreamId.isSome
      check YamuxChannel(stream).sendWindow == 0

    asyncTest "coded reset after a write half-close preserves code zero":
      mSetup()
      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        await stream.closeWrite()
        await stream.reset(0'u32)

      let stream = await yamuxa.newStream()
      await stream.join().wait(2.seconds)
      check stream.remoteResetCode == Opt.some(0'u32)

    asyncTest "optimistic selection exposes a reset received during negotiation":
      mSetup()
      let blocker = newBlockerFut()
      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        await blocker
        await stream.reset(42'u32)

      let stream = await yamuxa.newStream()
      let selected =
        await MultistreamSelect.selectOptimistic(stream, ProtoCodec("/test/1"))
      defer:
        await selected.close()
      check selected.muxerStreamId == stream.muxerStreamId
      blocker.complete()
      await stream.join().wait(2.seconds)
      check selected.remoteResetCode == Opt.some(42'u32)

    asyncTest "reset aborts a stream closed for writing and wakes a pending read":
      mSetup()
      let blocker = newBlockerFut()

      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        await blocker
        await stream.close()

      let streamA = await yamuxa.newStream()
      await streamA.close()

      let pendingRead = streamA.readLp(100)
      await streamA.reset()

      check streamA.closed
      expect LPStreamError:
        discard await pendingRead
      blocker.complete()

    asyncTest "Peer must be able to read from stream after closing it for writing":
      mSetup()

      yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
        try:
          check (await stream.readLp(100)) == fromHex("1234")
        except CancelledError, LPStreamError:
          return
        try:
          await stream.writeLp(fromHex("5678"))
        except CancelledError, LPStreamError:
          return
        await stream.close()

      let streamA = await yamuxa.newStream()
      check streamA == yamuxa.getStreams()[0]

      await streamA.writeLp(fromHex("1234"))
      await streamA.close()
      check (await streamA.readLp(100)) == fromHex("5678")

  suite "Frame handling and stream initiation":
    asyncTest "Ping Syn responds Ping Ack":
      mSetup(startHandlera = false)

      let payload: uint32 = 0x12345678'u32
      await conna.write(YamuxHeader.ping(MsgFlags.Syn, payload))

      let header = await conna.readHeader()
      check:
        header.msgType == Ping
        header.flags == {Ack}
        header.length == payload

    asyncTest "Go Away Status responds with Go Away":
      mSetup(startHandlera = false)

      await conna.write(YamuxHeader.goAway(GoAwayStatus.ProtocolError))

      let header = await conna.readHeader()
      check:
        header.msgType == GoAway
        header.flags == {}
        header.length == GoAwayStatus.NormalTermination.uint32

    for testCase in [
      YamuxHeader.data(streamId = 1'u32, length = 0, {Syn}),
      YamuxHeader.windowUpdate(streamId = 5'u32, delta = 0, {Syn}),
    ]:
      let testCase = testCase # capture loop var for the asyncTest closure
      asyncTest "Syn opens stream and sends Ack - " & $testCase:
        mSetup(startHandlera = false)

        yamuxb.streamHandler = proc(stream: MuxedStream) {.async: (raises: []).} =
          try:
            await stream.close()
          except CancelledError, LPStreamError:
            return

        await conna.write(testCase)

        let ackHeader = await conna.readHeader()
        check:
          ackHeader.msgType == WindowUpdate
          ackHeader.streamId == testCase.streamId
          ackHeader.flags == {Ack}

        check:
          yamuxb.channels.hasKey(testCase.streamId)
          yamuxb.channels[testCase.streamId].opened

        let finHeader = await conna.readHeader()
        check:
          finHeader.msgType == Data
          finHeader.streamId == testCase.streamId
          finHeader.flags == {Fin}

    for badHeader in [
      # Reserved parity on Data+Syn (even id against responder)
      YamuxHeader.data(streamId = 2'u32, length = 0, {Syn}),
      # Reserved stream id 0
      YamuxHeader.data(streamId = 0'u32, length = 0, {Syn}),
      # Reserved parity on WindowUpdate+Syn (even id against responder)
      YamuxHeader.windowUpdate(streamId = 4'u32, delta = 0, {Syn}),
    ]:
      let badHeader = badHeader # capture loop var for the asyncTest closure
      asyncTest "Reject invalid/unknown header - " & $badHeader:
        mSetup(startHandlera = false)

        await conna.write(badHeader)

        let header = await conna.readHeader()
        check:
          header.msgType == GoAway
          header.flags == {}
          header.length == GoAwayStatus.ProtocolError.uint32
          not yamuxb.channels.hasKey(badHeader.streamId)

    asyncTest "Reject Syn on stream id 0 against the dialer":
      mSetup(startHandlerb = false)

      await connb.write(YamuxHeader.data(streamId = 0'u32, length = 0, {Syn}))

      let header = await connb.readHeader()
      check:
        header.msgType == GoAway
        header.length == GoAwayStatus.ProtocolError.uint32
        not yamuxa.channels.hasKey(0'u32)

    asyncTest "Cleanup caps retained flushed budgets and evicts oldest ids":
      mSetup(startHandlera = false, startHandlerb = false)
      yamuxb.maxChannCount = 2

      for streamId in [11'u32, 13'u32, 15'u32]:
        let streamId = streamId # capture loop var for the asyncTest closure
        let stream =
          yamuxb.createStream(streamId, false, YamuxDefaultWindowSize, MaxSendQueueSize)
        stream.isReset = true
        stream.recvWindow = streamId.int
        stream.closedRemotely.fire()
        await stream.close()

        checkUntilTimeoutCustom(1.seconds, 10.milliseconds):
          streamId notin yamuxb.channels

      check:
        yamuxb.flushed.len == 2
        11'u32 notin yamuxb.flushed
        13'u32 in yamuxb.flushed
        15'u32 in yamuxb.flushed
        yamuxb.flushed[13'u32] == 13
        yamuxb.flushed[15'u32] == 15
        yamuxb.flushedOrder == @[13'u32, 15'u32]

    asyncTest "Flush unknown-stream Data up to budget then ProtocolError when exceeded":
      # Cover the flush path: streamId not in channels, no Syn, with a pre-seeded
      # flush budget in yamuxb.flushed. First frame should be flushed (no GoAway),
      # second frame exceeding the remaining budget should trigger ProtocolError.
      mSetup(startHandlera = false)

      let streamId = 11'u32
      yamuxb.flushed[streamId] = 4 # allow up to 4 bytes to be flushed

      # 1) Send a Data frame (no Syn) with length=3 and a 3-byte payload -> should be flushed.
      await conna.write(YamuxHeader.data(streamId = streamId, length = 3))
      await conna.write(fromHex("010203"))

      # 2) Send another Data frame with length=2 (remaining budget is 1) -> exceeds, expect GoAway.
      await conna.write(YamuxHeader.data(streamId = streamId, length = 2))
      await conna.write(fromHex("0405"))

      let header = await conna.readHeader()
      check:
        header.msgType == GoAway
        header.flags == {}
        header.length == GoAwayStatus.ProtocolError.uint32

    asyncTest "Flush unknown-stream Data removes budget when exactly drained":
      mSetup(startHandlera = false)

      let streamId = 11'u32
      yamuxb.rememberFlushed(streamId, 3)

      await conna.write(YamuxHeader.data(streamId = streamId, length = 3))
      await conna.write(fromHex("010203"))

      checkUntilTimeoutCustom(1.seconds, 10.milliseconds):
        streamId notin yamuxb.flushed
        streamId notin yamuxb.flushedOrder

    asyncTest "unknown stream payload is discarded before the next frame":
      mSetup(startHandlera = false)
      let fakePing = YamuxHeader.ping(Syn, 11).encode()
      let realPing = YamuxHeader.ping(Syn, 22).encode()
      let frame = YamuxHeader.data(99, uint32(fakePing.len)).encode()
      await conna.write(@frame & @fakePing & @realPing)
      let reply = await conna.readHeader()
      check reply.msgType == Ping
      check reply.flags == {Ack}
      check reply.length == 22

    asyncTest "rejected SYN resets the stream and discards its payload":
      mSetup(startHandlera = false)
      yamuxb.maxChannCount = 0
      let fakePing = YamuxHeader.ping(Syn, 11).encode()
      let realPing = YamuxHeader.ping(Syn, 22).encode()
      let frame = YamuxHeader.data(99, uint32(fakePing.len), {Syn}).encode()
      await conna.write(@frame & @fakePing & @realPing)
      let reset = await conna.readHeader()
      check reset.msgType == Data
      check reset.flags == {Rst}
      check reset.streamId == 99
      let reply = await conna.readHeader()
      check reply.msgType == Ping
      check reply.flags == {Ack}
      check reply.length == 22
      check yamuxb.channels.len == 0

    asyncTest "unknown stream payloads larger than the discard buffer keep framing":
      mSetup(startHandlera = false)
      let payload = newSeq[byte](8193)
      let frame = YamuxHeader.data(99, uint32(payload.len)).encode()
      let ping = YamuxHeader.ping(Syn, 22).encode()
      await conna.write(@frame & payload & @ping)
      let reply = await conna.readHeader()
      check reply.msgType == Ping
      check reply.length == 22

    asyncTest "rejected SYN payload counts against the retained receive window":
      mSetup(startHandlera = false)
      yamuxb.maxChannCount = 1
      discard yamuxb.createStream(1, false, YamuxDefaultWindowSize, MaxSendQueueSize)
      let frame = YamuxHeader.data(99, 3, {Syn}).encode()
      await conna.write(@frame & @[1'u8, 2, 3])
      let reset = await conna.readHeader()
      check reset.flags == {Rst}
      await conna.write(YamuxHeader.data(99, YamuxDefaultWindowSize.uint32 - 2))
      let reply = await conna.readHeader()
      check reply.msgType == GoAway
      check reply.length == ProtocolError.uint32
