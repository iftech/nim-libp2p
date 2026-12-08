# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import bearssl, chronos, std/[importutils, tables, times], stew/byteutils
import
  ../../../libp2p/[
    builders,
    switch,
    protocols/connectivity/relay/relay,
    protocols/connectivity/relay/messages,
    protocols/connectivity/relay/utils,
    protocols/connectivity/relay/client,
    protocols/connectivity/relay/rconn,
    signed_envelope,
    peerid,
  ]
import ../../tools/[unittest, crypto, switch_builder, multiaddress, bufferstream]

proc createSwitch(r: Relay = nil, useYamux: bool = false): Switch =
  var builder = makeStandardSwitchBuilder(TcpWildcardAddress).withCircuitRelay(r)

  if useYamux:
    builder = builder.withYamux()

  return builder.build()

const
  AbcTestCodec = ProtoCodec("/abctest")
  BcaTestCodec = ProtoCodec("/bcatest")
  CabTestCodec = ProtoCodec("/cabtest")

proc createMockRelay(expire: uint64): Switch =
  let
    mockRelay = createSwitch()
    hop = new LPProtocol
  hop.codec = RelayV2HopCodec
  hop.handler = proc(
      stream: Stream, proto: ProtoCodec
  ) {.async: (raises: [CancelledError]).} =
    defer:
      await stream.close()
    try:
      discard await stream.readLp(RelayMsgSize)
      let reply = HopMessage(
        msgType: Opt.some(HopMessageType.Status),
        reservation: Opt.some(Reservation(expire: Opt.some(expire))),
        status: Opt.some(StatusV2.Ok),
      )
      await stream.writeLp(encode(reply))
    except LPStreamError:
      raiseAssert "mock relay failed to answer RESERVE"
  mockRelay.mount(hop)
  mockRelay

proc tryReserveOnMockRelay(
    cl: RelayClient, expire: uint64
): Future[LPResult[Rsvp]] {.async.} =
  let mockRelay = createMockRelay(expire)
  await mockRelay.start()
  defer:
    await mockRelay.stop()

  # Copy the value out before the deferred await frees the inner future.
  let rsvp = await cl.tryReserve(mockRelay.peerInfo.peerId, mockRelay.peerInfo.addrs)
  rsvp

suite "Circuit Relay V2":
  test "Relay v1 hop is opt-in":
    check:
      Relay.new().codecs == @[RelayV2HopCodec]
      Relay.new(circuitRelayV1 = true).codecs == @[RelayV1Codec]

  test "Relay clamps the reservation TTL to MaxReservationTTL":
    let ttl = MaxReservationTTL + initDuration(hours = 1)
    check:
      Relay.new(reservationTTL = ttl).reservationTTL == MaxReservationTTL
      RelayClient.new(reservationTTL = ttl).reservationTTL == MaxReservationTTL

  suite "RelayConnection":
    asyncTeardown:
      checkTrackers()

    const limit = 10'u64

    proc recordingRelayConn(
        sent: ref seq[seq[byte]], limitData: uint64 = limit
    ): RelayConnection =
      let wrapped = TestBufferStream.new(
        proc(
            data: sink seq[byte]
        ) {.async: (raises: [CancelledError, LPStreamError]).} =
          sent[].add(data)
      )
      RelayConnection.new(wrapped, limitDuration = 0, limitData = limitData)

    asyncTest "writes up to the data limit reach the wrapped stream":
      let sent = new seq[seq[byte]]
      let conn = recordingRelayConn(sent)
      let msgs = @[newSeq[byte](limit - 1), newSeq[byte](1)]

      for msg in msgs:
        await conn.write(msg)

      check:
        sent[] == msgs
        not conn.closed()
      await conn.close()
      check not conn.stream.wasResetLocally()

    asyncTest "write past the data limit raises, resets and blocks later writes":
      let sent = new seq[seq[byte]]
      let conn = recordingRelayConn(sent)

      expect LPStreamLimitError:
        await conn.write(newSeq[byte](limit + 1))

      check:
        sent[].len == 0
        conn.closed()
        conn.stream.wasResetLocally()

      expect LPStreamClosedError:
        await conn.write(newSeq[byte](1))
      check sent[].len == 0

    asyncTest "writes that add up past the data limit raise":
      let sent = new seq[seq[byte]]
      let conn = recordingRelayConn(sent)
      await conn.write(newSeq[byte](limit))

      expect LPStreamLimitError:
        await conn.write(newSeq[byte](1))

      check:
        sent[].len == 1
        conn.closed()
        conn.stream.wasResetLocally()

    asyncTest "write after close raises LPStreamClosedError and sends nothing":
      let sent = new seq[seq[byte]]
      let conn = recordingRelayConn(sent)
      await conn.close()

      expect LPStreamClosedError:
        await conn.write(newSeq[byte](1))

      check:
        sent[].len == 0
        conn.dataSent == 0

    asyncTest "duration limit resets the wrapped stream":
      const limitDuration = 1'u32
      let conn = RelayConnection.new(
        TestBufferStream.new(nil), limitDuration = limitDuration, limitData = 0
      )

      checkUntilTimeout:
        conn.stream.wasResetLocally()
      await conn.close()

    asyncTest "limitData 0 means no limit":
      let sent = new seq[seq[byte]]
      let conn = recordingRelayConn(sent, limitData = 0)

      await conn.write(newSeq[byte](limit * 100))

      check:
        sent[].len == 1
        not conn.closed()
      await conn.close()

  suite "Voucher":
    test "Reject signed vouchers with missing required fields":
      let
        relayKey = PrivateKey.random()
        relayPeerId = PeerId.init(relayKey).tryGet()
        reservingPeerId = PeerId.init(PrivateKey.random()).tryGet()
        expiration = 123'u64

      let valid = SignedVoucher
        .init(relayKey, Voucher.init(relayPeerId, reservingPeerId, expiration))
        .tryGet()
        .encode()

      let missingRelay = SignedVoucher
        .init(
          relayKey,
          Voucher(
            reservingPeerId: Opt.some(reservingPeerId), expiration: Opt.some(expiration)
          ),
        )
        .tryGet()
        .encode()

      let missingPeer = SignedVoucher
        .init(
          relayKey,
          Voucher(relayPeerId: Opt.some(relayPeerId), expiration: Opt.some(expiration)),
        )
        .tryGet()
        .encode()

      let missingExpiration = SignedVoucher
        .init(
          relayKey,
          Voucher(
            relayPeerId: Opt.some(relayPeerId),
            reservingPeerId: Opt.some(reservingPeerId),
          ),
        )
        .tryGet()
        .encode()

      check:
        SignedVoucher.decode(valid).isOk
        SignedVoucher.decode(missingRelay).error ==
          EnvelopeError.init(EnvelopeFieldMissing, "relayPeerId")
        SignedVoucher.decode(missingPeer).error ==
          EnvelopeError.init(EnvelopeFieldMissing, "reservingPeerId")
        SignedVoucher.decode(missingExpiration).error ==
          EnvelopeError.init(EnvelopeFieldMissing, "expiration")

  suite "Reservation":
    asyncTeardown:
      await allFutures(src1.stop(), src2.stop(), rel.stop())
      checkTrackers()
    var
      ttl {.threadvar.}: int
      ldur {.threadvar.}: uint32
      ldata {.threadvar.}: uint64
      cl1 {.threadvar.}: RelayClient
      cl2 {.threadvar.}: RelayClient
      rv2 {.threadvar.}: Relay
      src1 {.threadvar.}: Switch
      src2 {.threadvar.}: Switch
      rel {.threadvar.}: Switch
      rsvp {.threadvar.}: Rsvp
      range {.threadvar.}: HSlice[times.DateTime, times.DateTime]

    asyncSetup:
      ttl = 3
      ldur = 60
      ldata = 2048
      cl1 = RelayClient.new()
      cl2 = RelayClient.new()
      rv2 = Relay.new(
        reservationTTL = initDuration(seconds = ttl),
        limitDuration = ldur,
        limitData = ldata,
        maxCircuit = 1,
      )
      src1 = createSwitch(cl1)
      src2 = createSwitch(cl2)
      rel = createSwitch(rv2)

      await src1.start()
      await src2.start()
      await rel.start()
      await src1.connect(rel)
      await src2.connect(rel)
      rsvp = await cl1.reserve(rel.peerInfo.peerId, rel.peerInfo.addrs)
      range = now().utc + (ttl - 3).seconds .. now().utc + (ttl + 3).seconds
      check:
        rsvp.expire.int64.fromUnix.utc in range
        rsvp.limitDuration == ldur
        rsvp.limitData == ldata

    asyncTest "Too many reservations":
      let stream = await cl2.switch.dial(rel, RelayV2HopCodec)
      let pb = encode(HopMessage(msgType: Opt.some(HopMessageType.Reserve)))
      await stream.writeLp(pb)
      let msg = HopMessage.decode(await stream.readLp(RelayMsgSize)).get()
      check:
        msg.msgType == HopMessageType.Status
        msg.status == StatusV2.ReservationRefused

    asyncTest "Holder refreshes its reservation on a full relay":
      privateAccess(Relay)
      let
        holder = src1.peerInfo.peerId
        clockStep = 1.seconds
        before = rv2.rsvp[holder] - clockStep
        count = rv2.rsvp.len()
      # The Windows clock is coarse, so a fast refresh can store the same expiry.
      rv2.rsvp[holder] = before

      let refreshed = await cl1.reserve(rel.peerInfo.peerId, rel.peerInfo.addrs)
      check:
        refreshed.expire.int64.fromUnix.utc in range
        rv2.rsvp[holder] > before
        rv2.rsvp.len() == count

      expect ReservationError:
        discard await cl2.reserve(rel.peerInfo.peerId, rel.peerInfo.addrs)

    asyncTest "tryReserve returns a refused reservation as an error":
      let res = await cl2.tryReserve(rel.peerInfo.peerId, rel.peerInfo.addrs)
      check:
        res.isOfError(ReservationFailedCause)

    # The margin keeps a clock tick from moving an expiry across the limit.
    const
      MaxTtl = MaxReservationTTL.inSeconds()
      Margin = 60'i64

    asyncTest "Reserve fails on an invalid expiry":
      checkpoint "expiry in the past"
      let past = await cl2.tryReserveOnMockRelay((getTime().toUnix() - Margin).uint64)
      check:
        past.isOfError("Bad expiration date")

      checkpoint "expiry above int64.high"
      let tooHigh = await cl2.tryReserveOnMockRelay(int64.high().uint64 + 1)
      check:
        tooHigh.isOfError("Bad expiration date")

    asyncTest "Reserve clamps an expiry beyond MaxReservationTTL":
      checkpoint "expiry just over MaxReservationTTL"
      var before = getTime().toUnix()
      let over =
        (await cl2.tryReserveOnMockRelay((before + MaxTtl + Margin).uint64)).tryGet()
      check:
        over.expire in (before + MaxTtl).uint64 .. (getTime().toUnix() + MaxTtl).uint64

      checkpoint "expiry of int64.high"
      before = getTime().toUnix()
      let high = (await cl2.tryReserveOnMockRelay(int64.high().uint64)).tryGet()
      check:
        high.expire in (before + MaxTtl).uint64 .. (getTime().toUnix() + MaxTtl).uint64

    asyncTest "Reserve keeps an expiry just under MaxReservationTTL":
      let
        expire = (getTime().toUnix() + MaxTtl - Margin).uint64
        rsvp = (await cl2.tryReserveOnMockRelay(expire)).tryGet()
      check:
        rsvp.expire == expire

    asyncTest "Too many reservations + Reconnect":
      expect ReservationError:
        discard await cl2.reserve(rel.peerInfo.peerId, rel.peerInfo.addrs)
      await rel.disconnect(src1)
      rsvp = await cl2.reserve(rel.peerInfo.peerId, rel.peerInfo.addrs)
      range = now().utc + (ttl - 3).seconds .. now().utc + (ttl + 3).seconds
      check:
        rsvp.expire.int64.fromUnix.utc in range
        rsvp.limitDuration == ldur
        rsvp.limitData == ldata

    asyncTest "Reservation ttl expires":
      await sleepAsync(chronos.timer.seconds(ttl + 1))
      rsvp = await cl1.reserve(rel.peerInfo.peerId, rel.peerInfo.addrs)
      range = now().utc + (ttl - 3).seconds .. now().utc + (ttl + 3).seconds
      check:
        rsvp.expire.int64.fromUnix.utc in range
        rsvp.limitDuration == ldur
        rsvp.limitData == ldata

    asyncTest "Connect to a circuit address without a destination peer id fails":
      let circuit = MultiAddress
        .init($rel.peerInfo.addrs[0] & "/p2p/" & $rel.peerInfo.peerId & "/p2p-circuit")
        .get()

      expect DialFailedError:
        discard await src1.connect(circuit, allowUnknownPeerId = true)

    asyncTest "Reservation over relay":
      let
        rv2add = Relay.new()
        addrs = @[
          MultiAddress
            .init(
              $rel.peerInfo.addrs[0] & "/p2p/" & $rel.peerInfo.peerId & "/p2p-circuit"
            )
            .get()
        ]
      rv2add.setup(src2)
      await rv2add.start()
      src2.mount(rv2add)
      rv2.maxCircuit.inc()

      rsvp = await cl2.reserve(rel.peerInfo.peerId, rel.peerInfo.addrs)
      range = now().utc + (ttl - 3).seconds .. now().utc + (ttl + 3).seconds
      check:
        rsvp.expire.int64.fromUnix.utc in range
        rsvp.limitDuration == ldur
        rsvp.limitData == ldata
      expect ReservationError:
        discard await cl1.reserve(src2.peerInfo.peerId, addrs)

  for (useYamux, muxName) in [(false, "Mplex"), (true, "Yamux")]:
    let (useYamux, muxName) = (useYamux, muxName) # capture loop vars for the closures
    suite "Circuit Relay V2 Connection using " & muxName:
      asyncTeardown:
        checkTrackers()
      var
        customProtoCodec {.threadvar.}: ProtoCodec
        proto {.threadvar.}: LPProtocol
        ttl {.threadvar.}: int
        ldur {.threadvar.}: uint32
        ldata {.threadvar.}: uint64
        srcCl {.threadvar.}: RelayClient
        dstCl {.threadvar.}: RelayClient
        rv2 {.threadvar.}: Relay
        src {.threadvar.}: Switch
        dst {.threadvar.}: Switch
        rel {.threadvar.}: Switch
        rsvp {.threadvar.}: Rsvp
        stream {.threadvar.}: Stream

      asyncSetup:
        customProtoCodec = ProtoCodec("/test")
        proto = new LPProtocol
        proto.codec = customProtoCodec
        ttl = 60
        ldur = 120
        ldata = 16384
        srcCl = RelayClient.new()
        dstCl = RelayClient.new()
        src = createSwitch(srcCl, useYamux)
        dst = createSwitch(dstCl, useYamux)
        rel = createSwitch(nil, useYamux)

      asyncTest "Connection succeed":
        proto.handler = proc(
            stream: Stream, proto: ProtoCodec
        ) {.async: (raises: [CancelledError]).} =
          try:
            check:
              "test1" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("test2")
            check:
              "test3" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("test4")
          except LPStreamError:
            raiseAssert "LPStreamError while handling connection"
          finally:
            await stream.close()
        rv2 = Relay.new(
          reservationTTL = initDuration(seconds = ttl),
          limitDuration = ldur,
          limitData = ldata,
        )
        rv2.setup(rel)
        rel.mount(rv2)
        dst.mount(proto)

        await rel.start()
        await src.start()
        await dst.start()

        let addrs = MultiAddress
          .init(
            $rel.peerInfo.addrs[0] & "/p2p/" & $rel.peerInfo.peerId & "/p2p-circuit"
          )
          .get()

        await src.connect(rel)
        await dst.connect(rel)

        rsvp = await dstCl.reserve(rel.peerInfo.peerId, rel.peerInfo.addrs)

        stream = await src.dial(dst.peerInfo.peerId, @[addrs], customProtoCodec)
        await stream.writeLp("test1")
        check:
          "test2" == string.fromBytes(await stream.readLp(1024))
        await stream.writeLp("test3")
        check:
          "test4" == string.fromBytes(await stream.readLp(1024))
        await allFutures(stream.close())
        await allFutures(src.stop(), dst.stop(), rel.stop())

      asyncTest "Connection duration exceeded":
        ldur = 3
        proto.handler = proc(
            stream: Stream, proto: ProtoCodec
        ) {.async: (raises: [CancelledError]).} =
          try:
            check "wanna sleep?" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("yeah!")
            check "go!" == string.fromBytes(await stream.readLp(1024))
          except LPStreamError:
            raiseAssert "Unexpected LPStreamError when writing"

          await sleepAsync(chronos.timer.seconds(ldur + 1))

          expect LPStreamError:
            await stream.writeLp("that was a cool power nap")
          await stream.close()
        rv2 = Relay.new(
          reservationTTL = initDuration(seconds = ttl),
          limitDuration = ldur,
          limitData = ldata,
        )
        rv2.setup(rel)
        rel.mount(rv2)
        dst.mount(proto)

        await rel.start()
        await src.start()
        await dst.start()

        let addrs = MultiAddress
          .init(
            $rel.peerInfo.addrs[0] & "/p2p/" & $rel.peerInfo.peerId & "/p2p-circuit"
          )
          .get()

        await src.connect(rel)
        await dst.connect(rel)

        rsvp = await dstCl.reserve(rel.peerInfo.peerId, rel.peerInfo.addrs)
        stream = await src.dial(dst.peerInfo.peerId, @[addrs], customProtoCodec)
        await stream.writeLp("wanna sleep?")
        check:
          "yeah!" == string.fromBytes(await stream.readLp(1024))
        await stream.writeLp("go!")
        expect LPStreamEOFError:
          discard await stream.readLp(1024)
        await allFutures(stream.close())
        await allFutures(src.stop(), dst.stop(), rel.stop())

      asyncTest "Connection data exceeded":
        ldata = 1000
        proto.handler = proc(
            stream: Stream, proto: ProtoCodec
        ) {.async: (raises: [CancelledError]).} =
          try:
            check "count me the better story you know" ==
              string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("do you expect a lorem ipsum or...?")
            check "surprise me!" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp(
              """Call me Ishmael. Some years ago--never mind how long
    precisely--having little or no money in my purse, and nothing
    particular to interest me on shore, I thought I would sail about a
    little and see the watery part of the world. It is a way I have of
    driving off the spleen and regulating the circulation. Whenever I
    find myself growing grim about the mouth; whenever it is a damp,
    drizzly November in my soul; whenever I find myself involuntarily
    pausing before coffin warehouses, and bringing up the rear of every
    funeral I meet; and especially whenever my hypos get such an upper
    hand of me, that it requires a strong moral principle to prevent me
    from deliberately stepping into the street, and methodically knocking
    people's hats off--then, I account it high time to get to sea as soon
    as I can. This is my substitute for pistol and ball. With a
    philosophical flourish Cato throws himself upon his sword; I quietly
    take to the ship."""
            )
          except LPStreamError:
            discard # will get here after data exceeded
          finally:
            await stream.close()
        rv2 = Relay.new(
          reservationTTL = initDuration(seconds = ttl),
          limitDuration = ldur,
          limitData = ldata,
        )
        rv2.setup(rel)
        rel.mount(rv2)
        dst.mount(proto)

        await rel.start()
        await src.start()
        await dst.start()

        let addrs = MultiAddress
          .init(
            $rel.peerInfo.addrs[0] & "/p2p/" & $rel.peerInfo.peerId & "/p2p-circuit"
          )
          .get()

        await src.connect(rel)
        await dst.connect(rel)

        rsvp = await dstCl.reserve(rel.peerInfo.peerId, rel.peerInfo.addrs)
        stream = await src.dial(dst.peerInfo.peerId, @[addrs], customProtoCodec)
        await stream.writeLp("count me the better story you know")
        check:
          "do you expect a lorem ipsum or...?" ==
            string.fromBytes(await stream.readLp(1024))
        await stream.writeLp("surprise me!")
        expect LPStreamEOFError:
          discard await stream.readLp(1024)
        await allFutures(stream.close())
        await allFutures(src.stop(), dst.stop(), rel.stop())

      asyncTest "Reservation ttl expire during connection":
        ttl = 3
        proto.handler = proc(
            stream: Stream, proto: ProtoCodec
        ) {.async: (raises: [CancelledError]).} =
          try:
            check:
              "test1" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("test2")
            check:
              "test3" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("test4")
          except LPStreamError:
            raiseAssert "LPStreamError while handling connection"
          finally:
            await stream.close()
        rv2 = Relay.new(
          reservationTTL = initDuration(seconds = ttl),
          limitDuration = ldur,
          limitData = ldata,
        )
        rv2.setup(rel)
        rel.mount(rv2)
        dst.mount(proto)

        await rel.start()
        await src.start()
        await dst.start()

        let addrs = MultiAddress
          .init(
            $rel.peerInfo.addrs[0] & "/p2p/" & $rel.peerInfo.peerId & "/p2p-circuit"
          )
          .get()

        await src.connect(rel)
        await dst.connect(rel)

        rsvp = await dstCl.reserve(rel.peerInfo.peerId, rel.peerInfo.addrs)
        stream = await src.dial(dst.peerInfo.peerId, @[addrs], customProtoCodec)
        await stream.writeLp("test1")
        check:
          "test2" == string.fromBytes(await stream.readLp(1024))
        await stream.writeLp("test3")
        check:
          "test4" == string.fromBytes(await stream.readLp(1024))
        await src.disconnect(rel)
        await sleepAsync(chronos.timer.seconds(ttl + 1))

        expect DialFailedError:
          await stream.close()
          await src.connect(rel)
          stream = await src.dial(dst.peerInfo.peerId, @[addrs], customProtoCodec)
        await allFutures(stream.close())
        await allFutures(src.stop(), dst.stop(), rel.stop())

      asyncTest "Connection over relay":
        # src => rel => rel2 => dst
        # rel2 reserve rel
        # dst reserve rel2
        # src try to connect with dst
        proto.handler = proc(
            stream: Stream, proto: ProtoCodec
        ) {.async: (raises: [CancelledError]).} =
          await stream.reset()

        let
          rel2Cl = RelayClient.new(canHop = true, circuitRelayV1 = true)
          rel2 = createSwitch(rel2Cl, useYamux)
          rv2 = Relay.new()
        rv2.setup(rel)
        rel.mount(rv2)
        dst.mount(proto)
        await rel.start()
        await rel2.start()
        await src.start()
        await dst.start()

        let addrs = @[
          MultiAddress
            .init(
              $rel.peerInfo.addrs[0] & "/p2p/" & $rel.peerInfo.peerId &
                "/p2p-circuit/p2p/" & $rel2.peerInfo.peerId & "/p2p/" &
                $rel2.peerInfo.peerId & "/p2p-circuit"
            )
            .get()
        ]

        await src.connect(rel)
        await rel2.connect(rel)
        await dst.connect(rel2)

        rsvp = await rel2Cl.reserve(rel.peerInfo.peerId, rel.peerInfo.addrs)
        discard await dstCl.reserve(rel2.peerInfo.peerId, rel2.peerInfo.addrs)

        stream = await src.dial(dst.peerInfo.peerId, addrs, customProtoCodec)
        expect LPStreamError:
          discard await stream.readLp(1024)
        if not stream.isNil():
          await allFutures(stream.close())
        await allFutures(src.stop(), dst.stop(), rel.stop(), rel2.stop())

      asyncTest "Connection using ClientRelay":
        var
          protoABC = new LPProtocol
          protoBCA = new LPProtocol
          protoCAB = new LPProtocol
        protoABC.codec = AbcTestCodec
        protoABC.handler = proc(
            stream: Stream, proto: ProtoCodec
        ) {.async: (raises: [CancelledError]).} =
          try:
            check:
              "testABC1" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("testABC2")
            check:
              "testABC3" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("testABC4")
          except LPStreamError:
            raiseAssert "LPStreamError while handling connection"
          finally:
            await stream.close()
        protoBCA.codec = BcaTestCodec
        protoBCA.handler = proc(
            stream: Stream, proto: ProtoCodec
        ) {.async: (raises: [CancelledError]).} =
          try:
            check:
              "testBCA1" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("testBCA2")
            check:
              "testBCA3" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("testBCA4")
          except LPStreamError:
            raiseAssert "LPStreamError while handling connection"
          finally:
            await stream.close()
        protoCAB.codec = CabTestCodec
        protoCAB.handler = proc(
            stream: Stream, proto: ProtoCodec
        ) {.async: (raises: [CancelledError]).} =
          try:
            check:
              "testCAB1" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("testCAB2")
            check:
              "testCAB3" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("testCAB4")
          except LPStreamError:
            raiseAssert "LPStreamError while handling connection"
          finally:
            await stream.close()

        let
          clientA = RelayClient.new(canHop = true)
          clientB = RelayClient.new(canHop = true)
          clientC = RelayClient.new(canHop = true)
          switchA = createSwitch(clientA, useYamux)
          switchB = createSwitch(clientB, useYamux)
          switchC = createSwitch(clientC, useYamux)

        switchA.mount(protoBCA)
        switchB.mount(protoCAB)
        switchC.mount(protoABC)

        await switchA.start()
        await switchB.start()
        await switchC.start()

        let
          addrsABC = MultiAddress
            .init(
              $switchB.peerInfo.addrs[0] & "/p2p/" & $switchB.peerInfo.peerId &
                "/p2p-circuit"
            )
            .get()
          addrsBCA = MultiAddress
            .init(
              $switchC.peerInfo.addrs[0] & "/p2p/" & $switchC.peerInfo.peerId &
                "/p2p-circuit"
            )
            .get()
          addrsCAB = MultiAddress
            .init(
              $switchA.peerInfo.addrs[0] & "/p2p/" & $switchA.peerInfo.peerId &
                "/p2p-circuit"
            )
            .get()

        await switchA.connect(switchB)
        await switchB.connect(switchC)
        await switchC.connect(switchA)
        discard await clientA.reserve(switchC.peerInfo.peerId, switchC.peerInfo.addrs)
        discard await clientB.reserve(switchA.peerInfo.peerId, switchA.peerInfo.addrs)
        discard await clientC.reserve(switchB.peerInfo.peerId, switchB.peerInfo.addrs)
        let connABC =
          await switchA.dial(switchC.peerInfo.peerId, @[addrsABC], AbcTestCodec)
        let connBCA =
          await switchB.dial(switchA.peerInfo.peerId, @[addrsBCA], BcaTestCodec)
        let connCAB =
          await switchC.dial(switchB.peerInfo.peerId, @[addrsCAB], CabTestCodec)

        await connABC.writeLp("testABC1")
        await connBCA.writeLp("testBCA1")
        await connCAB.writeLp("testCAB1")
        check:
          "testABC2" == string.fromBytes(await connABC.readLp(1024))
          "testBCA2" == string.fromBytes(await connBCA.readLp(1024))
          "testCAB2" == string.fromBytes(await connCAB.readLp(1024))
        await connABC.writeLp("testABC3")
        await connBCA.writeLp("testBCA3")
        await connCAB.writeLp("testCAB3")
        check:
          "testABC4" == string.fromBytes(await connABC.readLp(1024))
          "testBCA4" == string.fromBytes(await connBCA.readLp(1024))
          "testCAB4" == string.fromBytes(await connCAB.readLp(1024))
        await allFutures(connABC.close(), connBCA.close(), connCAB.close())
        await allFutures(switchA.stop(), switchB.stop(), switchC.stop())
