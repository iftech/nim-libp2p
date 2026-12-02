# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import results, sequtils, chronos, stew/byteutils, std/importutils
import
  ../../libp2p/[
    errors,
    dial,
    switch,
    address_manager,
    multistream,
    builders,
    stream/bufferstream,
    stream/connection,
    multicodec,
    multiaddress,
    peerinfo,
    crypto/crypto,
    protocols/protocol,
    protocols/secure/noise,
    muxers/muxer,
    muxers/mplex/lpchannel,
    stream/lpstream,
    nameresolving/mockresolver,
    stream/chronosstream,
    transports/transport,
    transports/tcptransport,
    transports/wstransport,
    transports/quictransport,
  ]
import
  ../tools/
    [unittest, trackers, futures, crypto, sync, switch_builder, multiaddress, lifecycle]

privateAccess(Switch)

const TestCodec = "/test/proto/1.0.0"

type TestProto = ref object of LPProtocol

type BlockingStartProto = ref object of LPProtocol
  entered: AsyncEvent
  gate: Future[void]
  stopCalls: int

method start(self: BlockingStartProto) {.async: (raises: [CancelledError]).} =
  self.entered.fire()
  await self.gate.join()

method stop(self: BlockingStartProto) {.async: (raises: []).} =
  inc self.stopCalls

type FailingWsTransport = ref object of WsTransport
  fail: bool
  entered: AsyncEvent
  gate: Future[void]

method start(
    self: FailingWsTransport, addrs: seq[MultiAddress]
) {.async: (raises: [LPError, transport.TransportError, CancelledError]).} =
  if not self.gate.isNil():
    self.entered.fire()
    await self.gate.join()
  if self.fail:
    raise newException(TransportStartError, "injected start failure")
  await procCall WsTransport(self).start(addrs)

proc makeFailingWsSwitch(
    listenAddrs: seq[MultiAddress]
): (Switch, FailingWsTransport) {.raises: [LPError].} =
  let switch = makeStandardSwitchBuilder(TcpAutoAddress)
    .withAddresses(listenAddrs)
    .withTransport(
      proc(config: TransportConfig): Transport =
        FailingWsTransport.new(config.upgr, config.rng)
    )
    .build()
  (switch, FailingWsTransport(switch.transports.filterIt(it of FailingWsTransport)[0]))

suite "Switch":
  teardown:
    checkTrackers()

  asyncTest "e2e use switch dial proto string":
    let handleFinished = newWaitGroup(1)
    proc handle(stream: Stream, proto: string) {.async: (raises: [CancelledError]).} =
      try:
        let msg = string.fromBytes(await stream.readLp(1024))
        check "Hello!" == msg
        await stream.writeLp("Hello!")
      except LPStreamError:
        raiseAssert "Unexpected LPStreamError in protocol handler"
      finally:
        await stream.close()
        handleFinished.done()

    let testProto = new TestProto
    testProto.codec = TestCodec
    testProto.handler = handle

    let switch1 = makeStandardSwitch()
    switch1.mount(testProto)

    let switch2 = makeStandardSwitch()
    await switch1.start()
    await switch2.start()

    let stream = await switch2.dial(switch1, TestCodec)

    check switch1.isConnected(switch2)
    check switch2.isConnected(switch1)

    await stream.writeLp("Hello!")
    let msg = string.fromBytes(await stream.readLp(1024))
    check "Hello!" == msg
    await stream.close()

    await allFuturesRaising(handleFinished.wait(), switch1.stop(), switch2.stop())

    check not switch1.isConnected(switch2)
    check not switch2.isConnected(switch1)

  asyncTest "e2e use switch dial proto string with custom matcher":
    let handleFinished = newWaitGroup(1)
    proc handle(stream: Stream, proto: string) {.async: (raises: [CancelledError]).} =
      try:
        let msg = string.fromBytes(await stream.readLp(1024))
        check "Hello!" == msg
        await stream.writeLp("Hello!")
      except LPStreamError:
        raiseAssert "Unexpected LPStreamError in custom matcher protocol handler"
      finally:
        await stream.close()
        handleFinished.done()

    let testProto = new TestProto
    testProto.codec = TestCodec
    testProto.handler = handle

    let callProto = TestCodec & "/pew"

    proc match(proto: string): bool {.gcsafe.} =
      return proto == callProto

    let switch1 = makeStandardSwitch()
    switch1.mount(testProto, match)

    let switch2 = makeStandardSwitch()
    await switch1.start()
    await switch2.start()

    let stream = await switch2.dial(switch1, callProto)

    check switch1.isConnected(switch2)
    check switch2.isConnected(switch1)

    await stream.writeLp("Hello!")
    let msg = string.fromBytes(await stream.readLp(1024))
    check "Hello!" == msg
    await stream.close()

    await allFuturesRaising(handleFinished.wait(), switch1.stop(), switch2.stop())

    check not switch1.isConnected(switch2)
    check not switch2.isConnected(switch1)

  asyncTest "e2e use connect then dial":
    proc handle(stream: Stream, proto: string) {.async: (raises: [CancelledError]).} =
      try:
        let msg = string.fromBytes(await stream.readLp(1024))
        check "Hello!" == msg
        await stream.writeLp("Hello!")
      except LPStreamError:
        raiseAssert "Unexpected LPStreamError in connect-then-dial test handler"
      finally:
        await stream.close()

    let testProto = new TestProto
    testProto.codec = TestCodec
    testProto.handler = handle

    let switch1 = makeStandardSwitch()
    switch1.mount(testProto)

    let switch2 = makeStandardSwitch()
    await switch1.start()
    await switch2.start()

    await switch2.connect(switch1)
    let stream = await switch2.dial(switch1, TestCodec)

    check switch1.isConnected(switch2)
    check switch2.isConnected(switch1)

    await stream.writeLp("Hello!")
    let msg = string.fromBytes(await stream.readLp(1024))
    check "Hello!" == msg

    await allFuturesRaising(stream.close(), switch1.stop(), switch2.stop())

    check not switch1.isConnected(switch2)
    check not switch2.isConnected(switch1)

  asyncTest "e2e connect to peer with unknown PeerId":
    let resolver = MockResolver.new()
    let switch1 = makeStandardSwitch()
    let switch2 = makeStandardSwitchBuilder().withNameResolver(resolver).build()
    await switch1.start()
    await switch2.start()

    # via dnsaddr
    resolver.txtResponses["_dnsaddr.test.io"] =
      @["dnsaddr=" & $switch1.peerInfo.addrs[0] & "/p2p/" & $switch1.peerInfo.peerId]

    check:
      (await switch2.connect(ma("/dnsaddr/test.io/"), true)) == switch1.peerInfo.peerId
    await switch2.disconnect(switch1)

    # via direct ip
    check not switch2.isConnected(switch1)
    check:
      (await switch2.connect(switch1.peerInfo.addrs[0], true)) == switch1.peerInfo.peerId

    await switch2.disconnect(switch1)

    await allFuturesRaising(switch1.stop(), switch2.stop())

  asyncTest "e2e connect to peer with known PeerId":
    let switch1 = makeStandardSwitch()
    let switch2 = makeStandardSwitch()
    await switch1.start()
    await switch2.start()

    # via direct ip
    check not switch2.isConnected(switch1)

    # without specifying allow unknown, will fail
    expect(DialFailedError):
      discard await switch2.connect(switch1.peerInfo.addrs[0])

    # with invalid PeerId, will fail
    let fakeMa = concat(
        switch1.peerInfo.addrs[0],
        MultiAddress.init(multiCodec("p2p"), PeerId.random().data).tryGet(),
      )
      .tryGet()
    expect(DialFailedError):
      discard (await switch2.connect(fakeMa))

    # real thing works
    let fullAddr = switch1.peerInfo.fullAddrs.tryGet()[0]
    let connectedPeerId = await switch2.connect(fullAddr)
    check connectedPeerId == switch1.peerInfo.peerId

    await switch2.disconnect(switch1)

    await allFuturesRaising(switch1.stop(), switch2.stop())

  asyncTest "e2e should not leak on peer disconnect":
    let switch1 = makeStandardSwitch()
    let switch2 = makeStandardSwitch()
    await switch1.start()
    await switch2.start()

    let startCounts = @[
      switch1.connManager.availableSlots(Direction.In),
      switch1.connManager.availableSlots(Direction.Out),
      switch2.connManager.availableSlots(Direction.In),
      switch2.connManager.availableSlots(Direction.Out),
    ]

    await switch2.connect(switch1)

    check switch1.isConnected(switch2)
    check switch2.isConnected(switch1)

    await switch2.disconnect(switch1)

    check not switch2.isConnected(switch1)
    checkUntilTimeout:
      not switch1.isConnected(switch2)

    checkTracker(LPChannelTrackerName)
    checkTracker(SecureConnTrackerName)

    checkUntilTimeout:
      startCounts ==
        @[
          switch1.connManager.availableSlots(Direction.In),
          switch1.connManager.availableSlots(Direction.Out),
          switch2.connManager.availableSlots(Direction.In),
          switch2.connManager.availableSlots(Direction.Out),
        ]

    await allFuturesRaising(switch1.stop(), switch2.stop())

  asyncTest "e2e should trigger connection events (remote)":
    let switch1 = makeStandardSwitch()
    let switch2 = makeStandardSwitch()

    var step = 0
    var kinds: set[ConnEventKind]
    proc hook(peerId: PeerId, event: ConnEvent) {.async: (raises: [CancelledError]).} =
      kinds = kinds + {event.kind}
      case step
      of 0:
        check:
          event.kind == ConnEventKind.Connected
          peerId == switch1.peerInfo.peerId
      of 1:
        check:
          event.kind == ConnEventKind.Disconnected

        check peerId == switch1.peerInfo.peerId
      else:
        raiseAssert "Connection event hook called more than expected"

      step.inc()

    switch2.addConnEventHandler(hook, ConnEventKind.Connected)
    switch2.addConnEventHandler(hook, ConnEventKind.Disconnected)

    await switch1.start()
    await switch2.start()

    await switch2.connect(switch1)

    check switch1.isConnected(switch2)
    check switch2.isConnected(switch1)

    await switch2.disconnect(switch1)

    check not switch2.isConnected(switch1)
    checkUntilTimeout:
      not switch1.isConnected(switch2)

    checkTracker(LPChannelTrackerName)
    checkTracker(SecureConnTrackerName)

    check:
      kinds == {ConnEventKind.Connected, ConnEventKind.Disconnected}

    await allFuturesRaising(switch1.stop(), switch2.stop())

  asyncTest "e2e should trigger connection events (local)":
    let switch1 = makeStandardSwitch()
    let switch2 = makeStandardSwitch()

    var step = 0
    var kinds: set[ConnEventKind]
    proc hook(peerId: PeerId, event: ConnEvent) {.async: (raises: [CancelledError]).} =
      kinds = kinds + {event.kind}
      case step
      of 0:
        check:
          event.kind == ConnEventKind.Connected
          peerId == switch2.peerInfo.peerId
      of 1:
        check:
          event.kind == ConnEventKind.Disconnected

        check peerId == switch2.peerInfo.peerId
      else:
        raiseAssert "Connection event hook called more than expected"

      step.inc()

    switch1.addConnEventHandler(hook, ConnEventKind.Connected)
    switch1.addConnEventHandler(hook, ConnEventKind.Disconnected)

    await switch1.start()
    await switch2.start()

    await switch2.connect(switch1)

    check switch1.isConnected(switch2)
    check switch2.isConnected(switch1)

    await switch2.disconnect(switch1)

    check not switch2.isConnected(switch1)
    checkUntilTimeout:
      not switch1.isConnected(switch2)

    checkTracker(LPChannelTrackerName)
    checkTracker(SecureConnTrackerName)

    check:
      kinds == {ConnEventKind.Connected, ConnEventKind.Disconnected}

    await allFuturesRaising(switch1.stop(), switch2.stop())

  asyncTest "e2e should trigger peer events (remote)":
    let switch1 = makeStandardSwitch()
    let switch2 = makeStandardSwitch()

    var step = 0
    var kinds: set[PeerEventKind]
    proc handler(
        peerId: PeerId, event: PeerEvent
    ) {.async: (raises: [CancelledError]).} =
      kinds = kinds + {event.kind}
      case step
      of 0:
        check:
          event.kind == PeerEventKind.Joined
          peerId == switch2.peerInfo.peerId
      of 1:
        check:
          event.kind == PeerEventKind.Left
          peerId == switch2.peerInfo.peerId
      else:
        raiseAssert "Peer event handler called more than expected"

      step.inc()

    switch1.addPeerEventHandler(handler, PeerEventKind.Joined)
    switch1.addPeerEventHandler(handler, PeerEventKind.Left)

    await switch1.start()
    await switch2.start()

    await switch2.connect(switch1)

    check switch1.isConnected(switch2)
    check switch2.isConnected(switch1)

    await switch2.disconnect(switch1)

    check not switch2.isConnected(switch1)
    checkUntilTimeout:
      not switch1.isConnected(switch2)

    checkTracker(LPChannelTrackerName)
    checkTracker(SecureConnTrackerName)

    check:
      kinds == {PeerEventKind.Joined, PeerEventKind.Left}

    await allFuturesRaising(switch1.stop(), switch2.stop())

  asyncTest "e2e should trigger peer events (local)":
    let switch1 = makeStandardSwitch()
    let switch2 = makeStandardSwitch()

    var step = 0
    var kinds: set[PeerEventKind]
    proc handler(
        peerId: PeerId, event: PeerEvent
    ) {.async: (raises: [CancelledError]).} =
      kinds = kinds + {event.kind}
      case step
      of 0:
        check:
          event.kind == PeerEventKind.Joined
          peerId == switch1.peerInfo.peerId
      of 1:
        check:
          event.kind == PeerEventKind.Left
          peerId == switch1.peerInfo.peerId
      else:
        raiseAssert "Peer event handler called more than expected"

      step.inc()

    switch2.addPeerEventHandler(handler, PeerEventKind.Joined)
    switch2.addPeerEventHandler(handler, PeerEventKind.Left)

    await switch1.start()
    await switch2.start()

    await switch2.connect(switch1)

    check switch1.isConnected(switch2)
    check switch2.isConnected(switch1)

    await switch2.disconnect(switch1)

    check not switch2.isConnected(switch1)
    checkUntilTimeout:
      not switch1.isConnected(switch2)

    checkTracker(LPChannelTrackerName)
    checkTracker(SecureConnTrackerName)

    check:
      kinds == {PeerEventKind.Joined, PeerEventKind.Left}

    await allFuturesRaising(switch1.stop(), switch2.stop())

  asyncTest "e2e should trigger peer events only once per peer":
    let switch1 = makeStandardSwitchBuilder().withMaxConnsPerPeer(2).build()

    # use same private keys to emulate two connection from same peer
    let privKey = PrivateKey.random(rng()).tryGet()
    let switch2 = makeStandardSwitchBuilder().withPrivateKey(privKey).build()

    let switch3 = makeStandardSwitchBuilder().withPrivateKey(privKey).build()

    var step = 0
    var kinds: set[PeerEventKind]
    proc handler(
        peerId: PeerId, event: PeerEvent
    ) {.async: (raises: [CancelledError]).} =
      kinds = kinds + {event.kind}
      case step
      of 0:
        check:
          event.kind == PeerEventKind.Joined
      of 1:
        check:
          event.kind == PeerEventKind.Left
      else:
        raiseAssert "Peer event handler called more than expected"

      step.inc()

    switch1.addPeerEventHandler(handler, PeerEventKind.Joined)
    switch1.addPeerEventHandler(handler, PeerEventKind.Left)

    await switch1.start()
    await switch2.start()
    await switch3.start()

    await switch2.connect(switch1) # should trigger 1st Join event
    await switch3.connect(switch1) # should trigger 2nd Join event

    check switch1.isConnected(switch2)
    check switch2.isConnected(switch1)
    check switch3.isConnected(switch1)

    await switch2.disconnect(switch1) # should trigger 1st Left event
    await switch3.disconnect(switch1) # should trigger 2nd Left event

    check not switch2.isConnected(switch1)
    check not switch3.isConnected(switch1)
    checkUntilTimeout:
      not switch1.isConnected(switch2)
    checkUntilTimeout:
      not switch1.isConnected(switch3)

    checkTracker(LPChannelTrackerName)
    checkTracker(SecureConnTrackerName)

    check:
      kinds == {PeerEventKind.Joined, PeerEventKind.Left}

    await allFuturesRaising(switch1.stop(), switch2.stop(), switch3.stop())

  asyncTest "e2e should allow dropping peer from connection events":
    # use same private keys to emulate two connection from same peer
    let
      privateKey = PrivateKey.random(rng()).tryGet()
      peerInfo = PeerInfo.new(privateKey)

    var switches: seq[Switch]
    let onDisconnect = newWaitGroup(1)
    let onConnect = newWaitGroup(1)

    proc hook(peerId: PeerId, event: ConnEvent) {.async: (raises: [CancelledError]).} =
      try:
        case event.kind
        of ConnEventKind.Connected:
          await onConnect.wait()
          await switches[0].disconnect(peerInfo) # trigger disconnect
        of ConnEventKind.Disconnected:
          check not switches[0].isConnected(peerInfo)
          onDisconnect.done()
      except DialFailedError:
        raiseAssert "Unexpected DialFailedError in connection event hook"

    switches.add(makeStandardSwitch())

    switches[0].addConnEventHandler(hook, ConnEventKind.Connected)
    switches[0].addConnEventHandler(hook, ConnEventKind.Disconnected)
    await switches[0].start()

    switches.add(makeStandardSwitchBuilder().withPrivateKey(privateKey).build())
    await switches[1].connect(switches[0].peerInfo.peerId, switches[0].peerInfo.addrs)
    onConnect.done()

    await onDisconnect.wait()

    await allFuturesRaising(switches.mapIt(it.stop()))

  asyncTest "e2e should allow dropping multiple connections for peer from connection events":
    let privateKey = PrivateKey.random(rng()).tryGet()
    let peerInfo = PeerInfo.new(privateKey)

    var switches: seq[Switch]
    let allDisconnected = newWaitGroup(5)
    let allConnected = newWaitGroup(5)

    proc hook(_: PeerId, event: ConnEvent) {.async: (raises: [CancelledError]).} =
      case event.kind
      of ConnEventKind.Connected:
        allConnected.done()
      of ConnEventKind.Disconnected:
        allDisconnected.done()

    # Start first switch
    switches.add(
      makeStandardSwitchBuilder(TcpAutoAddress).withMaxConnsPerPeer(10).build()
    )
    switches[0].addConnEventHandler(hook, ConnEventKind.Connected)
    switches[0].addConnEventHandler(hook, ConnEventKind.Disconnected)
    await switches[0].start()

    # Connect remaining switches sequentially
    for i in 1 .. 5:
      switches.add(
        makeStandardSwitchBuilder(TcpAutoAddress).withPrivateKey(privateKey).build()
      )
      switches[i].addConnEventHandler(hook, ConnEventKind.Connected)
      switches[i].addConnEventHandler(hook, ConnEventKind.Disconnected)
      await switches[i].connect(switches[0].peerInfo.peerId, switches[0].peerInfo.addrs)

    # Wait until all 5 are connected
    await allConnected.wait()

    # Trigger disconnect safely
    await switches[0].disconnect(peerInfo)

    # Wait until all disconnected
    await allDisconnected.wait()
    check not switches[0].isConnected(peerInfo)

    checkUntilTimeout:
      not isCounterLeaked(LPChannelTrackerName)
      not isCounterLeaked(SecureConnTrackerName)

    await allFuturesRaising(switches[0].stop())

  asyncTest "e2e drop peer from inside its own stream handler":
    let disconnected = newWaitGroup(1)
    let futSwitch1Connected = newWaitGroup(1)
    var events: set[PeerEventKind]

    let switch1 = makeStandardSwitch(TcpAutoAddress)
    let switch2 = makeStandardSwitch(TcpAutoAddress)

    proc handle(stream: Stream, proto: string) {.async: (raises: [CancelledError]).} =
      # Wait for the remote's dial to fully complete before disconnecting,
      # to avoid racing with multistream protocol negotiation completion
      # (the handler fires before the remote reads the protocol confirmation).
      try:
        await stream.writeLp("ready")
        await futSwitch1Connected.wait()
        await switch1.disconnect(stream.peerId)
        disconnected.done()
      except LPStreamError:
        raiseAssert "Unexpected LPStreamError in protocol handler"
      finally:
        await stream.close()

    let testProto = new TestProto
    testProto.codec = TestCodec
    testProto.handler = handle
    switch1.mount(testProto)

    proc peerHandler(
        peerId: PeerId, event: PeerEvent
    ) {.async: (raises: [CancelledError]).} =
      events.incl(event.kind)

    switch1.addPeerEventHandler(peerHandler, PeerEventKind.Joined)
    switch1.addPeerEventHandler(peerHandler, PeerEventKind.Left)

    await switch1.start()
    await switch2.start()

    let stream = await switch2.dial(switch1, TestCodec)

    check string.fromBytes(await stream.readLp(1024)) == "ready"
    # Signal after reading the optimistic negotiation response.
    futSwitch1Connected.done()

    # with the deadlock, the disconnect never completes and this times out
    await disconnected.wait()

    checkUntilTimeout:
      not switch1.isConnected(switch2)
      not switch2.isConnected(switch1)
      PeerEventKind.Left in events

    await stream.closeWithEOF()
    await allFuturesRaising(switch1.stop(), switch2.stop())

  asyncTest "e2e closing remote raw connection should not leak":
    let transport = TcpTransport.new(upgrade = Upgrade())
    await transport.start(@[TcpWildcardAddress])

    proc acceptHandler() {.async.} =
      let rawConn = await transport.accept()
      await rawConn.closeWithEOF()

    let handlerWait = acceptHandler()
    let switch = makeStandardSwitch(TcpAutoAddress)

    await switch.start()

    var peerId = PeerId.init(PrivateKey.random(ECDSA, rng()).get()).get()
    expect DialFailedError:
      await switch.connect(peerId, transport.addrs)

    await handlerWait

    checkTracker(LPChannelTrackerName)
    checkTracker(SecureConnTrackerName)
    checkTracker(ChronosStreamTrackerName)

    await allFuturesRaising(transport.stop(), switch.stop())

  asyncTest "e2e calling closeWithEOF on the same stream should not assert":
    proc handle(stream: Stream, proto: string) {.async: (raises: [CancelledError]).} =
      try:
        discard await stream.readLp(100)
      except LPStreamError:
        check true # should be here

    let testProto = new TestProto
    testProto.codec = TestCodec
    testProto.handler = handle

    let switch1 = makeStandardSwitch()
    switch1.mount(testProto)

    let switch2 = makeStandardSwitch()

    await switch1.start()

    let stream = await switch2.dial(switch1, TestCodec)

    proc closeReader() {.async.} =
      await stream.closeWithEOF()

    var readers: seq[Future[void]]
    for i in 0 .. 10:
      readers.add(closeReader())

    await allFuturesRaising(readers)
    await switch2.stop() #Otherwise this leaks
    checkUntilTimeout:
      not switch1.isConnected(switch2)

    checkTracker(LPChannelTrackerName)
    checkTracker(SecureConnTrackerName)
    checkTracker(ChronosStreamTrackerName)

    await switch1.stop()

  asyncTest "connect to inexistent peer":
    let switch2 = makeStandardSwitch(TcpAutoAddress)
    await switch2.start()
    let someAddr = ma("/ip4/127.128.0.99")
    let seckey = PrivateKey.random(ECDSA, rng()).get()
    let somePeer = PeerInfo.new(seckey, [someAddr])
    expect(DialFailedError):
      discard await switch2.dial(somePeer, TestCodec)
    await switch2.stop()

  asyncTest "e2e total connection limits on incoming connections":
    var switches: seq[Switch]
    let destSwitch = makeStandardSwitchBuilder(TcpAutoAddress)
      .withConnectionLimits(ConnectionLimits.maxTotal(3))
      .build()
    switches.add(destSwitch)
    await destSwitch.start()

    let destPeerInfo = destSwitch.peerInfo
    for i in 0 ..< 3:
      let switch = makeStandardSwitch(TcpAutoAddress)
      switches.add(switch)
      await switch.start()

      await switch.connect(destPeerInfo)
      # The dialer can finish before the receiver completes its upgrade. Wait
      # for admission to settle so the next dial tests the connection limit.
      checkUntilTimeout:
        destSwitch.isConnected(switch) and destSwitch.pendingUpgrades == 0

    check destSwitch.connManager.availableSlots(Direction.In) == 0

    let switchFail = makeStandardSwitch(TcpAutoAddress)
    switches.add(switchFail)
    await switchFail.start()

    expect DialFailedError:
      await switchFail.connect(destPeerInfo)

    await allFuturesRaising(switches.mapIt(it.stop()))

  asyncTest "an opt-in outbound reserve leaves room for repair dials":
    let server = makeStandardSwitchBuilder(TcpAutoAddress)
      .withMaxConnections(3, outboundReserve = 1)
      .build()
    let peers = (0 ..< 3).mapIt(makeStandardSwitch(TcpAutoAddress))
    startAndDeferStop(@[server] & peers)
    for peer in peers[0 .. 1]:
      await peer.connect(server)
      checkUntilTimeout:
        server.pendingUpgrades == 0
    expect DialFailedError:
      await peers[2].connect(server)
    await server.connect(peers[2])
    check:
      server.isConnected(peers[2])
      server.connManager.availableSlots(Direction.In) == 0
      server.connManager.availableSlots(Direction.Out) == 0

  asyncTest "e2e total connection limits on outgoing connections":
    var switches: seq[Switch]
    for i in 0 ..< 3:
      switches.add(makeStandardSwitch(TcpAutoAddress))
      await switches[i].start()

    let srcSwitch = makeStandardSwitchBuilder(TcpAutoAddress)
      .withConnectionLimits(ConnectionLimits.maxTotal(3))
      .build()
    await srcSwitch.start()

    let dstSwitch = makeStandardSwitch(TcpAutoAddress)
    await dstSwitch.start()

    for s in switches:
      await srcSwitch.connect(s)

    check srcSwitch.connManager.availableSlots(Direction.Out) == 0
    expect DialFailedError:
      await srcSwitch.connect(dstSwitch)

    switches.add(srcSwitch)
    switches.add(dstSwitch)
    await allFuturesRaising(switches.mapIt(it.stop()))

  asyncTest "e2e max incoming connection limits":
    var switches: seq[Switch]
    let destSwitch = makeStandardSwitchBuilder(TcpAutoAddress)
      .withConnectionLimits(ConnectionLimits.maxInOut(3, 1))
      .build()
    switches.add(destSwitch)
    await destSwitch.start()

    let destPeerInfo = destSwitch.peerInfo
    for i in 0 ..< 3:
      let switch = makeStandardSwitch(TcpAutoAddress)
      switches.add(switch)
      await switch.start()

      await switch.connect(destPeerInfo)
      checkUntilTimeout:
        destSwitch.isConnected(switch) and destSwitch.pendingUpgrades == 0

    check destSwitch.connManager.availableSlots(Direction.In) == 0

    let switchFail = makeStandardSwitch(TcpAutoAddress)
    switches.add(switchFail)
    await switchFail.start()

    expect DialFailedError:
      await switchFail.connect(destPeerInfo)

    await allFuturesRaising(switches.mapIt(it.stop()))

  asyncTest "e2e max outgoing connection limits":
    var switches: seq[Switch]
    for i in 0 ..< 3:
      switches.add(makeStandardSwitch(TcpAutoAddress))
      await switches[i].start()

    let srcSwitch = makeStandardSwitchBuilder(TcpAutoAddress)
      .withConnectionLimits(ConnectionLimits.maxInOut(1, 3))
      .build()
    await srcSwitch.start()

    let dstSwitch = makeStandardSwitch(TcpAutoAddress)
    await dstSwitch.start()

    for s in switches:
      await srcSwitch.connect(s)

    expect DialFailedError:
      await srcSwitch.connect(dstSwitch)

    switches.add(srcSwitch)
    switches.add(dstSwitch)

    await allFuturesRaising(switches.mapIt(it.stop()))

  asyncTest "e2e peer store":
    let handleFinished = newWaitGroup(1)
    proc handle(stream: Stream, proto: string) {.async: (raises: [CancelledError]).} =
      try:
        let msg = string.fromBytes(await stream.readLp(1024))
        check "Hello!" == msg
        await stream.writeLp("Hello!")
      except LPStreamError:
        raiseAssert "Unexpected LPStreamError in peer store test handler"
      finally:
        await stream.close()
        handleFinished.done()

    let testProto = new TestProto
    testProto.codec = TestCodec
    testProto.handler = handle

    let switch1 = makeStandardSwitch(TcpAutoAddress)
    switch1.mount(testProto)
    await switch1.start()

    let switch2 =
      makeStandardSwitchBuilder(TcpAutoAddress).withPeerStore(capacity = 0).build()
    await switch2.start()

    let stream = await switch2.dial(switch1, TestCodec)

    check switch1.isConnected(switch2)
    check switch2.isConnected(switch1)

    await stream.writeLp("Hello!")
    let msg = string.fromBytes(await stream.readLp(1024))
    check "Hello!" == msg
    await stream.close()

    await allFuturesRaising(handleFinished.wait(), switch1.stop(), switch2.stop())

    check not switch1.isConnected(switch2)
    check not switch2.isConnected(switch1)

    check:
      switch1.peerStore[AddressBook][switch2.peerInfo.peerId] == switch2.peerInfo.addrs
      switch1.peerStore[ProtoBook][switch2.peerInfo.peerId] == switch2.peerInfo.protocols

      switch1.peerStore[LastSeenBook][switch2.peerInfo.peerId].isSome()

      switch1.peerInfo.peerId notin switch2.peerStore[AddressBook]
      switch1.peerInfo.peerId notin switch2.peerStore[ProtoBook]

  asyncTest "e2e LastSeenOutboundBook tracks outbound connections":
    let handleFinished = newWaitGroup(1)
    proc handle(stream: Stream, proto: string) {.async: (raises: [CancelledError]).} =
      try:
        let msg = string.fromBytes(await stream.readLp(1024))
        check "Hello!" == msg
        await stream.writeLp("Hello!")
      except LPStreamError:
        raiseAssert "Unexpected LPStreamError in LastSeenOutboundBook test handler"
      finally:
        await stream.close()
        handleFinished.done()

    let testProto = new TestProto
    testProto.codec = TestCodec
    testProto.handler = handle

    let switch1 = makeStandardSwitch()
    switch1.mount(testProto)

    let switch2 = makeStandardSwitch()
    await switch1.start()
    await switch2.start()

    # Switch2 dials switch1 (outbound from switch2's perspective)
    let stream = await switch2.dial(switch1, TestCodec)

    check switch1.isConnected(switch2)
    check switch2.isConnected(switch1)

    await stream.writeLp("Hello!")
    let msg = string.fromBytes(await stream.readLp(1024))
    check "Hello!" == msg
    await stream.close()

    await allFuturesRaising(handleFinished.wait(), switch1.stop(), switch2.stop())

    # Switch2 dialed switch1, so switch2 should have switch1 in LastSeenOutboundBook
    check:
      # Switch2 made an outbound connection to switch1
      switch2.peerStore[LastSeenOutboundBook][switch1.peerInfo.peerId].isSome()
      # Switch1 received an inbound connection from switch2, so NO entry in LastSeenOutboundBook
      switch1.peerStore[LastSeenOutboundBook][switch2.peerInfo.peerId].isNone()
      # Both should have entries in regular LastSeenBook (stores all connections)
      switch2.peerStore[LastSeenBook][switch1.peerInfo.peerId].isSome()
      switch1.peerStore[LastSeenBook][switch2.peerInfo.peerId].isSome()

  asyncTest "e2e should allow multiple local addresses":
    when defined(windows):
      # this randomly locks the Windows CI job
      skip()
    else:
      proc handle(stream: Stream, proto: string) {.async: (raises: [CancelledError]).} =
        try:
          let msg = string.fromBytes(await stream.readLp(1024))
          check "Hello!" == msg
          await stream.writeLp("Hello!")
        except LPStreamError:
          raiseAssert "Unexpected LPStreamError in multiple local addresses test handler"
        finally:
          await stream.close()

      let testProto = new TestProto
      testProto.codec = TestCodec
      testProto.handler = handle

      let addrs = @[TcpAutoAddressIP4, TcpAutoAddressIP6]

      let switch1 = makeStandardSwitch(addrs)
      switch1.mount(testProto)

      let switch2 = makeStandardSwitch(TcpAutoAddress)
      let switch3 = makeStandardSwitch(TcpAutoAddress)

      await allFuturesRaising(switch1.start(), switch2.start(), switch3.start())

      check IP4.matchPartial(switch1.peerInfo.addrs[0])
      check IP6.matchPartial(switch1.peerInfo.addrs[1])

      let stream = await switch2.dial(
        switch1.peerInfo.peerId, @[switch1.peerInfo.addrs[0]], TestCodec
      )

      check switch1.isConnected(switch2)
      check switch2.isConnected(switch1)

      await stream.writeLp("Hello!")
      check "Hello!" == string.fromBytes(await stream.readLp(1024))
      await stream.close()

      let connv6 = await switch3.dial(
        switch1.peerInfo.peerId, @[switch1.peerInfo.addrs[1]], TestCodec
      )

      check switch1.isConnected(switch3)
      check switch3.isConnected(switch1)

      await connv6.writeLp("Hello!")
      check "Hello!" == string.fromBytes(await connv6.readLp(1024))
      await connv6.close()

      await allFuturesRaising(switch1.stop(), switch2.stop(), switch3.stop())

      check not switch1.isConnected(switch2)
      check not switch2.isConnected(switch1)

  asyncTest "e2e dial dns4 address":
    let resolver = MockResolver.new()
    resolver.ipResponses[("localhost", false)] = @["127.0.0.1"]
    resolver.ipResponses[("localhost", true)] = @["::1"]

    let
      srcSwitch =
        makeStandardSwitchBuilder(TcpAutoAddress).withNameResolver(resolver).build()
      destSwitch = makeStandardSwitch(TcpAutoAddress)

    await destSwitch.start()
    await srcSwitch.start()

    let testAddr = ma("/dns4/localhost/") & destSwitch.peerInfo.addrs[0][1].tryGet()

    await srcSwitch.connect(destSwitch.peerInfo.peerId, @[testAddr])
    check srcSwitch.isConnected(destSwitch)

    await destSwitch.stop()
    await srcSwitch.stop()

  asyncTest "e2e dial dnsaddr with multiple transports":
    let resolver = MockResolver.new()

    let
      srcTcpSwitch =
        makeStandardSwitchBuilder(TcpAutoAddress).withNameResolver(resolver).build()
      srcWsSwitch =
        makeStandardSwitchBuilder(WsAutoAddress).withNameResolver(resolver).build()
      destSwitch = makeStandardSwitch(@[TcpAutoAddress, WsAutoAddress])

    await destSwitch.start()
    await srcWsSwitch.start()

    resolver.txtResponses["_dnsaddr.test.io"] = @[
      "dnsaddr=/dns4/localhost" & $destSwitch.peerInfo.addrs[0][1 ..^ 1].tryGet() &
        "/p2p/" & $destSwitch.peerInfo.peerId,
      "dnsaddr=/dns4/localhost" & $destSwitch.peerInfo.addrs[1][1 ..^ 1].tryGet(),
    ]
    resolver.ipResponses[("localhost", false)] = @["127.0.0.1"]

    let testAddr = ma("/dnsaddr/test.io/")

    await srcTcpSwitch.connect(destSwitch.peerInfo.peerId, @[testAddr])
    check srcTcpSwitch.isConnected(destSwitch)

    await srcWsSwitch.connect(destSwitch.peerInfo.peerId, @[testAddr])
    check srcWsSwitch.isConnected(destSwitch)

    await destSwitch.stop()
    await srcWsSwitch.stop()
    await srcTcpSwitch.stop()

  asyncTest "e2e quic transport":
    let
      srcSwitch = makeStandardSwitch(QuicAutoAddress)
      destSwitch = makeStandardSwitch(QuicAutoAddress)

    await destSwitch.start()
    await srcSwitch.start()

    await srcSwitch.connect(destSwitch)
    check srcSwitch.isConnected(destSwitch)

    await destSwitch.stop()
    await srcSwitch.stop()

  asyncTest "e2e multiple transports coexistence":
    let
      destSwitch = makeStandardSwitch(@[TcpAutoAddress, WsAutoAddress, QuicAutoAddress])
      srcTcpSwitch = makeStandardSwitch(TcpAutoAddress)
      srcWsSwitch = makeStandardSwitch(WsAutoAddress)
      srcQuicSwitch = makeStandardSwitch(QuicAutoAddress)

    let switches = @[destSwitch, srcTcpSwitch, srcWsSwitch, srcQuicSwitch]
    await allFutures(switches.mapIt(it.start()))
    defer:
      await allFutures(switches.mapIt(it.stop()))

    # Verify all three transport types are available in destSwitch
    check destSwitch.peerInfo.addrs.len == 3

    # Test TCP transport connection
    let tcpAddr = destSwitch.peerInfo.addrs.filterIt(TCP.match(it))[0]
    await srcTcpSwitch.connect(destSwitch.peerInfo.peerId, @[tcpAddr])
    check srcTcpSwitch.isConnected(destSwitch)

    # Test WebSocket transport connection
    let wsAddr = destSwitch.peerInfo.addrs.filterIt(WebSockets.match(it))[0]
    await srcWsSwitch.connect(destSwitch.peerInfo.peerId, @[wsAddr])
    check srcWsSwitch.isConnected(destSwitch)

    # Test QUIC transport connection
    let quicAddr = destSwitch.peerInfo.addrs.filterIt(QUIC_V1.match(it))[0]
    await srcQuicSwitch.connect(destSwitch.peerInfo.peerId, @[quicAddr])
    check srcQuicSwitch.isConnected(destSwitch)

  asyncTest "mount unstarted protocol":
    let handleFinished = newWaitGroup(1)
    proc handle(stream: Stream, proto: string) {.async: (raises: [CancelledError]).} =
      try:
        check "test123" == string.fromBytes(await stream.readLp(1024))
        await stream.writeLp("test456")
      except LPStreamError:
        raiseAssert "Unexpected LPStreamError in mount unstarted protocol test handler"
      finally:
        await stream.close()
        handleFinished.done()

    let
      src = makeStandardSwitch()
      dst = makeStandardSwitch()
      testProto = new TestProto
    testProto.codec = TestCodec
    testProto.handler = handle

    await src.start()
    await dst.start()
    defer:
      await allFutures(@[src, dst].mapIt(it.stop()))
    expect LPError:
      dst.mount(testProto)
    await testProto.start()
    dst.mount(testProto)

    let stream = await src.dial(dst, TestCodec)

    await stream.writeLp("test123")
    check "test456" == string.fromBytes(await stream.readLp(1024))
    await stream.close()
    await handleFinished.wait()

  test "tryMount rejects a protocol with no handler or codec":
    let switch = makeStandardSwitch()

    let noHandler = new TestProto
    noHandler.codec = TestCodec
    check switch.tryMount(noHandler).isOfError(MissingHandlerCause)

    let noCodec = LPProtocol.new(
      @[""],
      proc(stream: Stream, proto: string) {.async: (raises: [CancelledError]).} =
        discard,
    )
    check switch.tryMount(noCodec).isOfError(MissingCodecCause)
    check TestCodec notin switch.peerInfo.protocols

  asyncTest "switch failing to start stops properly":
    let switch = makeStandardSwitch(@[TcpWildcardAddress, ma("/ip4/1.1.1.1/tcp/0")])

    expect LPError:
      await switch.start()
    # test is that this doesn't leak

  asyncTest "retried start after a failed start listens on the original addresses":
    let listenAddrs = @[TcpAutoAddress, WsAutoAddress]
    let (switch, ws) = makeFailingWsSwitch(listenAddrs)
    ws.fail = true

    expect LPError:
      await switch.start()
    check switch.addressManager.boundAddrs == listenAddrs

    ws.fail = false
    await switch.start()
    defer:
      await switch.stop()

    check switch.addressManager.boundAddrs.len == listenAddrs.len
    check switch.addressManager.boundAddrs.countIt(TCP.match(it)) == 1
    check switch.addressManager.boundAddrs.countIt(WebSockets.match(it)) == 1
    check switch.transports.allIt(it.running)

  asyncTest "cancelled start restores the original listen addresses":
    let listenAddrs = @[TcpAutoAddress, WsAutoAddress]
    let (switch, ws) = makeFailingWsSwitch(listenAddrs)
    ws.entered = newAsyncEvent()
    ws.gate = newFuture[void]("test.gate")

    let startFut = switch.start()
    await ws.entered.wait()
    await startFut.cancelAndWait()
    check switch.addressManager.boundAddrs == listenAddrs

    ws.gate.complete()
    await switch.stop()

  asyncTest "stopping during transport startup prevents a late listener":
    let (switch, ws) = makeFailingWsSwitch(@[WsAutoAddress])
    ws.entered = newAsyncEvent()
    ws.gate = newFuture[void]("test.transportStartGate")

    let startFut = switch.start()
    await ws.entered.wait()
    await switch.stop()
    ws.gate.complete()
    expect LPError:
      await startFut
    check:
      not switch.started
      not ws.running

  asyncTest "stopping during protocol startup fails startup":
    let switch = makeStandardSwitch()
    let protocol = BlockingStartProto(
      entered: newAsyncEvent(),
      gate: Future[void].Raising([CancelledError]).init("test.protocolStartGate"),
    )
    protocol.codec = TestCodec
    protocol.handler = proc(
        stream: Stream, proto: string
    ) {.async: (raises: [CancelledError]).} =
      discard
    switch.mount(protocol)

    let startFut = switch.start()
    await protocol.entered.wait()
    await switch.stop()
    protocol.gate.complete()
    expect LPError:
      await startFut
    check not switch.started
    check switch.stopping
    check protocol.stopCalls == 1

  asyncTest "starting two times does not crash":
    let switch = makeStandardSwitch()

    await switch.start()
    await switch.start()

    await allFuturesRaising(switch.stop())

  asyncTest "withAnnouncedAddresses overrides what peers see":
    # Bind locally, but advertise a fake public address. Listen addrs must
    # reflect the actual bound socket; announced addrs must be returned by
    # peerInfo.addrs verbatim regardless of the mapper chain (including the
    # wildcard resolver, which would normally rewrite/expand listenAddrs).
    let
      announcedAddr = ma("/ip4/203.0.113.7/tcp/9000")
      switch = makeStandardSwitchBuilder(TcpAutoAddress)
        .withAnnouncedAddresses(@[announcedAddr])
        .build()

    await switch.start()
    defer:
      await switch.stop()

    # Transport actually bound a local socket — listenAddrs is populated, and
    # the *original* zero-port address has been resolved to something else.
    check switch.addressManager.boundAddrs.len == 1
    check switch.addressManager.boundAddrs[0] != TcpAutoAddress

    # Announced set wins regardless of wildcard-resolver or other mappers.
    check switch.peerInfo.addrs == @[announcedAddr]

  asyncTest "closing a batch publishes a deferred address change":
    let switch = makeStandardSwitch(TcpAutoAddress)
    await switch.start()
    defer:
      await switch.stop()

    let extra = ma("/ip4/127.0.0.1/tcp/9999")
    switch.addressManager.setBoundAddrs(switch.addressManager.boundAddrs & @[extra])
    switch.addressManager.beginBatch()
    switch.addressManager.beginBatch()
    await switch.addressRefreshFut
    check extra notin switch.peerInfo.addrs
    discard await switch.addressManager.endBatchAndRefresh()
    check extra notin switch.peerInfo.addrs
    discard await switch.addressManager.endBatchAndRefresh()
    checkUntilTimeout:
      extra in switch.peerInfo.addrs

  asyncTest "closing a batch publishes an interrupted address refresh":
    let switch = makeStandardSwitch(TcpAutoAddress)
    await switch.start()
    defer:
      await switch.stop()

    let
      extra = ma("/ip4/127.0.0.1/tcp/9998")
      entered = newAsyncEvent()
      gate = Future[void].Raising([CancelledError]).init("mapper gate")
    let mapper: AddressMapper = proc(
        input: seq[MultiAddress]
    ): Future[seq[MultiAddress]] {.async: (raises: [CancelledError]).} =
      entered.fire()
      await gate
      input & @[extra]

    switch.addressManager.addMapper(mapper, AddrSource.PortMapped)
    await entered.wait()
    switch.addressManager.beginBatch()
    gate.complete()
    await switch.addressRefreshFut
    check extra notin switch.peerInfo.addrs
    discard await switch.addressManager.endBatchAndRefresh()
    checkUntilTimeout:
      extra in switch.peerInfo.addrs

  test "withUndialableAddresses and withAgentVersion reach the built switch":
    let switch = makeStandardSwitchBuilder(TcpAutoAddress)
      .withUndialableAddresses()
      .withAgentVersion("test-agent/1.0")
      .build()

    check:
      switch.peerStore.allowUndialableAddrs
      switch.peerInfo.agentVersion == "test-agent/1.0"

  test "a builder without an rng or secure manager defaults to Noise":
    let switch = SwitchBuilder
      .new()
      .withAddresses(@[TcpAutoAddress])
      .withTcpTransport()
      .withMplex()
      .build()

    check:
      switch.transports.len == 1
      switch.transports[0].upgrader.secureManagers.len == 1
      switch.transports[0].upgrader.secureManagers[0] of Noise

  asyncTest "accept loop handles more peers than the pending upgrade budget":
    const BatchSize = MaxPendingUpgradesPerSource
    const NumPeers = 85
    let server = makeStandardSwitchBuilder(TcpAutoAddress)
      .withConnectionLimits(ConnectionLimits.maxTotal(NumPeers))
      .build()
    await server.start()

    var clients: seq[Switch]
    for _ in 0 ..< NumPeers:
      clients.add(makeStandardSwitch(TcpAutoAddress))
    await allFuturesRaising(clients.mapIt(it.start()))

    for i in countup(0, clients.high, BatchSize):
      await allFuturesRaising(
        clients[i .. min(i + BatchSize - 1, clients.high)].mapIt(it.connect(server))
      )
      checkUntilTimeout:
        server.pendingUpgrades == 0

    await allFuturesRaising(clients.mapIt(it.stop()) & @[server.stop()])

proc makePusherSwitch(): Switch {.raises: [LPError].} =
  makeStandardSwitchBuilder(TcpAutoAddress).withIdentifyPusher().build()

proc startConnectedPushers(
    switch1, switch2: Switch
) {.async: (raises: [CancelledError, LPError]).} =
  await switch1.start()
  await switch2.start()

  # the listener pusher tracks the dialer on Identified, after ProtoBook is set
  let identified = newAsyncEvent()
  proc onIdentified(
      peerId: PeerId, event: PeerEvent
  ) {.async: (raises: [CancelledError]).} =
    identified.fire()

  switch2.addPeerEventHandler(onIdentified, PeerEventKind.Identified)
  defer:
    switch2.removePeerEventHandler(onIdentified, PeerEventKind.Identified)

  await switch1.connect(switch2)
  await identified.wait()
  check IdentifyPushCodec in switch2.peerStore[ProtoBook][switch1.peerInfo.peerId]
  check switch1.isConnected(switch2)
  check switch2.isConnected(switch1)

suite "Switch :: IdentifyPusher Service":
  asyncTest "broadcasts on mount of new protocol":
    let switch1 = makePusherSwitch()
    let switch2 = makePusherSwitch()
    defer:
      await allFutures(switch1.stop(), switch2.stop())
    await startConnectedPushers(switch1, switch2)

    # mount new protocol to switch2
    let codecs = "/switch/protocol/1.0.0"
    proc dummyHandler(
        stream: Stream, proto: string
    ): Future[void] {.async: (raises: [CancelledError]).} =
      await stream.close()

    let dummy = LPProtocol.new(@[codecs], dummyHandler)
    await dummy.start()
    switch2.mount(dummy)

    # switch1 should get information about new protocol
    checkUntilTimeout:
      codecs in switch1.peerStore[ProtoBook][switch2.peerInfo.peerId]

  asyncTest "broadcasts on updateAddrs":
    let switch1 = makePusherSwitch()
    let switch2 = makePusherSwitch()
    defer:
      await allFutures(switch1.stop(), switch2.stop())
    await startConnectedPushers(switch1, switch2)

    # switch2 starts listening on new address
    let extra = ma("/ip4/127.0.0.1/tcp/999")
    switch2.addressManager.setBoundAddrs(switch2.addressManager.boundAddrs & @[extra])
    await switch2.refreshAddresses()

    # switch1 should receive new address
    checkUntilTimeout:
      extra in switch1.peerStore[AddressBook][switch2.peerInfo.peerId]

  asyncTest "restarted switch accepts identified connections":
    let listener = makeStandardSwitch(TcpAutoAddress)
    let dialer = makeStandardSwitch(TcpAutoAddress)
    await listener.start()
    await listener.stop()
    await listener.start()
    await dialer.start()
    defer:
      await allFutures(listener.stop(), dialer.stop())
    await dialer.connect(listener)
    check listener.isConnected(dialer)
    check (await listener.connManager.waitForPeerReady(dialer.peerInfo.peerId))
