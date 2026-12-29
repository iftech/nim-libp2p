# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[importutils, sets]
import chronos, metrics, sequtils, results, stew/byteutils
import
  ../../libp2p/[
    builders,
    dialcandidate,
    muxers/muxer,
    nameresolving/mockresolver,
    nameresolving/nameresolver,
    peerstore,
    rankeddial,
    stream/bridgestream,
    switch,
    transports/transport,
    upgrademngrs/muxedupgrade,
    upgrademngrs/upgrade,
  ]
import ../stubs/transportstub
import
  ../tools/[
    unittest, futures, switch_builder, crypto, multiaddress, resolver, stall_server,
    metrics_utils,
  ]

privateAccess(PeerStore)

const ImmediateBackoff =
  DialBackoffConfig(tolerance: 0, base: 1.minutes, factor: 2, maxDelay: 1.minutes)
  ## One failure holds an address or a peer off for the rest of the test.

proc replaceIdentifyHandler(sw: Switch, handler: LPProtoHandler) =
  for holder in sw.ms.handlers:
    if IdentifyCodec in holder.protos:
      holder.protocol.handler = handler

proc stallIdentify(sw: Switch) =
  ## Never answer identify, so only the identify budget can end the dial.
  proc stall(stream: Stream, proto: ProtoCodec) {.async: (raises: [CancelledError]).} =
    await stream.join()

  sw.replaceIdentifyHandler(stall)

proc stallAfterIdentify(sw: Switch) =
  ## Answer identify, then hold the stream open so no EOF ever arrives.
  let pusher = IdentifyPush.new()
  proc hold(stream: Stream, proto: ProtoCodec) {.async: (raises: [CancelledError]).} =
    try:
      await pusher.push(sw.peerInfo, stream)
    except LPStreamError:
      discard
    await stream.join()

  sw.replaceIdentifyHandler(hold)

proc relayAddr(relay: string): MultiAddress =
  ma(relay & "/p2p/" & $PeerId.random() & "/p2p-circuit")

proc rankOf(address: MultiAddress): DialRank =
  DialCandidate(address: address).dialRank()

proc makeTcpAddrs(count: int): seq[MultiAddress] =
  (0 ..< count).mapIt(ma("/ip4/1.2.3.4/tcp/" & $(4001 + it)))

type RankedDialMetrics = object
  directWins, cancelled, dials, candidates: float64

proc rankedDialMetrics(): RankedDialMetrics =
  {.gcsafe.}:
    RankedDialMetrics(
      directWins: metricValue(libp2p_dial_winner_rank, [$DialRank.Direct]),
      cancelled: metricValue(libp2p_dial_cancelled_attempts),
      dials: metricValueByName(libp2p_dial_candidates, "libp2p_dial_candidates_count"),
      candidates:
        metricValueByName(libp2p_dial_candidates, "libp2p_dial_candidates_sum"),
    )

proc makeRankedDialer(src: Switch, transports: seq[Transport]): Dialer =
  Dialer.new(
    src.peerId, src.connManager, src.peerStore, transports, src.ms, dialRanking = true
  )

proc makeDialer(
    transport: Transport,
    resolver: NameResolver,
    dialRanking = false,
    dialBackoff = Opt.none(DialBackoffConfig),
): Dialer =
  Dialer.new(
    PeerId.random(),
    ConnManager.new(),
    PeerStore.new(nil),
    @[transport],
    MultistreamSelect.new(),
    resolver,
    dialRanking = dialRanking,
    dialBackoff = dialBackoff,
  )

type ClosedUpgradeTransport = ref object of Transport
  upgraded: seq[PeerId]

method dial(
    self: ClosedUpgradeTransport,
    hostname: string,
    address: MultiAddress,
    peerId: Opt[PeerId],
    dir: Direction,
): Future[RawConn] {.async: (raises: [transport.TransportError, CancelledError]).} =
  return Connection.new(peerId.valueOr(PeerId.random()), dir, timeout = ZeroDuration)

method upgrade(
    self: ClosedUpgradeTransport, conn: RawConn, peerId: Opt[PeerId]
): Future[Muxer] {.async: (raises: [CancelledError, LPError]).} =
  self.upgraded.add(conn.peerId)
  await conn.close()
  return Muxer(connection: conn)

type BackoffCase = object
  label: string
  held, fresh: seq[MultiAddress]
  heldDialed, freshDialed: HashSet[MultiAddress]

template dialedBy(
    transport: FailingDialTransport, body: untyped
): HashSet[MultiAddress] =
  ## The addresses that one failed dial reaches the transport with.
  transport.dialedAddrs.setLen(0)
  expect DialFailedError:
    body
  transport.dialedAddrs.toHashSet()

suite "Dialer":
  teardown:
    checkTrackers()

  asyncTest "Rejected registration releases the verified address at zero capacity":
    let
      store = PeerStore.new(nil, maxInactivePeers = 0)
      manager = ConnManager.new()
      peer = PeerId.random()
      dialer = Dialer.new(
        PeerId.random(),
        manager,
        store,
        @[Transport(ClosedUpgradeTransport())],
        MultistreamSelect.new(),
      )
    manager.peerStore = store
    defer:
      await manager.stop()

    expect DialFailedError:
      await dialer.connect(peer, makeTcpAddrs(1))
    check:
      not manager.contains(peer)
      store[AddressBook].entries(peer).len == 0

  asyncTest "Only the ranked winner reserves a verified dial slot":
    let
      transport = ClosedUpgradeTransport()
      store = PeerStore.new(nil, maxInactivePeers = 0)
      manager = ConnManager.new()
      dialer = Dialer.new(
        PeerId.random(),
        manager,
        store,
        @[Transport(transport)],
        MultistreamSelect.new(),
        dialRanking = true,
      )
    defer:
      await manager.stop()
    let winner = await dialer.dialAndUpgrade(Opt.none(PeerId), makeTcpAddrs(2))
    require not winner.isNil
    defer:
      await winner.close()
      store[AddressBook].releasePendingDial(winner.connection.peerId)
      check store[AddressBook].len == 0
    check transport.upgraded.len == 2
    check store[AddressBook].len == 1
    check winner.connection.peerId in store[AddressBook]

  asyncTest "Connect forces a new connection":
    let
      src = makeStandardSwitchBuilder().withMaxConnsPerPeer(2).build()
      dst = makeStandardSwitchBuilder().withMaxConnsPerPeer(2).build()

    await dst.start()

    await src.connect(dst)
    check src.connManager.connCount(dst.peerId) == 1

    await src.connect(dst)
    check src.connManager.connCount(dst.peerId) == 1

    await src.connect(dst, true, false)
    check src.connManager.connCount(dst.peerId) == 2

    await allFutures(src.stop(), dst.stop())

  asyncTest "Max connections reached":
    var switches: seq[Switch]

    let dst = makeStandardSwitchBuilder()
      .withConnectionLimits(ConnectionLimits.maxTotal(2))
      .build()
    await dst.start()
    switches.add(dst)

    for i in 1 ..< 3:
      let src = makeStandardSwitch()
      switches.add(src)
      await src.start()
      await src.connect(dst, true, false)

    let src = makeStandardSwitch()
    switches.add(src)
    await src.start()

    expect DialFailedError:
      await src.connect(dst)
    check src.peerId notin dst.connManager.connectedPeers()

    await allFuturesRaising(switches.mapIt(it.stop()))

  asyncTest "Connect to self fails":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    expect DialFailedError:
      await src.connect(src)

  asyncTest "Connect without addresses fails":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    expect DialFailedError:
      await src.connect(PeerId.random(), @[])

  asyncTest "A stalling remote gives up at the dial timeout":
    let
      stall = startStallServer()
      src = makeStandardSwitch(TcpAutoAddress)
    await src.start()
    defer:
      await src.stop()
      await stall.stop()

    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      src.transports,
      src.ms,
      dialTimeout = 1.seconds,
    )
    let peerId = PeerId.random()

    # Twice: the second dial only gets its turn if the first freed the peer's
    # dial lock, which a dial that hangs never does.
    for _ in 0 .. 1:
      expect DialFailedError:
        await dialer.connect(peerId, @[stall.address])

  asyncTest "A stalling address-only dial does not block another one":
    let
      stall = startStallServer()
      src = makeStandardSwitch(TcpAutoAddress)
      dst = makeStandardSwitch(TcpAutoAddress)
    await src.start()
    await dst.start()

    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      src.transports,
      src.ms,
      dialTimeout = 30.seconds,
    )

    # Dials with no peer id shared one lock keyed on `default(PeerId)`, so the
    # stalling one held up every other address the node dialed.
    let stalling = dialer.connect(stall.address, allowUnknownPeerId = true)
    defer:
      await noCancel stalling.cancelAndWait()
      await allFutures(src.stop(), dst.stop())
      await stall.stop()

    await stall.waitAccepted()

    let dialed = await dialer.connect(dst.peerAddrs[0], allowUnknownPeerId = true)

    check dialed == dst.peerId

  asyncTest "Ranked dialing stops at the candidate limit":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    let transport = FailingDialTransport.new(Upgrade(), rng())
    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      @[Transport(transport)],
      src.ms,
      dialRanking = true,
    )

    var addrs: seq[MultiAddress]
    for i in 0 ..< MaxDialCandidates * 2:
      addrs.add(ma("/memorytransport/addr-" & $i))

    expect DialFailedError:
      await dialer.connect(PeerId.random(), addrs)

    check transport.dialedAddrs.len == MaxDialCandidates

  asyncTest "Dialing without ranking stops at the candidate limit":
    let resolver = MockResolver.new()
    resolver.ipResponses[("many.test", false)] =
      (0 ..< MaxDialCandidates * 2).mapIt("192.0.2." & $it)

    # Each name stays under the limit, so only the shared count can stop the dial.
    const IpsPerName = MaxDialCandidates div 2 + 1
    for subnet, name in ["first.test", "second.test"]:
      resolver.ipResponses[(name, false)] =
        (0 ..< IpsPerName).mapIt("198.51." & $subnet & "." & $it)

    let wire = (0 ..< MaxDialCandidates * 2).mapIt(ma("/memorytransport/addr-" & $it))
    for addrs in [
      wire,
      @[ma("/dns4/many.test/tcp/4001")],
      @[ma("/dns4/first.test/tcp/4001"), ma("/dns4/second.test/tcp/4001")],
    ]:
      checkpoint $addrs[0]
      let transport = FailingDialTransport.new(Upgrade(), rng(), handlesAny = true)
      let dialer = makeDialer(transport, resolver)

      expect DialFailedError:
        await dialer.connect(PeerId.random(), addrs)

      check len(transport.dialedAddrs) == MaxDialCandidates

  asyncTest "Addresses on backoff do not count toward the candidate limit":
    let resolver = MockResolver.new()
    resolver.ipResponses[("held.test", false)] =
      (0 ..< MaxDialCandidates).mapIt("192.0.2." & $it)
    resolver.ipResponses[("fresh.test", false)] =
      (0 ..< MaxDialCandidates).mapIt("198.51.100." & $it)

    let
      heldWire = (0 ..< MaxDialCandidates).mapIt(ma("/memorytransport/held-" & $it))
      freshWire = (0 ..< MaxDialCandidates).mapIt(ma("/memorytransport/fresh-" & $it))
      cases = [
        BackoffCase(
          label: "wire",
          held: heldWire,
          fresh: freshWire,
          heldDialed: heldWire.toHashSet(),
          freshDialed: freshWire.toHashSet(),
        ),
        BackoffCase(
          label: "named",
          held: @[ma("/dns4/held.test/tcp/4001")],
          fresh: @[ma("/dns4/fresh.test/tcp/4001")],
          heldDialed: resolver.ipResponses[("held.test", false)]
            .mapIt(ma("/ip4/" & it & "/tcp/4001"))
            .toHashSet(),
          freshDialed: resolver.ipResponses[("fresh.test", false)]
            .mapIt(ma("/ip4/" & it & "/tcp/4001"))
            .toHashSet(),
        ),
      ]

    for ranked in [false, true]:
      for c in cases:
        checkpoint c.label & ", ranked: " & $ranked
        let
          peerId = PeerId.random()
          transport = FailingDialTransport.new(Upgrade(), rng(), handlesAny = true)
          dialer = makeDialer(
            transport, resolver, ranked, dialBackoff = Opt.some(ImmediateBackoff)
          )

        # tryDial backs the addresses off without failing the peer.
        let tried = transport.dialedBy:
          discard await dialer.tryDial(peerId, c.held)
        let mixed = transport.dialedBy:
          await dialer.connect(peerId, c.held & c.fresh)
        let forced = transport.dialedBy:
          await dialer.connect(peerId, c.held, forceDial = true)
        let bypassed = transport.dialedBy:
          await dialer.connect(peerId, c.held, bypassBackoff = true)

        check:
          tried == c.heldDialed
          mixed == c.freshDialed
          forced == c.heldDialed
          bypassed == c.heldDialed

  asyncTest "Ranked dialing skips the addresses no transport handles":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    let transport = FailingDialTransport.new(Upgrade(), rng())
    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      @[Transport(transport)],
      src.ms,
      dialRanking = true,
    )

    let handled = ma("/memorytransport/addr-0")
    var addrs: seq[MultiAddress]
    for i in 0 ..< MaxDialCandidates:
      addrs.add(ma("/ip4/1.2.3.4/tcp/" & $(1000 + i)))
    addrs.add(handled)

    expect DialFailedError:
      await dialer.connect(PeerId.random(), addrs)

    check transport.dialedAddrs == @[handled]

  asyncTest "Ranked dialing dials a wire address while a name still stalls":
    let
      src = makeStandardSwitch(TcpAutoAddress)
      dst = makeStandardSwitch(TcpAutoAddress)
    await src.start()
    await dst.start()
    defer:
      await allFutures(src.stop(), dst.stop())

    let resolver = StallingResolver.new()
    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      src.transports,
      src.ms,
      resolver,
      dialRanking = true,
    )

    let stalling = ma("/dnsaddr/stalls.example")
    await dialer.connect(dst.peerId, @[stalling] & dst.peerAddrs)

    check src.connManager.connCount(dst.peerId) == 1
    check resolver.cancelled

  asyncTest "Ranked dialing does not wait for a stalled sibling resolution":
    let
      src = makeStandardSwitch(TcpAutoAddress)
      dst = makeStandardSwitch(TcpAutoAddress)
    await src.start()
    await dst.start()
    defer:
      await allFutures(src.stop(), dst.stop())

    let resolver = StallingResolver.new()
    resolver.txtResponses["_dnsaddr.mixed.example"] =
      @["dnsaddr=" & $dst.peerAddrs[0], "dnsaddr=/dns4/stalls.example/tcp/1234"]

    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      src.transports,
      src.ms,
      resolver,
      dialTimeout = 1.seconds,
      dialRanking = true,
    )

    let mixed = MultiAddress.init("/dnsaddr/mixed.example").tryGet()
    await dialer.connect(dst.peerId, @[mixed])

    check src.connManager.connCount(dst.peerId) == 1
    check resolver.cancelled

  asyncTest "Ranked dialing dials a name that answers while another one stalls":
    let
      src = makeStandardSwitch(TcpAutoAddress)
      dst = makeStandardSwitch(TcpAutoAddress)
    await src.start()
    await dst.start()
    defer:
      await allFutures(src.stop(), dst.stop())

    let resolver = StallingResolver.new()
    resolver.txtResponses["_dnsaddr.good.example"] = @["dnsaddr=" & $dst.peerAddrs[0]]

    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      src.transports,
      src.ms,
      resolver,
      dialRanking = true,
    )

    let
      stalling = ma("/dnsaddr/stalls.example")
      good = ma("/dnsaddr/good.example")
    await dialer.connect(dst.peerId, @[stalling, good])

    check src.connManager.connCount(dst.peerId) == 1
    check resolver.cancelled

  asyncTest "Ranked dialing connects to a peer that advertises names only":
    let
      src = makeStandardSwitch(TcpAutoAddress)
      dst = makeStandardSwitch(TcpAutoAddress)
    await src.start()
    await dst.start()
    defer:
      await allFutures(src.stop(), dst.stop())

    let resolver = MockResolver.new()
    resolver.txtResponses["_dnsaddr.good.example"] = @["dnsaddr=" & $dst.peerAddrs[0]]

    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      src.transports,
      src.ms,
      resolver,
      dialRanking = true,
    )

    let name = ma("/dnsaddr/good.example")
    await dialer.connect(dst.peerId, @[name])

    check src.connManager.connCount(dst.peerId) == 1

  asyncTest "Ranked dialing reaches the resolved addresses when the wire ones fail":
    let
      src = makeStandardSwitch(TcpAutoAddress)
      dst = makeStandardSwitch(TcpAutoAddress)
    await src.start()
    await dst.start()
    defer:
      await allFutures(src.stop(), dst.stop())

    let resolver = MockResolver.new()
    resolver.txtResponses["_dnsaddr.good.example"] = @["dnsaddr=" & $dst.peerAddrs[0]]

    let failing = FailingDialTransport.new(Upgrade(), rng())
    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      @[Transport(failing)] & src.transports,
      src.ms,
      resolver,
      dialRanking = true,
    )

    let
      dead = ma("/memorytransport/addr-0")
      name = ma("/dnsaddr/good.example")
    await dialer.connect(dst.peerId, @[dead, name])

    check failing.dialedAddrs == @[dead]
    check src.connManager.connCount(dst.peerId) == 1

  asyncTest "Ranked dialing gives up the lookups once the candidate limit is reached":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    let
      resolver = StallingResolver.new()
      transport = FailingDialTransport.new(Upgrade(), rng())
      dialer = Dialer.new(
        src.peerId,
        src.connManager,
        src.peerStore,
        @[Transport(transport)],
        src.ms,
        resolver,
        dialRanking = true,
      )

    var addrs: seq[MultiAddress]
    for i in 0 ..< MaxDialCandidates:
      addrs.add(ma("/memorytransport/addr-" & $i))
    addrs.add(ma("/dnsaddr/stalls.example"))

    expect DialFailedError:
      await dialer.connect(PeerId.random(), addrs)

    check resolver.cancelled

  asyncTest "Ranked dialing dials each address one time":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    let wire = ma("/ip4/1.2.3.4/tcp/443")
    let resolver = MockResolver.new()
    resolver.txtResponses["_dnsaddr.good.example"] = @["dnsaddr=" & $wire]

    let
      transport = FailingDialTransport.new(Upgrade(), rng(), handlesAny = true)
      dialer = Dialer.new(
        src.peerId,
        src.connManager,
        src.peerStore,
        @[Transport(transport)],
        src.ms,
        resolver,
        dialRanking = true,
      )

    let name = ma("/dnsaddr/good.example")
    expect DialFailedError:
      await dialer.connect(PeerId.random(), @[wire, wire, name])

    check transport.dialedAddrs == @[wire]

  asyncTest "Ranked dialing carries the hostname of a wire address":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    let transport = FailingDialTransport.new(Upgrade(), rng(), handlesAny = true)
    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      @[Transport(transport)],
      src.ms,
      dialRanking = true,
    )

    let wss = ma("/ip4/1.2.3.4/tcp/443/wss")
    expect DialFailedError:
      await dialer.connect(PeerId.random(), @[wss])

    check transport.dialedHosts == @["1.2.3.4"]

  asyncTest "Composed names resolve and preserve hostnames in both dialing modes":
    let src = makeStandardSwitch(TcpAutoAddress)
    defer:
      await src.stop()
    let resolver = MockResolver.new()
    resolver.ipResponses[("target.test", false)] = @["192.0.2.1"]
    resolver.txtResponses["_dnsaddr.peers.test"] =
      @["dnsaddr=invalid", "dnsaddr=/dns4/target.test/tcp/443/ws"]
    let named = ma("/p2p-circuit/dnsaddr/peers.test")
    let wire = ma("/p2p-circuit/ip4/192.0.2.1/tcp/443/ws")
    for ranked in [false, true]:
      let transport = FailingDialTransport.new(Upgrade(), rng(), handlesAny = true)
      let dialer = Dialer.new(
        src.peerId,
        src.connManager,
        src.peerStore,
        @[Transport(transport)],
        src.ms,
        resolver,
        dialRanking = ranked,
      )
      expect DialFailedError:
        await dialer.connect(PeerId.random(), @[named])
      check transport.dialedAddrs == @[wire]
      check transport.dialedHosts == @["target.test"]

  asyncTest "DNSADDR suffix matching does not require records to advertise the expected peer":
    let src = makeStandardSwitch(TcpAutoAddress)
    defer:
      await src.stop()
    let resolver = MockResolver.new()
    let peer = PeerId.random()
    let other = PeerId.random()
    let wire = ma("/ip4/192.0.2.1/tcp/4001")
    resolver.txtResponses["_dnsaddr.root.test"] = @["dnsaddr=/dnsaddr/child.test"]
    resolver.txtResponses["_dnsaddr.child.test"] =
      @["dnsaddr=" & $wire & "/p2p/" & $other, "dnsaddr=" & $wire]
    resolver.txtResponses["_dnsaddr.suffix.test"] = @[
      "dnsaddr=" & $wire & "/p2p/" & $other,
      "dnsaddr=/ip4/192.0.2.2/tcp/4002/p2p/" & $peer,
      "dnsaddr=" & $wire & "/p2p/" & $peer,
    ]
    for ranked in [false, true]:
      let transport = FailingDialTransport.new(Upgrade(), rng(), handlesAny = true)
      let dialer = Dialer.new(
        src.peerId,
        src.connManager,
        src.peerStore,
        @[Transport(transport)],
        src.ms,
        resolver,
        dialRanking = ranked,
      )
      for address in [
        ma("/dnsaddr/root.test"), ma("/dnsaddr/suffix.test/tcp/4001/p2p/" & $peer)
      ]:
        transport.dialedAddrs.setLen(0)
        expect DialFailedError:
          await dialer.connect(peer, @[address])
        check transport.dialedAddrs == @[wire]

  test "Dial ranks put direct before relay, and QUIC before TCP within each":
    check rankOf(ma("/ip4/1.2.3.4/udp/4001/quic-v1")) == DialRank.DirectQuic
    check rankOf(ma("/ip4/1.2.3.4/udp/4001/quic")) == DialRank.DirectQuic
    check rankOf(ma("/ip4/1.2.3.4/tcp/4001")) == DialRank.Direct
    check rankOf(ma("/ip4/1.2.3.4/tcp/4002/ws")) == DialRank.Direct
    check rankOf(relayAddr("/ip4/5.6.7.8/udp/4001/quic-v1")) == DialRank.RelayQuic
    check rankOf(relayAddr("/ip4/5.6.7.8/tcp/4001")) == DialRank.Relay

  asyncTest "Ranked dialing opens the attempts in rank order":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    let
      transport = FailingDialTransport.new(Upgrade(), rng(), handlesAny = true)
      dialer = src.makeRankedDialer(@[Transport(transport)])
      relayTcp = relayAddr("/ip4/5.6.7.8/tcp/4001")
      tcp = ma("/ip4/1.2.3.4/tcp/4001")
      ws = ma("/ip4/1.2.3.4/tcp/4002/ws")
      relayQuic = relayAddr("/ip4/5.6.7.8/udp/4001/quic-v1")
      quic = ma("/ip4/1.2.3.4/udp/4001/quic-v1")
    expect DialFailedError:
      await dialer.connect(PeerId.random(), @[relayTcp, tcp, ws, relayQuic, quic])

    check transport.dialedAddrs == @[quic, tcp, ws, relayQuic, relayTcp]

  asyncTest "Ranked dialing fills its parallel limit with the best ranked candidates":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    let
      tcps = makeTcpAddrs(MaxParallelDials)
      quic = ma("/ip4/1.2.3.4/udp/4001/quic-v1")
      transport = ScriptedDialTransport.new(Upgrade(), rng(), handled = tcps & @[quic])
      dialer = src.makeRankedDialer(@[Transport(transport)])
      dialing = dialer.connect(PeerId.random(), tcps & @[quic])

    checkUntilTimeout:
      transport.dialedAddrs.len == MaxParallelDials
    await dialing.cancelAndWait()

    check transport.dialedAddrs == @[quic] & tcps[0 ..< MaxParallelDials - 1]
    check transport.cancelledAddrs.len == MaxParallelDials

  asyncTest "Ranked dialing gives a failed attempt's slot to the next candidate":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    let
      tcps = makeTcpAddrs(MaxParallelDials)
      quic = ma("/ip4/1.2.3.4/udp/4001/quic-v1")
      transport = ScriptedDialTransport.new(
        Upgrade(), rng(), handled = tcps & @[quic], failing = @[quic]
      )
      dialer = src.makeRankedDialer(@[Transport(transport)])
      dialing = dialer.connect(PeerId.random(), tcps & @[quic])
    defer:
      await dialing.cancelAndWait()

    checkUntilTimeout:
      transport.dialedAddrs == @[quic] & tcps

  asyncTest "Ranked dialing cancels a stalled QUIC attempt once TCP connects":
    let
      src = makeStandardSwitch(TcpAutoAddress)
      dst = makeStandardSwitch(TcpAutoAddress)
    await src.start()
    await dst.start()
    defer:
      await allFutures(src.stop(), dst.stop())

    let
      quic = ma("/ip4/127.0.0.1/udp/1/quic-v1")
      stalling = ScriptedDialTransport.new(Upgrade(), rng(), handled = @[quic])
      dialer = src.makeRankedDialer(@[Transport(stalling)] & src.transports)
      before = rankedDialMetrics()

    await dialer.connect(dst.peerId, @[quic] & dst.peerAddrs)

    check src.connManager.connCount(dst.peerId) == 1
    check stalling.dialedAddrs == @[quic]
    check stalling.cancelledAddrs == @[quic]
    let after = rankedDialMetrics()
    check:
      after.directWins == before.directWins + 1
      after.cancelled == before.cancelled + 1
      after.dials == before.dials + 1
      after.candidates == before.candidates + float(1 + dst.peerAddrs.len)

  asyncTest "An aborted ranked dial counts no cancelled attempts":
    let
      src = makeStandardSwitch(TcpAutoAddress)
      dst = makeStandardSwitch(TcpAutoAddress)
    await src.start()
    await dst.start()
    defer:
      await allFutures(src.stop(), dst.stop())

    let
      quic = ma("/ip4/127.0.0.1/udp/1/quic-v1")
      stalling = ScriptedDialTransport.new(Upgrade(), rng(), handled = @[quic])
      dialer = src.makeRankedDialer(@[Transport(stalling)])
      before = rankedDialMetrics()

    check await dialer.connect(dst.peerId, @[quic]).isBlockedAfter(
      100.milliseconds, cancel = true
    )

    check stalling.cancelledAddrs == @[quic]
    check rankedDialMetrics().cancelled == before.cancelled

  asyncTest "Dialing skips an address that fails to resolve":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    let resolver = MockResolver.new()
    resolver.txtResponses["_dnsaddr.bad.example"] = @["dnsaddr=/not/a/multiaddress"]

    let transport = FailingDialTransport.new(Upgrade(), rng())
    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      @[Transport(transport)],
      src.ms,
      resolver,
    )

    let
      unresolvable = ma("/dnsaddr/bad.example")
      handled = ma("/memorytransport/addr-0")

    expect DialFailedError:
      await dialer.connect(PeerId.random(), @[unresolvable, handled])

    check transport.dialedAddrs == @[handled]

  asyncTest "Nested dnsaddr resolution selects a matching peer":
    let
      src = makeStandardSwitch(TcpAutoAddress)
      dst = makeStandardSwitch(TcpAutoAddress)
      other = makeStandardSwitch(TcpAutoAddress)
    await allFutures(src.start(), dst.start(), other.start())
    defer:
      await allFutures(src.stop(), dst.stop(), other.stop())

    # The nested lookup returns records for multiple peers.
    let resolver = MockResolver.new()
    resolver.txtResponses["_dnsaddr.a.example"] = @["dnsaddr=/dnsaddr/b.example"]
    resolver.txtResponses["_dnsaddr.b.example"] = @[
      "dnsaddr=" & $other.peerAddrs[0] & "/p2p/" & $other.peerId,
      "dnsaddr=" & $dst.peerAddrs[0] & "/p2p/" & $dst.peerId,
    ]

    let dialer = Dialer.new(
      src.peerId, src.connManager, src.peerStore, src.transports, src.ms, resolver
    )

    await dialer.connect(dst.peerId, @[ma("/dnsaddr/a.example")])

    check src.connManager.connCount(dst.peerId) == 1
    check src.connManager.connCount(other.peerId) == 0

  asyncTest "An address that failed is skipped while it is on backoff":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    let transport = FailingDialTransport.new(Upgrade(), rng())
    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      @[Transport(transport)],
      src.ms,
      dialBackoff = Opt.some(ImmediateBackoff),
    )

    let address = MultiAddress.init("/memorytransport/addr-0").tryGet()

    # no peer id, so only the address backoff can stop the second dial
    expect DialFailedError:
      discard await dialer.connect(address, allowUnknownPeerId = true)
    check transport.dialedAddrs.len == 1

    expect DialFailedError:
      discard await dialer.connect(address, allowUnknownPeerId = true)
    check transport.dialedAddrs.len == 1

  asyncTest "An address that failed for one peer is still dialed for another":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    let transport = FailingDialTransport.new(Upgrade(), rng())
    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      @[Transport(transport)],
      src.ms,
      dialBackoff = Opt.some(ImmediateBackoff),
    )

    let addrs = @[MultiAddress.init("/memorytransport/addr-0").tryGet()]
    expect DialFailedError:
      await dialer.connect(PeerId.random(), addrs)
    check transport.dialedAddrs.len == 1

    expect DialFailedError:
      await dialer.connect(PeerId.random(), addrs)
    check transport.dialedAddrs.len == 2

  asyncTest "A dial that every address backoff skipped does not fail the peer":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    let transport = FailingDialTransport.new(Upgrade(), rng())
    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      @[Transport(transport)],
      src.ms,
      dialBackoff = Opt.some(ImmediateBackoff),
    )

    let
      peerId = PeerId.random()
      addrs = @[MultiAddress.init("/memorytransport/addr-0").tryGet()]

    # tryDial backs the address off without ever failing the peer
    expect DialFailedError:
      discard await dialer.tryDial(peerId, addrs)
    check transport.dialedAddrs.len == 1

    expect DialFailedError:
      await dialer.connect(peerId, addrs)
    check transport.dialedAddrs.len == 1

    let fresh = @[MultiAddress.init("/memorytransport/addr-1").tryGet()]
    expect DialFailedError:
      await dialer.connect(peerId, fresh)
    check transport.dialedAddrs.len == 2

  asyncTest "A peer whose addresses all failed is not dialed again while it is on backoff":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    let transport = FailingDialTransport.new(Upgrade(), rng())
    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      @[Transport(transport)],
      src.ms,
      dialBackoff = Opt.some(ImmediateBackoff),
    )

    let
      peerId = PeerId.random()
      addrs = @[MultiAddress.init("/memorytransport/addr-0").tryGet()]

    expect DialFailedError:
      await dialer.connect(peerId, addrs)
    check transport.dialedAddrs.len == 1

    let fresh = @[MultiAddress.init("/memorytransport/addr-1").tryGet()]
    expect DialFailedError:
      await dialer.connect(peerId, fresh)
    check transport.dialedAddrs.len == 1

    expect DialFailedError:
      await dialer.connect(peerId, fresh, forceDial = true)
    check transport.dialedAddrs.len == 2

    expect DialFailedError:
      await dialer.connect(peerId, fresh, bypassBackoff = true)
    check transport.dialedAddrs.len == 3

  asyncTest "A switch that opted into backoffs still dials a reachable peer":
    let
      src = makeStandardSwitchBuilder().withDialBackoff().build()
      dst = makeStandardSwitch()
    await src.start()
    await dst.start()
    defer:
      await allFutures(src.stop(), dst.stop())

    await src.connect(dst)
    await src.disconnect(dst)
    await src.connect(dst)

    check src.connManager.connCount(dst.peerId) == 1

  asyncTest "Cancelling a dial at any point leaves nothing open", timeout = 90.seconds:
    let
      src = makeStandardSwitch(TcpAutoAddress)
      dst = makeStandardSwitch(TcpAutoAddress)
    await src.start()
    await dst.start()
    defer:
      await allFutures(src.stop(), dst.stop())

    var step = 0
    while true:
      let dialFut = src.dialer.dialAndUpgrade(Opt.some(dst.peerId), dst.peerAddrs)

      if step == 0:
        discard # step 0 is cancelling right away
      else:
        await stepsAsync(step)
      step.inc()

      await dialFut.cancelAndWait()

      if dialFut.completed():
        let muxed = dialFut.value()
        if not muxed.isNil():
          await muxed.close()
          break # this dial completed before cancellation, so stop probing later delays

    check step > 1 # there should be at least one cancelled dial

  asyncTest "A remote that never answers identify gives up at the dial timeout":
    let
      src = makeStandardSwitch(TcpAutoAddress)
      dst = makeStandardSwitch(TcpAutoAddress)
    await src.start()
    await dst.start()
    dst.stallIdentify()
    defer:
      await allFutures(src.stop(), dst.stop())

    let dialer = Dialer.new(
      src.peerId,
      src.connManager,
      src.peerStore,
      src.transports,
      src.ms,
      dialTimeout = 1.seconds,
    )

    # Twice: the second dial only gets its turn if the first freed the peer's
    # dial lock, which identify holds for as long as the connection lives.
    for _ in 0 .. 1:
      expect DialFailedError:
        await dialer.connect(
          dst.peerId, dst.peerAddrs, forceDial = true, reuseConnection = false
        )

  asyncTest "A remote that never closes the identify stream frees the dial":
    const closeTimeout = 500.milliseconds
    let
      src = makeStandardSwitch(TcpAutoAddress)
      dst = makeStandardSwitch(TcpAutoAddress)
    src.peerStore.identifyCloseTimeout = closeTimeout
    await src.start()
    await dst.start()
    dst.stallAfterIdentify()
    defer:
      await allFutures(src.stop(), dst.stop())

    # Twice: the second dial gets its turn only if the first freed the lock.
    for _ in 0 .. 1:
      let dial = src.connect(dst, forceDial = true, reuseConnection = false)
      # `join`, not `wait`: a cancel waits out a dial parked in `noCancel`.
      if not await dial.join().withTimeout(closeTimeout * 2):
        fail()
        return
      await dial

  asyncTest "Cancelled negotiation resets its stream":
    let (stream, remote) = bridgedConnections()
    let dialer = Dialer.new(default(PeerId), nil, nil, @[], MultistreamSelect.new())
    let negotiation = dialer.negotiateStream(stream, @[ProtoCodec("/test/1.0.0")])
    defer:
      await stream.close()
      await remote.close()
    discard await remote.readLp(1024)
    discard await remote.readLp(1024)
    await negotiation.cancelAndWait()
    check stream.wasResetLocally

  asyncTest "Malformed negotiation resets its stream":
    let (stream, remote) = bridgedConnections()
    let dialer = Dialer.new(default(PeerId), nil, nil, @[], MultistreamSelect.new())
    let negotiation = dialer.negotiateStream(stream, @[ProtoCodec("/test/1.0.0")])
    defer:
      await stream.close()
      await remote.close()
    discard await remote.readLp(1024)
    discard await remote.readLp(1024)
    await remote.writeLp("bad handshake")
    expect MultiStreamError:
      discard await negotiation
    check stream.wasResetLocally

  asyncTest "Known peer protocol uses optimistic negotiation":
    const codec = ProtoCodec("/test/optimistic/1.0.0")
    let (stream, remote) = bridgedConnections()
    var selected: Stream
    defer:
      if selected.isNil:
        await stream.close()
      else:
        await selected.close()
      await remote.close()

    stream.readQueue = newAsyncQueue[seq[byte]](16)
    remote.readQueue = newAsyncQueue[seq[byte]](16)
    let peerStore = PeerStore.new(nil)
    peerStore[ProtoBook][stream.peerId] = @[codec]
    let dialer =
      Dialer.new(default(PeerId), nil, peerStore, @[], MultistreamSelect.new())

    selected = await dialer.negotiateStream(stream, @[codec])

    check selected.getWrapped() == stream
    await selected.writeLp("early payload")
    check string.fromBytes(await remote.readLp(1024)) == "/multistream/1.0.0\n"
    check string.fromBytes(await remote.readLp(1024)) == $codec & "\n"
    check string.fromBytes(await remote.readLp(1024)) == "early payload"

    await remote.writeLp("/multistream/1.0.0\n")
    await remote.writeLp($codec & "\n")
    await remote.writeLp("response")
    check string.fromBytes(await selected.readLp(1024)) == "response"

  asyncTest "Stale peer protocol fails on first read and resets the stream":
    const codec = ProtoCodec("/test/stale/1.0.0")
    let (stream, remote) = bridgedConnections()
    var selected: Stream
    defer:
      if selected.isNil:
        await stream.close()
      else:
        await selected.close()
      await remote.close()

    stream.readQueue = newAsyncQueue[seq[byte]](16)
    remote.readQueue = newAsyncQueue[seq[byte]](16)
    let peerStore = PeerStore.new(nil)
    peerStore[ProtoBook][stream.peerId] = @[codec]
    let dialer =
      Dialer.new(default(PeerId), nil, peerStore, @[], MultistreamSelect.new())

    selected = await dialer.negotiateStream(stream, @[codec])
    check string.fromBytes(await remote.readLp(1024)) == "/multistream/1.0.0\n"
    check string.fromBytes(await remote.readLp(1024)) == $codec & "\n"

    await remote.writeLp("/multistream/1.0.0\n")
    await remote.writeLp("na\n")
    expectMsg LPStreamError, "Optimistic multistream protocol rejected":
      discard await selected.readLp(1024)
    check stream.wasResetLocally

  asyncTest "Unknown peer protocol uses blocking negotiation":
    const codec = ProtoCodec("/test/blocking/1.0.0")
    let (stream, remote) = bridgedConnections()
    let peerStore = PeerStore.new(nil)
    peerStore[ProtoBook][stream.peerId] = @[ProtoCodec("/test/other/1.0.0")]
    let dialer =
      Dialer.new(default(PeerId), nil, peerStore, @[], MultistreamSelect.new())

    let negotiation = dialer.negotiateStream(stream, @[codec])
    defer:
      await stream.close()
      await remote.close()

    check string.fromBytes(await remote.readLp(1024)) == "/multistream/1.0.0\n"
    check string.fromBytes(await remote.readLp(1024)) == $codec & "\n"
    check not negotiation.finished()

    await remote.writeLp("/multistream/1.0.0\n")
    await remote.writeLp($codec & "\n")
    check (await negotiation) == stream

  asyncTest "tryDial raises DialFailedError when every dial fails":
    let src = makeStandardSwitch()
    await src.start()
    defer:
      await src.stop()

    let transport = FailingDialTransport.new(Upgrade(), rng())
    let dialer = Dialer.new(
      src.peerId, src.connManager, src.peerStore, @[Transport(transport)], src.ms
    )

    expect DialFailedError:
      discard await dialer.tryDial(PeerId.random(), @[MemoryAutoAddress()])

suite "MuxedUpgrade":
  asyncTest "upgrade raises UpgradeFailedError without secure managers":
    let (conn, remote) = bridgedConnections()
    defer:
      await conn.close()
      await remote.close()
    let upgrader = MuxedUpgrade.new(@[], [], MultistreamSelect.new())

    expect UpgradeFailedError:
      discard await upgrader.upgrade(conn, Opt.none(PeerId))

  asyncTest "tryUpgrade returns the secure negotiation failure":
    let (conn, remote) = bridgedConnections(dirA = Direction.Out)
    defer:
      await conn.close()
      await remote.close()
    let upgrader = MuxedUpgrade.new(
      @[], [Secure(codecs: @[ProtoCodec("/test/secure")])], MultistreamSelect.new()
    )
    let upgrading = upgrader.tryUpgrade(conn, Opt.none(PeerId))

    discard await remote.readLp(1024)
    discard await remote.readLp(1024)
    await remote.writeLp("bad handshake\n")
    let res = await upgrading
    check res.error == $MultiStreamFailure.HandshakeFailed
