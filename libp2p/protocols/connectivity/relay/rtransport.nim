# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import std/sequtils, chronos, chronicles

import
  ./client,
  ./rconn,
  ./utils,
  ../../../switch,
  ../../../stream/connection,
  ../../../transports/transport

logScope:
  topics = "libp2p relay"

type RelayTransport* = ref object of Transport
  client*: RelayClient
  queue: AsyncQueue[RawConn]
  selfRunning: bool

method start*(
    self: RelayTransport, ma: seq[MultiAddress]
) {.async: (raises: [LPError, transport.TransportError, CancelledError]).} =
  if self.selfRunning:
    trace "Relay transport already running"
    return

  self.client.onNewConnection = proc(
      conn: RawConn, duration: uint32 = 0, data: uint64 = 0
  ) {.async: (raises: [CancelledError]).} =
    await self.queue.addLast(RelayConnection.new(conn, duration, data))
    await conn.join()
  self.selfRunning = true
  await procCall Transport(self).start(ma)
  info "Starting Relay transport"

method stop*(self: RelayTransport) {.async: (raises: []).} =
  self.running = false
  self.selfRunning = false
  self.client.onNewConnection = nil

  let pending = toSeq(self.queue)
  self.queue.clear()
  await noCancel allFutures(pending.mapIt(it.close()))

method accept*(
    self: RelayTransport
): Future[RawConn] {.async: (raises: [transport.TransportError, CancelledError]).} =
  await self.queue.popFirst()

type RelayAddr = object
  relay: MultiAddress
  relayPeerId: PeerId
  dstPeerId: PeerId

proc peerIdOf(part: MultiAddress): LPResult[PeerId] =
  let peerId = PeerId.init(?part.protoAddress()).valueOr:
    return err(error)
  ok(peerId)

const
  MissingCircuitCause* = "missing p2p-circuit"
  NoRelayCause* = "Relay doesn't exist"
  InvalidDialAddressCause* = "dial address not valid"
  MissingPeerIdCause* = "relay dial needs a peer id"
    ## The dial gives no destination peer id.
  RelayTooFewPartsCause = "too few parts"
  RelayNoDestinationCause = "Destination doesn't exist"
  RelayUnexpectedRelayProtocolCause = "unexpected relay protocol"
  RelayDialFailedCause = "dial relay failed"
  RelayTransportDialPeerFailedCause = "dial relay peer failed"

proc parseRelayAddr(ma: MultiAddress): LPResult[RelayAddr] =
  let parts = ?ma.len()
  if parts < 4:
    return err($ma, RelayTooFewPartsCause)
  if not CircuitRelay.match(?ma[parts - 2]):
    return err($ma, MissingCircuitCause)

  let relayPeerId = peerIdOf(?ma[parts - 3]).valueOr:
    return err(error, NoRelayCause)
  let dstPeerId = peerIdOf(?ma[parts - 1]).valueOr:
    return err(error, RelayNoDestinationCause)

  ok(
    RelayAddr(
      relay: ?ma[0 .. parts - 4], relayPeerId: relayPeerId, dstPeerId: dstPeerId
    )
  )

proc tryDial*(
    self: RelayTransport, ma: MultiAddress
): Future[LPResult[RawConn]] {.async: (raises: [CancelledError]).} =
  let address = parseRelayAddr(ma).valueOr:
    return err(error, InvalidDialAddressCause)

  trace "Dial", relayPeerId = address.relayPeerId, dstPeerId = address.dstPeerId

  let conn =
    try:
      await self.client.switch.dial(
        address.relayPeerId, @[address.relay], @[RelayV2HopCodec, RelayV1Codec]
      )
    except DialFailedError as e:
      return err(e, RelayTransportDialPeerFailedCause)
  conn.dir = Direction.Out

  var dialedConn: Stream = conn
  let dialed =
    try:
      if conn.protocol == RelayV1Codec:
        await self.client.tryDialPeerV1(conn, address.dstPeerId, @[])
      elif conn.protocol == RelayV2HopCodec:
        let rc = RelayConnection.new(conn, 0, 0)
        dialedConn = rc
        await self.client.tryDialPeerV2(rc, address.dstPeerId, @[])
      else:
        LPResult[RawConn].err(RelayUnexpectedRelayProtocolCause)
    except CancelledError as e:
      safeClose(dialedConn)
      raise e

  if dialed.isErr():
    safeClose(dialedConn)
    return err(
      dialed.error.wrapError(LPResultError.init(RelayDialFailedCause, $conn.protocol))
    )

  dialed

proc tryDial*(
    self: RelayTransport, ma: MultiAddress, peerId: Opt[PeerId]
): Future[LPResult[RawConn]] {.async: (raises: [CancelledError]).} =
  ## Dials the destination `peerId` through the relay address `ma`.
  let pid = peerId.valueOr:
    return err($ma, MissingPeerIdCause)
  let address = MultiAddress.init($ma & "/p2p/" & $pid).valueOr:
    return err(error, InvalidDialAddressCause)
  await self.tryDial(address)

proc dial*(
    self: RelayTransport, ma: MultiAddress
): Future[RawConn] {.async: (raises: [RelayDialError, CancelledError]).} =
  (await self.tryDial(ma)).valueOrRaise(RelayDialError)

method dial*(
    self: RelayTransport,
    hostname: string,
    ma: MultiAddress,
    peerId: Opt[PeerId] = Opt.none(PeerId),
    dir: Direction = Direction.Out,
): Future[RawConn] {.async: (raises: [transport.TransportError, CancelledError]).} =
  (await self.tryDial(ma, peerId)).valueOr:
    raise error.toException(transport.TransportDialError, "relay dial failed")

method handles*(self: RelayTransport, ma: MultiAddress): bool {.gcsafe.} =
  if ma.protocols.isErr() or ma.len().get(0) < 2:
    return false

  let last = ma[^1].valueOr:
    return false
  CircuitRelay.match(last)

proc new*(Self: typedesc[RelayTransport], cl: RelayClient, upgrader: Upgrade): Self =
  # Self instead of T to avoid clashing with ifValue[T]'s type param under --lineDir:on
  let self = Self(client: cl, upgrader: upgrader)
  self.running = true
  self.queue = newAsyncQueue[RawConn](0)
  procCall Transport(self).initialize()
  self
