# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos
import ../../../libp2p/[stream/connection, stream/bufferstream, stream/bridgestream]
import ../../tools/[stream, unittest]

const RetireTimeout = 50.milliseconds

type
  RemoteSends = enum
    Nothing
    Data
    Eof

  WrappedConnection = ref object of Connection
    wrapped: Connection

  UninitializedConnection = ref object of Connection
    closeCalls: int

method closeImpl(s: UninitializedConnection) {.async: (raises: []).} =
  inc s.closeCalls

method getWrapped(s: WrappedConnection): Connection =
  s.wrapped

suite "Connection":
  test "underlying connection":
    let
      transport = WrappedConnection()
      inner = WrappedConnection(wrapped: transport)
      outer = WrappedConnection(wrapped: inner)
    check outer.getUnderlying() == transport
    transport.wrapped = transport
    check outer.getUnderlying() == transport
    transport.wrapped = nil
    check Connection(nil).getUnderlying() == nil

  asyncTest "close":
    var conn = BufferStream.new()
    await conn.close()
    check:
      conn.closed == true

  asyncTest "reset without initStream":
    let conn = UninitializedConnection()
    check conn.closeEvent.isNil

    await conn.reset()
    check:
      conn.closed
      conn.wasResetLocally
      conn.closeCalls == 1

    await conn.reset()
    check conn.closeCalls == 1

  asyncTest "base cleanup without initStream":
    let
      conn = Connection()
      trackerBefore = getTrackerCounter(conn.objName)

    await conn.reset()
    await conn.reset()
    await conn.close()
    check:
      conn.closed
      conn.wasResetLocally
      conn.closeEvent.isNil
      getTrackerCounter(conn.objName) == trackerBefore

    let uninitialized = Connection()
    await uninitialized.close()
    check:
      uninitialized.closed
      getTrackerCounter(uninitialized.objName) == trackerBefore

  asyncTest "reset completes join and balances tracking":
    let
      conn = Connection()
      trackerBefore = getTrackerCounter(ConnectionTrackerName)
    conn.initStream()
    let joined = conn.join()
    check not joined.finished

    await conn.reset()
    await joined
    await conn.reset()
    await conn.close()
    check:
      conn.closed
      conn.wasResetLocally
      conn.closeEvent.isSet()
      getTrackerCounter(conn.objName).opened == trackerBefore.opened + 1
      getTrackerCounter(conn.objName).closed == trackerBefore.closed + 1

  asyncTest "retiring a stream resets it unless the remote sends EOF":
    for remoteSends in RemoteSends:
      checkpoint("remoteSends: " & $remoteSends)
      let (local, remote) = bridgedConnections(closeTogether = false)
      let stream = newHeldOpenStream(local)
      defer:
        await stream.reset()
        await local.close()
        await remote.close()

      case remoteSends
      of Nothing:
        discard
      of Data:
        await remote.write(@[1'u8])
      of Eof:
        await local.pushEof()
      await stream.retire(RetireTimeout)

      check stream.wasResetLocally() == (remoteSends != Eof)
