# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos
import ../../../libp2p/[stream/connection, stream/bufferstream]
import ../../tools/[unittest]

type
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
