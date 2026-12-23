# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/importutils
import chronos, lsquic
import lsquic/tlsconfig # `lsquic` does not re-export `setGroups`
import ../../../libp2p/[transports/transport, transports/quictransport]
import ../../tools/unittest
import ./utils

proc dials(dialer: QuicTransport, server: QuicTransport): Future[bool] {.async.} =
  ## Whether `dialer` completes a QUIC handshake with `server`.
  let acceptFut = server.accept()
  try:
    let outgoing = await dialer.dial("", server.addrs[0])
    let incoming = await acceptFut
    await allFutures(outgoing.close(), incoming.close())
    return true
  except QuicTransportDialError:
    await acceptFut.cancelAndWait()
    return false

proc offerOnlyX25519(dialer: QuicTransport) =
  ## Turns a transport that has not dialed yet into a classical-only dialer.
  ## `QuicKeyExchange` has no such value on purpose, so the test reaches the
  ## TLS config directly. The client TLS context is created by the first
  ## dial and reads the group list then.
  privateAccess(QuicTransport)
  privateAccess(QuicEndpoint)
  dialer.listeners[0].tlsConfig.groups = @[TLSGroupX25519]

proc acceptOnlyX25519(server: QuicTransport) =
  ## Turns a started transport into a classical-only listener.
  privateAccess(QuicTransport)
  privateAccess(QuicEndpoint)
  check server.listeners[0].serverContext.sslCtx.setGroups([TLSGroupX25519])

suite "QUIC key exchange":
  teardown:
    checkTrackers()

  asyncTest "two hybrid-only transports connect":
    let server = await createQuicTransport(
      isServer = true, keyExchange = QuicKeyExchange.HybridOnly
    )
    let dialer = await createQuicTransport(
      isServer = true, keyExchange = QuicKeyExchange.HybridOnly
    )
    defer:
      await allFutures(server.stop(), dialer.stop())

    check await dialer.dials(server)

  asyncTest "a default dialer connects to a hybrid-only listener":
    let server = await createQuicTransport(
      isServer = true, keyExchange = QuicKeyExchange.HybridOnly
    )
    let dialer = await createQuicTransport(isServer = true)
    defer:
      await allFutures(server.stop(), dialer.stop())

    check await dialer.dials(server)

  asyncTest "a hybrid-only dialer connects to a default listener":
    let server = await createQuicTransport(isServer = true)
    let dialer = await createQuicTransport(
      isServer = true, keyExchange = QuicKeyExchange.HybridOnly
    )
    defer:
      await allFutures(server.stop(), dialer.stop())

    check await dialer.dials(server)

  asyncTest "a classical-only dialer connects to a default listener":
    # Control for the next test: the classical-only dialer does work.
    let server = await createQuicTransport(isServer = true)
    let dialer = await createQuicTransport(isServer = true)
    defer:
      await allFutures(server.stop(), dialer.stop())
    dialer.offerOnlyX25519()

    check await dialer.dials(server)

  asyncTest "a hybrid-only listener refuses a classical-only dialer":
    let server = await createQuicTransport(
      isServer = true, keyExchange = QuicKeyExchange.HybridOnly
    )
    let dialer = await createQuicTransport(isServer = true)
    defer:
      await allFutures(server.stop(), dialer.stop())
    dialer.offerOnlyX25519()

    check not await dialer.dials(server)

  asyncTest "a default dialer connects to a classical-only listener":
    # Control for the next test: the classical-only listener does work.
    let server = await createQuicTransport(isServer = true)
    let dialer = await createQuicTransport(isServer = true)
    defer:
      await allFutures(server.stop(), dialer.stop())
    server.acceptOnlyX25519()

    check await dialer.dials(server)

  asyncTest "a hybrid-only dialer refuses a classical-only listener":
    let server = await createQuicTransport(isServer = true)
    let dialer = await createQuicTransport(
      isServer = true, keyExchange = QuicKeyExchange.HybridOnly
    )
    defer:
      await allFutures(server.stop(), dialer.stop())
    server.acceptOnlyX25519()

    check not await dialer.dials(server)

  # A transport that is not started has no listener to dial from, so these
  # dialers go through the dial-only endpoint instead.

  asyncTest "a hybrid-only dialer without a listener connects to a default listener":
    let server = await createQuicTransport(isServer = true)
    let dialer = await createQuicTransport(keyExchange = QuicKeyExchange.HybridOnly)
    defer:
      await allFutures(server.stop(), dialer.stop())

    check await dialer.dials(server)

  asyncTest "a default dialer without a listener connects to a classical-only listener":
    # Control for the next test: the classical-only listener does work.
    let server = await createQuicTransport(isServer = true)
    let dialer = await createQuicTransport()
    defer:
      await allFutures(server.stop(), dialer.stop())
    server.acceptOnlyX25519()

    check await dialer.dials(server)

  asyncTest "a hybrid-only dialer without a listener refuses a classical-only listener":
    let server = await createQuicTransport(isServer = true)
    let dialer = await createQuicTransport(keyExchange = QuicKeyExchange.HybridOnly)
    defer:
      await allFutures(server.stop(), dialer.stop())
    server.acceptOnlyX25519()

    check not await dialer.dials(server)
