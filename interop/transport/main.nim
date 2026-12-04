# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/[os, strutils, sequtils], chronos, redis, serialization, json_serialization
import ../../libp2p/[builders, protocols/ping, transports/wstransport]

type ResultJson = object
  handshakePlusOneRTTMillis: float
  pingRTTMilllis: float

let testTimeout =
  try:
    seconds(parseInt(getEnv("test_timeout_seconds")))
  except CatchableError:
    3.minutes

proc openRedis(host: string, port: Port): Redis =
  # redis may not be listening yet when this container starts
  let deadline = Moment.now() + 30.seconds
  while true:
    try:
      return open(host, port)
    except CatchableError as e:
      if Moment.now() >= deadline:
        raise e
      sleep(200)

proc main() {.async.} =
  let
    transport = getEnv("transport")
    muxer = getEnv("muxer")
    secureChannel = getEnv("security")
    isDialer = getEnv("is_dialer") == "true"
    envIp = getEnv("ip", "0.0.0.0")
    ip =
      # nim-libp2p doesn't do snazzy ip expansion
      if envIp == "0.0.0.0":
        block:
          let addresses =
            getInterfaces().filterIt(it.name == "eth0").mapIt(it.addresses)
          if addresses.len < 1 or addresses[0].len < 1:
            quit "Can't find local ip!"
          ($addresses[0][0].host).split(":")[0]
      else:
        envIp
    redisAddr = getEnv("redis_addr", "redis:6379").split(":")

    # using synchronous redis because async redis is based on
    # asyncdispatch instead of chronos
    redisClient = openRedis(redisAddr[0], Port(parseInt(redisAddr[1])))

    switchBuilder = SwitchBuilder.new()

  case transport
  of "tcp":
    discard switchBuilder.withTcpTransport()
      .withAddress(MultiAddress.init("/ip4/" & ip & "/tcp/0").tryGet())
  of "quic-v1":
    discard switchBuilder.withQuicTransport()
      .withAddress(MultiAddress.init("/ip4/" & ip & "/udp/0/quic-v1").tryGet())
  of "ws":
    discard switchBuilder.withWsTransport()
      .withAddress(MultiAddress.init("/ip4/" & ip & "/tcp/0/ws").tryGet())
  else:
    raiseAssert "unsupported transport"

  case secureChannel
  of "noise":
    discard switchBuilder.withNoise()

  case muxer
  of "yamux":
    discard switchBuilder.withYamux()
  of "mplex":
    discard switchBuilder.withMplex()

  let
    rng = newRng()
    switch = switchBuilder.withRng(rng).build()
    pingProtocol = Ping.new(rng = rng)
  switch.mount(pingProtocol)
  await switch.start()
  defer:
    await switch.stop()

  if not isDialer:
    discard redisClient.rPush("listenerAddr", $switch.peerInfo.fullAddrs.tryGet()[0])
    await sleepAsync(100.hours) # will get cancelled
  else:
    let listenerAddr =
      try:
        redisClient.bLPop(@["listenerAddr"], testTimeout.seconds.int)[1]
      except Exception as e:
        raise newException(CatchableError, "Exception calling bLPop: " & e.msg, e)
    let
      remoteAddr = MultiAddress.init(listenerAddr).tryGet()
      dialingStart = Moment.now()
      remotePeerId = await switch.connect(remoteAddr)
      stream = await switch.dial(remotePeerId, PingCodec)
      pingDelay = await pingProtocol.ping(stream)
      totalDelay = Moment.now() - dialingStart
    await stream.close()

    echo Json.encode(
      ResultJson(
        handshakePlusOneRTTMillis: float(totalDelay.milliseconds),
        pingRTTMilllis: float(pingDelay.milliseconds),
      )
    )

try:
  proc mainAsync(): Future[string] {.async.} =
    # mainAsync wraps main and returns some value, as otherwise
    # 'waitFor(fut)' has no type (or is ambiguous)
    await main()
    return "done"

  discard waitFor(mainAsync().wait(testTimeout))
except AsyncTimeoutError as e:
  error "Program execution timed out", err = e.msg
  quit(-1)
except CatchableError as e:
  error "Unexpected error", err = e.msg
  quit(-1)
