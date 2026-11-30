# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos
import ../../libp2p/[multiaddress]

template ma*(address: string): MultiAddress =
  MultiAddress.init(address).get()

template ma*(address: TransportAddress): MultiAddress =
  MultiAddress.init(address).get()

template MemoryAutoAddress*(): MultiAddress =
  ma("/memorytransport/*")

template TcpAutoAddressIP4*(): MultiAddress =
  ma("/ip4/127.0.0.1/tcp/0")

template TcpAutoAddressIP6*(): MultiAddress =
  ma("/ip6/::1/tcp/0")

template TcpAutoAddress*(): MultiAddress =
  TcpAutoAddressIP4()

template TcpWildcardAddressIP4*(): MultiAddress =
  ma("/ip4/0.0.0.0/tcp/0")

template TcpWildcardAddressIP6*(): MultiAddress =
  ma("/ip6/::/tcp/0")

template TcpWildcardAddress*(): MultiAddress =
  TcpWildcardAddressIP4()

template WsAutoAddressIP4*(): MultiAddress =
  ma("/ip4/127.0.0.1/tcp/0/ws")

template WsAutoAddressIP6*(): MultiAddress =
  ma("/ip6/::1/tcp/0/ws")

template WsAutoAddress*(): MultiAddress =
  WsAutoAddressIP4()

template WssAutoAddressIP4*(): MultiAddress =
  ma("/ip4/127.0.0.1/tcp/0/wss")

template WssAutoAddressIP6*(): MultiAddress =
  ma("/ip6/::1/tcp/0/wss")

template WssAutoAddress*(): MultiAddress =
  WssAutoAddressIP4()

template QuicAutoAddressIP4*(): MultiAddress =
  ma("/ip4/127.0.0.1/udp/0/quic-v1")

template QuicAutoAddressIP6*(): MultiAddress =
  ma("/ip6/::1/udp/0/quic-v1")

template QuicAutoAddress*(): MultiAddress =
  QuicAutoAddressIP4()

proc countAddressesWithPattern*(addrs: seq[MultiAddress], pattern: MaPattern): int =
  var count: int = 0
  for a in addrs:
    if pattern.match(a):
      count.inc
  count

type ObserverAddress* = object
  callCount: int

proc observerAddr*(o: var ObserverAddress): MultiAddress =
  ## A fresh observer IPv4 address per call, so each call is a separate vote.
  inc o.callCount
  ma(
    "/ip4/198.18." & $(o.callCount div 256 mod 256) & "." & $(o.callCount mod 256) &
      "/tcp/4001"
  )
