# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos, std/sequtils
import ../../libp2p/builders
import ../../libp2p/services/[mdns, wildcardresolverservice, identify_pusher]
import ../tools/[unittest, crypto]

proc tcpBuilder(): SwitchBuilder =
  SwitchBuilder
    .new()
    .withAddress(MultiAddress.init("/ip4/127.0.0.1/tcp/0").get())
    .withRng(rng())
    .withTcpTransport()
    .withMplex()
    .withNoise()

suite "SwitchBuilder":
  teardown:
    checkTrackers()

  test "default services include wildcard resolution and exclude opt-in services":
    let node = tcpBuilder().build()
    check:
      node.services.anyIt(it of WildcardAddressResolverService)
      not node.services.anyIt(it of MdnsService)
      not node.services.anyIt(it of IdentifyPusher)

  test "QUIC key exchange can be set with only the builders import":
    let node = SwitchBuilder
      .new()
      .withAddress(MultiAddress.init("/ip4/127.0.0.1/udp/0/quic-v1").get())
      .withRng(rng())
      .withQuicTransport(keyExchange = QuicKeyExchange.HybridOnly)
      .withNoise()
      .build()
    check node.transports.len == 1

  test "enabling mDNS adds service":
    let node = tcpBuilder().withMdns().build()
    check node.services.anyIt(it of MdnsService)

  test "mDNS rejects query intervals outside its supported range":
    expect AssertionDefect:
      discard tcpBuilder().withMdns(queryInterval = MdnsMinQueryInterval - 1.seconds)
    expect AssertionDefect:
      discard tcpBuilder().withMdns(queryInterval = MdnsMaxQueryInterval + 1.seconds)

  test "mDNS rejects negative callback limits":
    expect AssertionDefect:
      discard tcpBuilder().withMdns(maxPendingCallbacks = -1)
    expect AssertionDefect:
      discard MdnsService.new(maxPendingCallbacks = -1)

  test "disabling mDNS after enabling it prevents service creation":
    let node = tcpBuilder().withMdns().withMdns(enabled = false).build()
    check not node.services.anyIt(it of MdnsService)
