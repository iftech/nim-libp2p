# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
{.used.}

import results
import ../../../libp2p/extended_peer_record
import ../../../libp2p/protocols/kademlia/protobuf as kadprotobuf
import ../../tools/unittest
import ./utils

suite "20261209T011213-3942ef/5 - first registration ticket":
  test "an initial request gets a signed WAIT ticket with a computed zero wait":
    let disco = setupServiceDiscoveryNode(
      discoConfig = ServiceDiscoveryConfig.new(safetyParam = 0.0)
    )
    let serviceName = "service"
    let ad = makeAdvertisement(serviceName)
    let request = kadprotobuf.Message(
      msgType: Opt.some(kadprotobuf.MessageType.register),
      key: Opt.some(serviceName.hashServiceId()),
      register: Opt.some(
        kadprotobuf.RegisterMessage(advertisement: Opt.some(ad.encode().get()))
      ),
    )

    let reply = disco.registration(ad.data.peerId, request).register.get()
    check:
      reply.status == kadprotobuf.RegistrationStatus.Wait
      reply.ticket.isSome()
    if reply.ticket.isSome():
      check reply.ticket.get().verify(disco.switch.peerInfo.publicKey)
