# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
{.used.}

# Proof for finding 20261209T011213-3942ef/2.
# Spec, `message Ticket` field 5: "Ed25519 signature over (TICKET_DOMAIN || ...)".
# A registrar whose identity key is secp256k1 issues WAIT tickets signed with
# secp256k1, not Ed25519.

import chronos, results
import ../../../libp2p/[crypto/crypto, peerid]
import ../../../libp2p/protocols/kademlia/protobuf as kadprotobuf
import ../../tools/[crypto, unittest]
import ./utils

const Ed25519SignatureLen = 64

suite "20261209T011213-3942ef/2 - ticket signature scheme":
  test "WAIT ticket from a secp256k1-identity registrar carries an Ed25519 signature":
    let conf = ServiceDiscoveryConfig.new(safetyParam = 1.0)
    let registrarKey = PrivateKey.random(PKScheme.Secp256k1)
    let disco =
      setupServiceDiscoveryNode(discoConfig = conf, privateKey = Opt.some(registrarKey))
    let serviceName = "service"
    let serviceId = serviceName.hashServiceId()
    let advertiserKey = PrivateKey.random(PKScheme.Ed25519)
    let advertiserId = PeerId.init(advertiserKey).get()
    let adBytes = makeAdvertisement(serviceName, advertiserKey).encode().get()

    let inMsg = kadprotobuf.Message(
      msgType: kadprotobuf.MessageType.register,
      key: serviceId,
      register: Opt.some(
        kadprotobuf.RegisterMessage(
          advertisement: adBytes,
          status: Opt.none(kadprotobuf.RegistrationStatus),
          ticket: Opt.none(Ticket),
        )
      ),
    )
    let reply = disco.registration(advertiserId, inMsg).register.get()

    check reply.status == kadprotobuf.RegistrationStatus.Wait
    check reply.ticket.isSome()
    # The registrar's identity key is the only key the ticket code signs with.
    check disco.switch.peerInfo.publicKey.scheme == PKScheme.Ed25519
    # An Ed25519 signature is exactly 64 bytes; a secp256k1 DER signature is not.
    check reply.ticket.get().signature.get().len == Ed25519SignatureLen
