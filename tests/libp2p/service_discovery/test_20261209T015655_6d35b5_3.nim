# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH
{.used.}

# Proof for finding 20261209T015655-6d35b5/3.
# Spec: "Each REGISTER request MUST register an advertisement against exactly one
# service_id_hash"; a ticket tracks "accumulated waiting time for admission".
# The ticket signing input (and isValidTicket) does not carry service_id_hash,
# so a ticket earned while registering a multi-service ad for service A is
# accepted as accumulated waiting time when the same ad is registered for B.

from std/times import getTime, toUnix
import chronos, results
import
  ../../../libp2p/[crypto/crypto, extended_peer_record, multiaddress, peerid, peerstore]
import ../../../libp2p/protocols/kademlia/protobuf as kadprotobuf
import ../../tools/[crypto, unittest]
import ./utils

suite "20261209T015655-6d35b5/3 ticket scope":
  test "a ticket issued for service A is not redeemable for service B":
    let conf = ServiceDiscoveryConfig.new(registrationWindow = 10.secs)
    let disco = setupServiceDiscoveryNode(discoConfig = conf)
    let serviceA = "service-a".hashServiceId()
    let serviceB = "service-b".hashServiceId()
    let advertiserKey = PrivateKey.random(PKScheme.Ed25519)
    let advertiserId = PeerId.init(advertiserKey).get()
    let maddr = makeMultiAddress("10.0.0.1")
    disco.switch.peerStore[AddressBook][advertiserId] = @[maddr]

    let rec = ExtendedPeerRecord(
      peerId: advertiserId,
      seqNo: 1,
      addresses: @[AddressInfo(address: maddr)],
      services: @[makeServiceInfo("service-a"), makeServiceInfo("service-b")],
    )
    let adBytes = SignedExtendedPeerRecord.init(advertiserKey, rec).get().encode().get()

    # The ticket the registrar issued while the advertiser was registering
    # this ad for service A (signed with the registrar key, retry now due).
    let pastNow = getTime().toUnix() - 5
    var ticketForA = Ticket(
      advertisement: adBytes,
      tInit: pastNow - 10_000,
      tMod: pastNow,
      tWaitFor: 1.secs,
      signature: Opt.none(seq[byte]),
    )
    check ticketForA.sign(disco.switch.localPeerInfo.privateKey).isOk()

    # Present it on a REGISTER for service B.
    let inMsg = kadprotobuf.Message(
      msgType: kadprotobuf.MessageType.register,
      key: serviceB,
      register: Opt.some(
        kadprotobuf.RegisterMessage(
          advertisement: adBytes,
          status: Opt.none(kadprotobuf.RegistrationStatus),
          ticket: Opt.some(ticketForA),
        )
      ),
    )
    let reply = disco.registration(advertiserId, inMsg).register.get()

    # B never issued a ticket: the waiting time spent for A must not admit B.
    check reply.status.get() == kadprotobuf.RegistrationStatus.Rejected
    check disco.countAdsInCache(serviceB) == 0
    discard serviceA
