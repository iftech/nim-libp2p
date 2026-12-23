# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import sequtils, strformat, tables, chronos, stew/byteutils, protobuf_serialization
import
  ../../../libp2p/[
    protocols/rendezvous,
    protocols/rendezvous/protobuf,
    peerinfo,
    local_peer_info,
    switch,
    routing_record,
    crypto/crypto,
    multicodec,
    builders,
  ]
import ../../tools/[lifecycle, topology, unittest, crypto]
import ./utils

type CustomPeerRecord* {.proto2.} = object
  peerId* {.fieldNumber: 1, required, ext.}: PeerId
  seqNo* {.fieldNumber: 2, required, pint.}: uint64
  customField* {.fieldNumber: 3, required.}: string

proc payloadDomain*(T: typedesc[CustomPeerRecord]): string =
  $multiCodec("libp2p-custom-peer-record")

proc payloadType*(T: typedesc[CustomPeerRecord]): seq[byte] =
  @[(byte) 0x05, (byte) 0x05]

proc init*(T: typedesc[CustomPeerRecord], peerId: PeerId, seqNo: uint64): T =
  CustomPeerRecord(peerId: peerId, seqNo: seqNo, customField: "customValue")

proc decode*(
    T: typedesc[CustomPeerRecord], buffer: seq[byte]
): Result[CustomPeerRecord, SerializationError] =
  try:
    ok(Protobuf.decode(buffer, CustomPeerRecord))
  except SerializationError as exc:
    err(exc[])

proc encode*(record: CustomPeerRecord): seq[byte] =
  Protobuf.encode(record)

proc checkCustomPeerRecord(
    _: CustomPeerRecord, spr: seq[byte], peerId: PeerId
): LPResult[void] {.gcsafe.} =
  if len(spr) == 0:
    return err("Empty peer record")
  let signedEnv = SignedPayload[CustomPeerRecord].decode(spr).valueOr:
    return err(error)
  if signedEnv.data.peerId != peerId:
    return err("Bad Peer ID")
  return ok()

type CustomRendezVous = GenericRendezVous[CustomPeerRecord]

proc new*(
    T: typedesc[CustomRendezVous],
    config: RendezVousConfig = RendezVousConfig.new(),
    peerRecordValidator: PeerRecordValidator[CustomPeerRecord] = checkCustomPeerRecord,
): T =
  let rdv = T(
    rng: rng(),
    config: config,
    salt: string.fromBytes(generateBytes(rng(), 8)),
    expiredDT: Moment.now() - 1.days,
    sema: newAsyncSemaphore(SemaphoreDefaultSize),
    peerRecordValidator: peerRecordValidator,
  )
  let pr = CustomPeerRecord.init(PeerId.init(PrivateKey.random()).tryGet(), 0)

  proc handleStream(
      stream: Stream, proto: ProtoCodec
  ) {.async: (raises: [CancelledError]).} =
    try:
      let
        buf = await stream.readLp(4096)
        msg = Message.decode(buf).tryGet()
      case msg.msgType
      of MessageType.Register:
        await rdv.register(stream, msg.register.tryGet(), pr)
      of MessageType.RegisterResponse:
        raiseAssert "Got an unexpected Register Response"
      of MessageType.Unregister:
        rdv.unregister(stream, msg.unregister.tryGet())
      of MessageType.Discover:
        await rdv.discover(stream, msg.discover.tryGet())
      of MessageType.DiscoverResponse:
        raiseAssert "Got an unexpected Discover Response"
    except CancelledError as e:
      raise e
    except CatchableError as e:
      raiseAssert "Unexpected exception in rendezvous handler: " & e.msg
    finally:
      await stream.close()

  rdv.handler = handleStream
  rdv.codec = ProtoCodec("/cust-rendezvous/1.0.0")

  return rdv

proc advertise*(
    rdv: CustomRendezVous, namespace: string, customPeerRecord: CustomPeerRecord
) {.async: (raises: [CancelledError, AdvertiseError]).} =
  let se = SignedPayload[CustomPeerRecord].init(
    rdv.switch.localPeerInfo.privateKey, customPeerRecord
  ).valueOr:
    raise newException(AdvertiseError, "Failed to sign Custom Peer Record")
  let sprBuff = se.encode()
  await rdv.advertise(namespace, rdv.config.minDuration, rdv.peers, sprBuff)

suite "RendezVous":
  teardown:
    checkTrackers()

  asyncTest "Request locally returns 0 for empty namespace":
    let nodes = setupNodes(1)
    startAndDeferStop(nodes)

    const namespace = ""
    check rendezvous.requestLocally(nodes[0], namespace).len == 0

  asyncTest "Request locally returns registered peers":
    let nodes = setupNodes(1)
    startAndDeferStop(nodes)

    const namespace = "foo"
    await nodes[0].advertise(namespace)
    let peerRecords = rendezvous.requestLocally(nodes[0], namespace)

    check:
      peerRecords.len == 1
      peerRecords[0] == nodes[0].switch.peerInfo.signedPeerRecord.data

  asyncTest "Advertise clamps the ttl to the config range":
    let nodes = setupNodes(1)
    startAndDeferStop(nodes)

    const
      tooLong = "too-long"
      tooShort = "too-short"
      outOfRange = 1.hours
    let config = nodes[0].config
    await nodes[0].advertise(tooLong, Opt.some(config.maxDuration + outOfRange))
    await nodes[0].advertise(tooShort, Opt.some(config.minDuration - outOfRange))

    let ttls = nodes[0].registered.toSeq().mapIt(it.registration.data.ttl)
    check ttls == @[Opt.some(config.maxTTL), Opt.some(config.minTTL)]

  asyncTest "Unsubscribe Locally removes registered peer":
    let nodes = setupNodes(1)
    startAndDeferStop(nodes)

    const namespace = "foo"
    await nodes[0].advertise(namespace)
    check rendezvous.requestLocally(nodes[0], namespace).len == 1

    nodes[0].unsubscribeLocally(namespace)
    check rendezvous.requestLocally(nodes[0], namespace).len == 0

  asyncTest "Request returns 0 for empty namespace from remote":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(1)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connect(peerNodes[0], rendezvousNode)

    const namespace = "empty"
    check (
      await rendezvous.request(
        peerNodes[0], Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
      )
    ).len == 0

  asyncTest "Request returns registered peers from remote":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(1)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connect(peerNodes[0], rendezvousNode)

    const namespace = "foo"
    await peerNodes[0].advertise(namespace)
    let peerRecords = await rendezvous.request(
      peerNodes[0], Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
    )
    check:
      peerRecords.len == 1
      peerRecords[0] == peerNodes[0].switch.peerInfo.signedPeerRecord.data

  asyncTest "Request caches every remote record under its own peer id":
    const advertiserCount = 3
    let (rendezvousNode, peerNodes) =
      setupRendezvousNodeWithPeerNodes(advertiserCount + 1)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connectHub(rendezvousNode, peerNodes)

    const namespace = "foo"
    let advertisers = peerNodes[1 ..^ 1]
    await allFutures(advertisers.mapIt(it.advertise(namespace)))
    let discovered = await rendezvous.request(
      peerNodes[0], Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
    )
    check len(discovered) == advertiserCount

    let cached = rendezvous.requestLocally(peerNodes[0], namespace)
    check:
      len(cached) == advertiserCount
      advertisers.allIt(it.switch.peerInfo.signedPeerRecord.data in cached)
      peerNodes[0].countRegister(rendezvousNode.switch.peerInfo.peerId) == 0

  asyncTest "Advertise rejects a peer record that fails validation":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(1)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connect(peerNodes[0], rendezvousNode)

    peerNodes[0].switch.localPeerInfo.setTestSignedPeerRecord(
      createCorruptedSignedPeerRecord(peerNodes[0].switch.peerId)
    )

    const namespace = "foo"
    expect AdvertiseError:
      await peerNodes[0].advertise(namespace)

    check:
      len(rendezvousNode.registered) == 0
      len(peerNodes[0].registered) == 0

  asyncTest "Unsubscribe removes registered peer from remote":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(2)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connectHub(rendezvousNode, peerNodes)

    const namespace = "foo"
    await peerNodes[0].advertise(namespace)

    check (
      await rendezvous.request(
        peerNodes[0], Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
      )
    ).len == 1

    await peerNodes[0].unsubscribe(namespace)
    # A requester without a cookie, so an empty reply comes from the unsubscribe
    check (
      await rendezvous.request(
        peerNodes[1], Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
      )
    ).len == 0

  asyncTest "Unsubscribe for not registered namespace is ignored":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(1)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connect(peerNodes[0], rendezvousNode)

    await peerNodes[0].advertise("foo")
    await peerNodes[0].unsubscribe("bar")

    check rendezvousNode.registered.len == 1

  asyncTest "Consecutive requests with namespace returns peers with pagination":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(11)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connectHub(rendezvousNode, peerNodes)

    const namespace = "foo"
    await allFutures(peerNodes.mapIt(it.advertise(namespace)))

    var data = peerNodes.mapIt(it.switch.peerInfo.signedPeerRecord.data)
    var peerRecords = await rendezvous.request(
      peerNodes[0], Opt.some(namespace), Opt.some(5), Opt.none(seq[PeerId])
    )
    check:
      peerRecords.len == 5
      peerRecords.allIt(it in data)
    data.keepItIf(it notin peerRecords)

    peerRecords = await rendezvous.request(
      peerNodes[0], Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
    )
    check:
      peerRecords.len == 6
      peerRecords.allIt(it in data)

    check (
      await rendezvous.request(
        peerNodes[0], Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
      )
    ).len == 0

  asyncTest "Request without namespace returns all registered peers":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(10)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connectHub(rendezvousNode, peerNodes)

    const namespaceFoo = "foo"
    const namespaceBar = "Bar"
    await allFutures(peerNodes[0 ..< 5].mapIt(it.advertise(namespaceFoo)))
    await allFutures(peerNodes[5 ..< 10].mapIt(it.advertise(namespaceBar)))

    check (
      await rendezvous.request(
        peerNodes[0], Opt.none(string), Opt.none(int), Opt.none(seq[PeerId])
      )
    ).len == 10

    check (
      await rendezvous.request(
        peerNodes[0], Opt.none(string), Opt.none(int), Opt.none(seq[PeerId])
      )
    ).len == 10

  asyncTest "Consecutive requests with namespace keep cookie and retun only new peers":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(2)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connectHub(rendezvousNode, peerNodes)

    let
      rdv0 = peerNodes[0]
      rdv1 = peerNodes[1]
    const namespace = "foo"

    await rdv0.advertise(namespace)
    discard await rendezvous.request(
      rdv0, Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
    )

    await rdv1.advertise(namespace)
    let peerRecords = await rendezvous.request(
      rdv0, Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
    )

    check:
      peerRecords.len == 1
      peerRecords[0] == peerNodes[1].switch.peerInfo.signedPeerRecord.data

  asyncTest "Request with namespace pagination with multiple namespaces":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(30)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connectHub(rendezvousNode, peerNodes)

    let rdv = peerNodes[0]

    # Register peers in different namespaces in mixed order
    const
      namespaceFoo = "foo"
      namespaceBar = "bar"
    await allFutures(peerNodes[0 ..< 5].mapIt(it.advertise(namespaceFoo)))
    await allFutures(peerNodes[5 ..< 10].mapIt(it.advertise(namespaceBar)))
    await allFutures(peerNodes[10 ..< 15].mapIt(it.advertise(namespaceFoo)))
    await allFutures(peerNodes[15 ..< 20].mapIt(it.advertise(namespaceBar)))

    var fooRecords = peerNodes[0 ..< 5].concat(peerNodes[10 ..< 15]).mapIt(
        it.switch.peerInfo.signedPeerRecord.data
      )
    var barRecords = peerNodes[5 ..< 10].concat(peerNodes[15 ..< 20]).mapIt(
        it.switch.peerInfo.signedPeerRecord.data
      )

    # Foo Page 1 with limit
    var peerRecords = await rendezvous.request(
      rdv, Opt.some(namespaceFoo), Opt.some(2), Opt.none(seq[PeerId])
    )
    check:
      peerRecords.len == 2
      peerRecords.allIt(it in fooRecords)
    fooRecords.keepItIf(it notin peerRecords)

    # Foo Page 2 with limit
    peerRecords = await rendezvous.request(
      rdv, Opt.some(namespaceFoo), Opt.some(5), Opt.none(seq[PeerId])
    )
    check:
      peerRecords.len == 5
      peerRecords.allIt(it in fooRecords)
    fooRecords.keepItIf(it notin peerRecords)

    # Foo Page 3 with the rest
    peerRecords = await rendezvous.request(
      rdv, Opt.some(namespaceFoo), Opt.none(int), Opt.none(seq[PeerId])
    )
    check:
      peerRecords.len == 3
      peerRecords.allIt(it in fooRecords)
    fooRecords.keepItIf(it notin peerRecords)
    check fooRecords.len == 0

    # Foo Page 4 empty
    peerRecords = await rendezvous.request(
      rdv, Opt.some(namespaceFoo), Opt.none(int), Opt.none(seq[PeerId])
    )
    check peerRecords.len == 0

    # Bar Page 1 with all
    peerRecords = await rendezvous.request(
      rdv, Opt.some(namespaceBar), Opt.some(30), Opt.none(seq[PeerId])
    )
    check:
      peerRecords.len == 10
      peerRecords.allIt(it in barRecords)
    barRecords.keepItIf(it notin peerRecords)
    check barRecords.len == 0

    # Register new peers
    await allFutures(peerNodes[20 ..< 25].mapIt(it.advertise(namespaceFoo)))
    await allFutures(peerNodes[25 ..< 30].mapIt(it.advertise(namespaceBar)))

    # Foo Page 5 only new peers
    peerRecords = await rendezvous.request(
      rdv, Opt.some(namespaceFoo), Opt.none(int), Opt.none(seq[PeerId])
    )
    check:
      peerRecords.len == 5
      peerRecords.allIt(
        it in peerNodes[20 ..< 25].mapIt(it.switch.peerInfo.signedPeerRecord.data)
      )

    # Bar Page 2 only new peers
    peerRecords = await rendezvous.request(
      rdv, Opt.some(namespaceBar), Opt.none(int), Opt.none(seq[PeerId])
    )
    check:
      peerRecords.len == 5
      peerRecords.allIt(
        it in peerNodes[25 ..< 30].mapIt(it.switch.peerInfo.signedPeerRecord.data)
      )

    # All records
    peerRecords = await rendezvous.request(
      rdv, Opt.none(string), Opt.none(int), Opt.none(seq[PeerId])
    )
    check peerRecords.len == 30

  asyncTest "Request with namespace with expired peers":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(20)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connectHub(rendezvousNode, peerNodes)

    # Advertise peers
    const
      namespaceFoo = "foo"
      namespaceBar = "bar"
    await allFutures(peerNodes[0 ..< 5].mapIt(it.advertise(namespaceFoo)))
    await allFutures(peerNodes[5 ..< 10].mapIt(it.advertise(namespaceBar)))

    check:
      (
        await rendezvous.request(
          peerNodes[0], Opt.some(namespaceFoo), Opt.none(int), Opt.none(seq[PeerId])
        )
      ).len == 5

      (
        await rendezvous.request(
          peerNodes[0], Opt.some(namespaceBar), Opt.none(int), Opt.none(seq[PeerId])
        )
      ).len == 5

    for reg in rendezvousNode.registered.mitems:
      reg.expiration = rendezvousNode.expiredDT
    discard rendezvousNode.deletesRegister(1.seconds)

    check:
      rendezvousNode.registered.firstId() == 10
      rendezvousNode.registered.len == 0

      (
        await rendezvous.request(
          peerNodes[0], Opt.some(namespaceFoo), Opt.none(int), Opt.none(seq[PeerId])
        )
      ).len == 0

      (
        await rendezvous.request(
          peerNodes[0], Opt.some(namespaceBar), Opt.none(int), Opt.none(seq[PeerId])
        )
      ).len == 0

    # Advertise new peers
    await allFutures(peerNodes[10 ..< 15].mapIt(it.advertise(namespaceFoo)))
    await allFutures(peerNodes[15 ..< 20].mapIt(it.advertise(namespaceBar)))

    check:
      rendezvousNode.registered.firstId() == 10
      rendezvousNode.registered.len == 10

      (
        await rendezvous.request(
          peerNodes[0], Opt.some(namespaceFoo), Opt.none(int), Opt.none(seq[PeerId])
        )
      ).len == 5

      (
        await rendezvous.request(
          peerNodes[0], Opt.some(namespaceBar), Opt.none(int), Opt.none(seq[PeerId])
        )
      ).len == 5

  asyncTest "Expired registration releases its namespace, its record and its quota":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(2)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connectHub(rendezvousNode, peerNodes)

    await peerNodes[0].advertise("keep", Opt.some(5.hours))
    await peerNodes[1].advertise("drop")

    check:
      rendezvousNode.namespaces.len == 2
      rendezvousNode.registered.len == 2

    rendezvousNode.registered[1].expiration = rendezvousNode.expiredDT
    let deletionLoop = rendezvousNode.deletesRegister(1.seconds)
    defer:
      await deletionLoop.cancelAndWait()

    check:
      # The live entry at id 0 does not keep the expired id 1.
      rendezvousNode.registered.len == 1
      1 notin rendezvousNode.registered
      rendezvousNode.countRegister(peerNodes[1].switch.peerId) == 0
      rendezvousNode.namespaces.len == 1

  asyncTest "Cookie offset is reset to end (returns empty) then new peers are discoverable":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(3)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connectHub(rendezvousNode, peerNodes)

    const namespace = "foo"
    # Advertise two peers initially
    await allFutures(peerNodes[0 ..< 2].mapIt(it.advertise(namespace)))

    # Build and inject overflow cookie: offset past current high()+1
    let offset = rendezvousNode.registered.nextId() + 1000
    let cookie = buildProtobufCookie(offset, namespace)
    peerNodes[0].injectCookieForPeer(rendezvousNode.switch.peerId, namespace, cookie)

    # First request should return empty due to clamping to high()+1
    check (
      await rendezvous.request(
        peerNodes[0], Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
      )
    ).len == 0

    # Advertise a new peer, next request should return only the new one
    await peerNodes[2].advertise(namespace)
    let peerRecords = await rendezvous.request(
      peerNodes[0], Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
    )
    check:
      peerRecords.len == 1
      peerRecords[0] == peerNodes[2].switch.peerInfo.signedPeerRecord.data

  asyncTest "Cookie offset is reset to low after flush (returns current entries)":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(8)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connectHub(rendezvousNode, peerNodes)

    const namespace = "foo"
    # Advertise 4 peers in namespace
    await allFutures(peerNodes[0 ..< 4].mapIt(it.advertise(namespace)))

    # Expire all and flush to advance registered.offset
    for reg in rendezvousNode.registered.mitems:
      reg.expiration = rendezvousNode.expiredDT
    discard rendezvousNode.deletesRegister(1.seconds)

    check:
      rendezvousNode.registered.len == 0
      rendezvousNode.registered.firstId() == 4

    # Advertise 4 new peers
    await allFutures(peerNodes[4 ..< 8].mapIt(it.advertise(namespace)))

    # Build and inject underflow cookie: offset behind current low
    let offset = 0'u64
    let cookie = buildProtobufCookie(offset, namespace)
    peerNodes[0].injectCookieForPeer(rendezvousNode.switch.peerId, namespace, cookie)

    check (
      await rendezvous.request(
        peerNodes[0], Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
      )
    ).len == 4

  asyncTest "Cookie namespace mismatch resets to low (returns peers despite offset)":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(3)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connectHub(rendezvousNode, peerNodes)

    const namespace = "foo"
    await allFutures(peerNodes.mapIt(it.advertise(namespace)))

    # Build and inject cookie with wrong namespace
    let offset = 10.uint64
    let cookie = buildProtobufCookie(offset, "other")
    peerNodes[0].injectCookieForPeer(rendezvousNode.switch.peerId, namespace, cookie)

    check (
      await rendezvous.request(
        peerNodes[0], Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
      )
    ).len == 3

  asyncTest "Peer default TTL is saved when advertised":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(1)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connect(peerNodes[0], rendezvousNode)

    const namespace = "foo"
    let timeBefore = Moment.now()
    await peerNodes[0].advertise(namespace)
    let timeAfter = Moment.now()

    # expiration within [timeBefore + 2hours, timeAfter + 2hours]
    check:
      # Peer Node side
      peerNodes[0].registered[0].data.ttl == MinimumDuration.seconds.uint64
      peerNodes[0].registered[0].expiration >= timeBefore + MinimumDuration
      peerNodes[0].registered[0].expiration <= timeAfter + MinimumDuration
      # Rendezvous Node side
      rendezvousNode.registered[0].data.ttl == MinimumDuration.seconds.uint64
      rendezvousNode.registered[0].expiration >= timeBefore + MinimumDuration
      rendezvousNode.registered[0].expiration <= timeAfter + MinimumDuration

  asyncTest "Peer TTL is saved when advertised with TTL":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(1)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connect(peerNodes[0], rendezvousNode)

    const
      namespace = "foo"
      ttl = 3.hours
    let timeBefore = Moment.now()
    await peerNodes[0].advertise(namespace, Opt.some(ttl))
    let timeAfter = Moment.now()

    # expiration within [timeBefore + ttl, timeAfter + ttl]
    check:
      # Peer Node side
      peerNodes[0].registered[0].data.ttl == ttl.seconds.uint64
      peerNodes[0].registered[0].expiration >= timeBefore + ttl
      peerNodes[0].registered[0].expiration <= timeAfter + ttl
      # Rendezvous Node side
      rendezvousNode.registered[0].data.ttl == ttl.seconds.uint64
      rendezvousNode.registered[0].expiration >= timeBefore + ttl
      rendezvousNode.registered[0].expiration <= timeAfter + ttl

  asyncTest "Peer can reregister to update its TTL before previous TTL expires":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(1)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connect(peerNodes[0], rendezvousNode)

    const namespace = "foo"
    let now = Moment.now()

    await peerNodes[0].advertise(namespace)
    check:
      # Peer Node side
      peerNodes[0].registered.len == 1
      peerNodes[0].registered[0].expiration > now
      # Rendezvous Node side
      rendezvousNode.registered.len == 1
      rendezvousNode.registered[0].expiration > now

    await peerNodes[0].advertise(namespace, Opt.some(5.hours))
    check:
      # The refresh removes the old entry and adds a new one with the next id
      # Peer Node side
      peerNodes[0].registered.len == 1
      0.RegistrationId notin peerNodes[0].registered
      peerNodes[0].registered[1].expiration > now + 4.hours
      # Rendezvous Node side
      rendezvousNode.registered.len == 1
      0.RegistrationId notin rendezvousNode.registered
      rendezvousNode.registered[1].expiration > now + 4.hours

    # Returns only one record
    check (
      await rendezvous.request(
        peerNodes[0], Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
      )
    ).len == 1

  asyncTest "Peer registration is ignored if the per-peer registration limit is reached":
    let
      rendezvousNode = createSwitch(RendezVousConfig.new(maxRegistrationsPerPeer = 2))
      peerNode = createSwitch(RendezVousConfig.new())
    startAndDeferStop(@[rendezvousNode, peerNode])

    await connect(peerNode, rendezvousNode)

    const namespace = "foo"
    await peerNode.advertise(namespace)
    await peerNode.advertise("bar")
    check rendezvousNode.registered.len == 2

    await peerNode.advertise("baz")
    check rendezvousNode.registered.len == 2

  asyncTest "Registration in a new namespace is ignored if the namespace limit is reached":
    let
      rendezvousNode = createSwitch(RendezVousConfig.new(maxNamespaces = 2))
      peerNode = createSwitch(RendezVousConfig.new())
    startAndDeferStop(@[rendezvousNode, peerNode])

    await connect(peerNode, rendezvousNode)

    await peerNode.advertise("foo0")
    await peerNode.advertise("foo1")
    check:
      rendezvousNode.namespaces.len == 2
      rendezvousNode.registered.len == 2

    await peerNode.advertise("foo2")
    check:
      rendezvousNode.namespaces.len == 2
      rendezvousNode.registered.len == 2

    # A namespace already in the table still accepts registrations
    let before = rendezvousNode.registered[0].expiration
    await peerNode.advertise("foo0")
    check:
      rendezvousNode.namespaces.len == 2
      rendezvousNode.registered.len == 2
      0.RegistrationId notin rendezvousNode.registered
      rendezvousNode.registered[2].expiration > before

  asyncTest "Own advertise in a new namespace succeeds when the namespace table is full":
    let
      rendezvousNode = createSwitch(RendezVousConfig.new(maxNamespaces = 1))
      peerNode = createSwitch(RendezVousConfig.new())
    startAndDeferStop(@[rendezvousNode, peerNode])

    await connect(peerNode, rendezvousNode)

    await peerNode.advertise("foo0")
    check rendezvousNode.namespaces.len == 1

    await rendezvousNode.advertise("own")
    check rendezvousNode.namespaces.len == 2

  test "Remote registrations stop at the global registration cap":
    let rdv = RendezVous.new(rng(), RendezVousConfig.new(maxRegistrations = 2))
    for i in 0 ..< 2:
      let ns = "ns" & $i
      let r = Register(ns: ns, signedPeerRecord: @[], ttl: Opt.some(3600'u64))
      check rdv.save(ns, PeerId.random(), r).isOk()
    let r = Register(ns: "ns0", signedPeerRecord: @[], ttl: Opt.some(3600'u64))
    check:
      rdv.save("ns0", PeerId.random(), r).isErr()
      rdv.save("ns0", PeerId.random(), r, isLocal = true).isOk()

  asyncTest "Expired registration frees global capacity without a heartbeat":
    let
      rdv = RendezVous.new(rng(), RendezVousConfig.new(maxRegistrations = 1))
      firstPeer = PeerId.random()
      secondPeer = PeerId.random()
      first = Register(ns: "first", ttl: Opt.some(0'u64))
      second = Register(ns: "second", ttl: Opt.some(3600'u64))

    check rdv.save(first.ns, firstPeer, first).isOk()
    await sleepAsync(1.milliseconds)
    check:
      rdv.save(second.ns, secondPeer, second).isOk()
      rdv.registered.len == 1
      rdv.countRegister(firstPeer) == 0
      rdv.countRegister(secondPeer) == 1

  asyncTest "Expired namespace frees a slot without a heartbeat":
    let
      rdv = RendezVous.new(rng(), RendezVousConfig.new(maxNamespaces = 1))
      first = Register(ns: "first", ttl: Opt.some(0'u64))
      second = Register(ns: "second", ttl: Opt.some(3600'u64))

    check rdv.save(first.ns, PeerId.random(), first).isOk()
    await sleepAsync(1.milliseconds)
    check:
      rdv.save(second.ns, PeerId.random(), second).isOk()
      first.ns & rdv.salt notin rdv.namespaces
      second.ns & rdv.salt in rdv.namespaces

  asyncTest "Peer can register after its expired entry reaches the limit":
    let
      rendezvousNode = createSwitch(RendezVousConfig.new(maxRegistrationsPerPeer = 1))
      peerNode = createSwitch(RendezVousConfig.new())
    startAndDeferStop(@[rendezvousNode, peerNode])
    await connect(peerNode, rendezvousNode)

    await peerNode.advertise("first")
    await peerNode.unsubscribe("first")
    checkUntilTimeout:
      rendezvousNode.registered[0].expiration < Moment.now()

    await peerNode.advertise("second")
    check:
      rendezvousNode.registered.len == 1
      rendezvousNode.countRegister(peerNode.switch.peerId) == 1
      "second" & rendezvousNode.salt in rendezvousNode.namespaces

  test "A config built with an object literal keeps the default namespace limit":
    check RendezVousConfig(minTTL: 60, maxTTL: 3600).namespaceLimit() ==
      MaximumNamespaces

  test "A config built with an object literal keeps the default registration limit":
    check RendezVousConfig(minTTL: 60, maxTTL: 3600).registrationLimit() ==
      MaximumRegistrations

  test "A config built with an object literal keeps the default per-peer limit":
    check RendezVousConfig(minTTL: 60, maxTTL: 3600).registrationLimitPerPeer() ==
      RegistrationLimitPerPeer

  asyncTest "Namespace with no live registration is deleted and frees a slot":
    let
      rendezvousNode = createSwitch(RendezVousConfig.new(maxNamespaces = 1))
      peerNode = createSwitch(RendezVousConfig.new())
    startAndDeferStop(@[rendezvousNode, peerNode])

    await connect(peerNode, rendezvousNode)

    await peerNode.advertise("foo0")
    check rendezvousNode.namespaces.len == 1

    for reg in rendezvousNode.registered.mitems:
      reg.expiration = rendezvousNode.expiredDT
    discard rendezvousNode.deletesRegister(100.milliseconds)

    check len(rendezvousNode.namespaces) == 0

    await peerNode.advertise("foo1")
    check:
      rendezvousNode.namespaces.len == 1
      rendezvousNode.registered.len == 1

  asyncTest "Namespace expired behind a live registration is deleted":
    let
      rendezvousNode = createSwitch(RendezVousConfig.new())
      peerNode = createSwitch(RendezVousConfig.new())
    startAndDeferStop(@[rendezvousNode, peerNode])

    await connect(peerNode, rendezvousNode)

    await peerNode.advertise("foo0")
    await peerNode.advertise("foo1")
    check rendezvousNode.namespaces.len == 2

    # Only the entry behind the live one expires
    rendezvousNode.registered[1].expiration = rendezvousNode.expiredDT
    discard rendezvousNode.deletesRegister(100.milliseconds)

    check:
      len(rendezvousNode.namespaces) == 1
      len(rendezvousNode.registered) == 1

  asyncTest "Registration count follows the registrations held for a peer":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(1)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connect(peerNodes[0], rendezvousNode)

    const namespace = "foo"
    let peerId = peerNodes[0].switch.peerId

    await peerNodes[0].advertise(namespace)
    await peerNodes[0].advertise(namespace)
    check:
      rendezvousNode.registered.len == 1
      rendezvousNode.countRegister(peerId) == 1

    # Unregistering expires the entries, it does not delete them
    await peerNodes[0].unsubscribe(namespace)
    checkUntilTimeout:
      rendezvousNode.registered.toSeq().allIt(it.registration.expiration < Moment.now())
    check rendezvousNode.countRegister(peerId) == 1

    let deletionLoop = rendezvousNode.deletesRegister(1.seconds)
    defer:
      await deletionLoop.cancelAndWait()

    check:
      rendezvousNode.registered.len == 0
      rendezvousNode.countRegister(peerId) == 0

  test "A refresh removes the superseded entry at once":
    const refreshes = 5 * RegistrationLimitPerPeer
    let
      rdv = RendezVous.new(rng())
      peerId = PeerId.random()
      anchor = Register(ns: "anchor", ttl: Opt.some(MaximumDuration.seconds.uint64))
      refresh = Register(ns: "refresh", ttl: Opt.some(MinimumDuration.seconds.uint64))

    rdv.save(anchor.ns, peerId, anchor).tryGet()
    for _ in 0 ..< refreshes:
      rdv.save(refresh.ns, peerId, refresh).tryGet()

    check:
      rdv.registered.toSeq().mapIt(it.id) == @[0.RegistrationId, refreshes]
      rdv.registered[refreshes].data.ns == refresh.ns
      rdv.countRegister(peerId) == 2
      rdv.namespaces[anchor.ns & rdv.salt] == @[0.RegistrationId]
      rdv.namespaces[refresh.ns & rdv.salt] == @[refreshes.RegistrationId]

  asyncTest "Peer can refresh an existing registration at the registration limit":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(1)
    startAndDeferStop(rendezvousNode & peerNodes)

    let
      peerRdv = peerNodes[0]
      peerId = peerRdv.switch.peerId
      signedPeerRecord = peerRdv.switch.peerInfo.signedPeerRecord.encode()
    await connect(peerRdv, rendezvousNode)

    for i in 0 ..< RegistrationLimitPerPeer:
      let namespace = &"namespace-{i}"
      rendezvousNode
        .save(
          namespace,
          peerId,
          Register(
            ns: namespace,
            signedPeerRecord: signedPeerRecord,
            ttl: Opt.some(MinimumDuration.seconds.uint64),
          ),
        )
        .tryGet()

    const refreshedNamespace = "namespace-0"
    let
      namespaceKey = refreshedNamespace & rendezvousNode.salt
      oldId = rendezvousNode.namespaces[namespaceKey][0]
      oldExpiration = rendezvousNode.registered[oldId].expiration

    await peerRdv.advertise(refreshedNamespace, Opt.some(5.hours))

    let refreshedId = rendezvousNode.namespaces[namespaceKey][0]
    check:
      rendezvousNode.countRegister(peerId) == RegistrationLimitPerPeer
      refreshedId != oldId
      rendezvousNode.registered[refreshedId].expiration > oldExpiration + 2.hours

    # A new namespace is still over the limit.
    await peerRdv.advertise("namespace-new")
    check:
      "namespace-new" & rendezvousNode.salt notin rendezvousNode.namespaces
      rendezvousNode.countRegister(peerId) == RegistrationLimitPerPeer

  test "Saving with update false replaces only a newer record":
    const newerSeqNo = 1'u64
    let
      rdv = RendezVous.new(rng())
      peerId = PeerId.random()
      first = Register(ns: "ns", ttl: Opt.some(MinimumDuration.seconds.uint64))
      second = Register(ns: "ns", ttl: Opt.some(MaximumDuration.seconds.uint64))

    rdv.save(first.ns, peerId, first).tryGet()
    let expiration = rdv.registered[0].expiration
    rdv.save(second.ns, peerId, second, update = false).tryGet()

    check:
      rdv.registered.len == 1
      rdv.countRegister(peerId) == 1
      rdv.registered[0].expiration == expiration
      rdv.registered[0].data.ttl == first.ttl

    checkpoint "a newer record replaces the entry"
    rdv.save(second.ns, peerId, second, update = false, seqNo = newerSeqNo).tryGet()

    check:
      rdv.registered.toSeq().mapIt(it.id) == @[1.RegistrationId]
      rdv.countRegister(peerId) == 1
      rdv.registered[1].seqNo == newerSeqNo
      rdv.registered[1].data.ttl == second.ttl

  test "Re-registering after expiry adds a new id with the new TTL":
    let
      rdv = RendezVous.new(rng())
      peerId = PeerId.random()
      first = Register(ns: "ns", ttl: Opt.some(MinimumDuration.seconds.uint64))
      second = Register(ns: "ns", ttl: Opt.some(MaximumDuration.seconds.uint64))

    rdv.save(first.ns, peerId, first).tryGet()
    rdv.registered[0].expiration = rdv.expiredDT
    rdv.save(second.ns, peerId, second).tryGet()

    check:
      rdv.registered.toSeq().mapIt(it.id) == @[1.RegistrationId]
      rdv.countRegister(peerId) == 1
      rdv.namespaces[second.ns & rdv.salt] == @[1.RegistrationId]
      rdv.registered[1].data.ttl == second.ttl
      rdv.registered[1].expiration > Moment.now()

  asyncTest "Peer can register to and unsubscribe multiple namespaces":
    let (rendezvousNode, peerNodes) = setupRendezvousNodeWithPeerNodes(3)
    startAndDeferStop(rendezvousNode & peerNodes)

    await connectHub(rendezvousNode, peerNodes)

    let
      joiner = peerNodes[0]
      requester1 = peerNodes[1]
      requester2 = peerNodes[2]

    const namespaces = (0 ..< 5).mapIt(&"foo{it}")

    # Join all the namespaces
    for ns in namespaces:
      await joiner.advertise(ns)

    # Assert all the namespaces return Peer
    for ns in namespaces:
      check (
        await rendezvous.request(
          requester1, Opt.some(ns), Opt.none(int), Opt.none(seq[PeerId])
        )
      ).len == 1

    # Assert request without namespace returns only one Peer
    check (
      await rendezvous.request(
        requester1, Opt.none(string), Opt.none(int), Opt.none(seq[PeerId])
      )
    ).len == 1

    # Unsubscribe subset of namespaces
    const unsubscribedNamespaces = namespaces[0 ..< 3]
    const subscribedNamespaces = namespaces[3 ..< 5]
    check:
      unsubscribedNamespaces.len == 3
      subscribedNamespaces.len == 2

    for ns in unsubscribedNamespaces:
      await joiner.unsubscribe(ns)

    # Change the requester to avoid wrong results due to request cookie and no new peers
    # Assert unsubscribed namespaces don't return Peer
    for ns in unsubscribedNamespaces:
      check (
        await rendezvous.request(
          requester2, Opt.some(ns), Opt.none(int), Opt.none(seq[PeerId])
        )
      ).len == 0

    # Assert still subscribed namespaces return Peer
    for ns in subscribedNamespaces:
      check (
        await rendezvous.request(
          requester2, Opt.some(ns), Opt.none(int), Opt.none(seq[PeerId])
        )
      ).len == 1

    # Assert request without namespace still returns only one Peer
    check (
      await rendezvous.request(
        requester2, Opt.none(string), Opt.none(int), Opt.none(seq[PeerId])
      )
    ).len == 1

  asyncTest "Custom Peer Record Local Request":
    let rdv = CustomRendezVous.new()
    let switch = createSwitch()
    rdv.switch = switch
    defer:
      await rdv.switch.stop()
    await rdv.switch.start()

    const namespace = ""
    check rendezvous.requestLocally[CustomPeerRecord](rdv, namespace).len == 0

  asyncTest "Custom Peer Record Request returns registered peers from remote":
    let rendezvousNode = CustomRendezVous.new()
    let switch1 = createSwitch()
    rendezvousNode.setup(switch1)
    rendezvousNode.switch.mount(rendezvousNode)

    let peerNode = CustomRendezVous.new()
    let switch2 = createSwitch()
    peerNode.setup(switch2)
    peerNode.switch.mount(peerNode)

    defer:
      await rendezvousNode.switch.stop()
      await peerNode.switch.stop()
    await rendezvousNode.switch.start()
    await peerNode.switch.start()

    await peerNode.switch.connect(rendezvousNode.switch)

    const namespace = "foo"
    let custRecord = CustomPeerRecord.init(peerNode.switch.peerId, 1)
    await peerNode.advertise(namespace, custRecord)
    let peerRecords = await rendezvous.request[CustomPeerRecord](
      peerNode, Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
    )
    check:
      peerRecords.len == 1
      peerRecords[0] == custRecord

  asyncTest "Request caches only the newest record of a peer seen at several rendezvous points":
    const
      namespace = "foo"
      staleSeqNo = 1'u64
      newestSeqNo = 2'u64
    let
      rendezvousPoints = @[CustomRendezVous.new(), CustomRendezVous.new()]
      advertiser = CustomRendezVous.new()
      requester = CustomRendezVous.new()
      nodes = rendezvousPoints & @[advertiser, requester]
    for node in nodes:
      node.setup(createSwitch())
      node.switch.mount(node)
    startAndDeferStop(nodes)

    for point in rendezvousPoints:
      await advertiser.switch.connect(point.switch)
      await requester.switch.connect(point.switch)

    let
      staleRecord = CustomPeerRecord.init(advertiser.switch.peerId, staleSeqNo)
      newestRecord = CustomPeerRecord.init(advertiser.switch.peerId, newestSeqNo)
      signedStale = SignedPayload[CustomPeerRecord]
        .init(advertiser.switch.localPeerInfo.privateKey, staleRecord)
        .tryGet()
      signedNewest = SignedPayload[CustomPeerRecord]
        .init(advertiser.switch.localPeerInfo.privateKey, newestRecord)
        .tryGet()
    await advertiser.advertise(
      namespace,
      advertiser.config.minDuration,
      @[rendezvousPoints[0].switch.peerId],
      signedStale.encode(),
    )
    await advertiser.advertise(
      namespace,
      advertiser.config.minDuration,
      @[rendezvousPoints[1].switch.peerId],
      signedNewest.encode(),
    )
    check:
      rendezvousPoints[0].countRegister(advertiser.switch.peerInfo.peerId) == 1
      rendezvousPoints[1].countRegister(advertiser.switch.peerInfo.peerId) == 1

    # A stale cache entry from an earlier request must give way to a newer record.
    check (
      await rendezvous.request[CustomPeerRecord](
        requester,
        Opt.some(namespace),
        Opt.none(int),
        Opt.some(@[rendezvousPoints[0].switch.peerId]),
      )
    ) == @[staleRecord]
    check rendezvous.requestLocally[CustomPeerRecord](requester, namespace) ==
      @[staleRecord]

    check (
      await rendezvous.request[CustomPeerRecord](
        requester, Opt.some(namespace), Opt.none(int), Opt.none(seq[PeerId])
      )
    ) == @[newestRecord]
    check rendezvous.requestLocally[CustomPeerRecord](requester, namespace) ==
      @[newestRecord]
