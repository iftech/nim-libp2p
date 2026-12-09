# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/sequtils
import chronos
import ./woof_node
import ../../../tools/[unittest, crypto]

const
  topic = @[byte 0, 255, 1]
  slot = 7'u64
  aggregator = 3'u64

proc randomProof(length: int): seq[byte] =
  rng().generateBytes(length)

proc randomRoot(): Root =
  rng().generate(Root)

type Fixture = object ## An aggregate as its aggregator holds it.
  id: AggregateId
  proof: seq[byte]
  chunks: ProofChunks
  tree: ChunkTree
  header: seq[byte]

proc fixture(length = 5000, slot = slot, aggregator = aggregator): Fixture =
  let proof = randomProof(length)
  let chunks = proofChunks(proof).get()
  let tree = chunkTree(chunks)
  Fixture(
    id: AggregateId(slot: slot, aggregatorIndex: aggregator, headerRoot: randomRoot()),
    proof: proof,
    chunks: chunks,
    tree: tree,
    header: testHeader(tree.root()),
  )

proc piece(f: Fixture, index: int, withHeader: bool): AggregatePiece =
  AggregatePiece(
    signedHeader:
      if withHeader:
        Opt.some(f.header)
      else:
        Opt.none(seq[byte]),
    chunk: ProofChunk(
      index: uint8(index), chunk: f.chunks[index], inclusionProof: f.tree.branch(index)
    ),
  )

proc message(
    id: AggregateId,
    piece = Opt.none(AggregatePiece),
    metadata = Opt.none(ProofChunkMetadata),
): ObjectPieces =
  ## A raw WOOF message as a plain Waggle node sends it.
  var msg = ObjectPieces(objectId: id.encode())
  if piece.isSome:
    msg.pieces = Opt.some(piece.get().encode())
  if metadata.isSome:
    msg.piecesMetadata = Opt.some(metadata.get().encode())
  msg

proc metadata(have, request: ChunkSet): Opt[ProofChunkMetadata] =
  Opt.some(ProofChunkMetadata(have: have, request: request))

proc decodePiece(msg: ObjectPieces): Opt[AggregatePiece] =
  if msg.pieces.isNone:
    return Opt.none(AggregatePiece)
  Opt.some(AggregatePiece.decode(msg.pieces.get()).get())

proc headersReceived(node: WoofNode): int =
  node.received.countIt(
    it.message.pieces.isSome and decodePiece(it.message).get().signedHeader.isSome
  )

suite "WOOF chunking and commitment":
  test "chunks are contiguous slices without padding":
    let proof = randomProof(1000)
    let chunks = proofChunks(proof).get()
    # ceil(1000 / 64) = 16 bytes per chunk; 62 full chunks cover 992 bytes
    check:
      chunkLength(proof.len) == 16
      chunks[0] == proof[0 ..< 16]
      chunks[61] == proof[976 ..< 992]
      chunks[62] == proof[992 ..< 1000]
      chunks[63].len == 0
      chunks.foldl(a & b, newSeq[byte]()) == proof

  test "an empty proof and a maximal proof chunk":
    check proofChunks(@[]).get().allIt(it.len == 0)
    let full = proofChunks(newSeq[byte](MaxStarkProofSize)).get()
    check full.allIt(it.len == MaxProofChunkSize)
    check proofChunks(newSeq[byte](MaxStarkProofSize + 1)).isErr

  test "every chunk verifies against the root and nothing else does":
    let proof = randomProof(3000)
    let chunks = proofChunks(proof).get()
    let tree = chunkTree(chunks)
    check proofChunksRoot(proof).get() == tree.root()
    for index in 0 ..< TotalProofChunks:
      check verifyChunk(chunks[index], tree.branch(index), index, tree.root())
    # a tampered chunk, a wrong index, and a wrong root all fail
    var tampered = chunks[5]
    tampered[0] = tampered[0] xor 1
    check:
      not verifyChunk(tampered, tree.branch(5), 5, tree.root())
      not verifyChunk(chunks[5], tree.branch(5), 6, tree.root())
      not verifyChunk(chunks[5], tree.branch(5), 5, randomRoot())
    # the branch reads six index bits, which is why WOOF bounds the index
    check verifyChunk(chunks[5], tree.branch(5), 5 + TotalProofChunks, tree.root())

suite "WOOF messages":
  test "chunk sets are 64-bit SSZ bitvectors":
    var s = chunkSet([0, 9, 63])
    check:
      0 in s and 9 in s and 63 in s and 1 notin s and 64 notin s
      s.card == 3
      toSeq(s.items) == @[0, 9, 63]
      # bit 0 and bit 9 in the first two bytes, bit 63 in the eighth
      ProofChunkMetadata(have: s, request: EmptyChunks).encode() ==
        @[byte 0b1, 0b10, 0, 0, 0, 0, 0, 0b10000000, 0, 0, 0, 0, 0, 0, 0, 0]
      $s == "{0, 9, 63}"
    s.excl(9)
    check:
      s == chunkSet([0, 63])
      s <= AllChunks and not (AllChunks <= s)
      (AllChunks - s).card == 62
      (s + chunkSet([1])) * chunkSet([1, 63]) == chunkSet([1, 63])
      EmptyChunks.isEmpty and not s.isEmpty

  test "containers round-trip and have the specified sizes":
    let id = AggregateId(slot: 1, aggregatorIndex: 2, headerRoot: randomRoot())
    check:
      id.encode().len == AggregateIdSize
      AggregateId.decode(id.encode()).get() == id
      AggregateId.decode(id.encode()[0 ..^ 2]).isErr
    let metadata = ProofChunkMetadata(have: chunkSet([1]), request: chunkSet([2]))
    check:
      metadata.encode().len == ProofChunkMetadataSize
      ProofChunkMetadata.decode(metadata.encode()).get() == metadata
      ProofChunkMetadata.decode(metadata.encode() & @[byte 0]).isErr
    let f = fixture()
    for withHeader in [false, true]:
      let piece = f.piece(3, withHeader)
      let encoded = piece.encode()
      check:
        encoded.len == piece.encodedSize()
        AggregatePiece.decode(encoded).get() == piece
    # the largest valid piece is exactly max_piece_length
    let largest = AggregatePiece(
      signedHeader: Opt.some(newSeq[byte](MaxSignedAggregateHeaderSize)),
      chunk: ProofChunk(chunk: newSeq[byte](MaxProofChunkSize)),
    )
    check:
      largest.encode().len == MaxPieceLength
      AggregatePiece.decode(largest.encode()).isOk
      MaxWoofMessageSize == 28211

  test "malformed pieces are rejected":
    let f = fixture()
    let encoded = f.piece(3, true).encode()
    var badHeaderOffset = encoded
    badHeaderOffset[0] = 9
    var badChunkOffset = encoded
    badChunkOffset[4] = 0
    var badListOffset = encoded
    badListOffset[8] = 5
    var oversizedChunk = f.piece(3, false)
    oversizedChunk.chunk.chunk = newSeq[byte](MaxProofChunkSize + 1)
    var oversizedHeader = f.piece(3, false)
    oversizedHeader.signedHeader =
      Opt.some(newSeq[byte](MaxSignedAggregateHeaderSize + 1))
    check:
      AggregatePiece.decode(encoded[0 ..< 7]).isErr
      AggregatePiece.decode(badHeaderOffset).isErr
      AggregatePiece.decode(badChunkOffset).isErr
      AggregatePiece.decode(badListOffset).isErr
      AggregatePiece.decode(oversizedChunk.encode()).isErr
      AggregatePiece.decode(oversizedHeader.encode()).isErr
      # an empty header in a one-element list
      AggregatePiece.decode(
        encoded[0 ..< 8] & @[byte 12, 0, 0, 0, 4, 0, 0, 0] &
          f.piece(3, false).encode()[8 ..^ 1]
      ).isErr
      ProofChunk.decode(f.piece(3, false).encode()[8 ..< 100]).isErr

suite "WOOF dissemination":
  teardown:
    checkTrackers()

  asyncTest "an aggregator pushes every chunk and the subscriber completes the proof":
    let nodes = setupWoofNodes(2)
    let (a, b) = (nodes[0], nodes[1])
    await startAll(nodes)
    defer:
      await stopAll(nodes)
    for node in nodes:
      check node.woof.subscribe(topic).get().added
    await connect(a, b)
    await a.waitForSubscribers()
    await b.waitForSubscribers()

    let f = fixture()
    check a.woof.publish(topic, f.id, f.header, f.proof).get() == TotalProofChunks
    let completed = await b.waitForEvent(WoofEventKind.Completed)
    check:
      completed.id == f.id
      completed.proof == f.proof
      b.woof.held(topic, f.id) == AllChunks
      # the header travelled with the first chunk only
      b.headersReceived() == 1
    # a told b it holds every chunk, so b never announces its own back
    await sleepAsync(DefaultAnnounceInterval * 3)
    check not a.received.anyIt(
      it.message.piecesMetadata.isSome and
        ProofChunkMetadata.decode(it.message.piecesMetadata.get()).get().have ==
        AllChunks
    )
    check:
      a.woof.publish(topic, f.id, f.header, f.proof).isErr
      b.events.len == 0

  asyncTest "a node two hops away pulls the proof through announcements":
    let nodes = setupWoofNodes(3)
    let (a, b, c) = (nodes[0], nodes[1], nodes[2])
    await startAll(nodes)
    defer:
      await stopAll(nodes)
    for node in nodes:
      check node.woof.subscribe(topic).get().added
    await connect(a, b)
    await connect(b, c)
    await a.waitForSubscribers()
    await b.waitForSubscribers(2)
    await c.waitForSubscribers()

    let f = fixture(20000)
    check a.woof.publish(topic, f.id, f.header, f.proof).get() == TotalProofChunks
    let fromPush = await b.waitForEvent(WoofEventKind.Completed)
    let fromPull = await c.waitForEvent(WoofEventKind.Completed)
    check:
      fromPush.proof == f.proof
      fromPull.proof == f.proof
      # with PUSH_PHASE zero, b only served requests; each chunk arrived once
      c.received.countIt(it.message.pieces.isSome) == TotalProofChunks
      c.headersReceived() == 1
    for node in nodes:
      check node.events.len == 0

  asyncTest "pushes spread over peers and the rest is pulled":
    let nodes = setupWoofNodes(4)
    let a = nodes[0]
    let others = nodes[1 ..^ 1]
    await startAll(nodes)
    defer:
      await stopAll(nodes)
    for node in nodes:
      check node.woof.subscribe(topic).get().added
    for node in others:
      await connect(a, node)
    await a.waitForSubscribers(others.len)
    for node in others:
      await node.waitForSubscribers()

    let f = fixture(10000)
    check a.woof.publish(topic, f.id, f.header, f.proof).get() ==
      TotalProofChunks * DefaultPushPeers
    for node in others:
      let completed = await node.waitForEvent(WoofEventKind.Completed)
      check:
        completed.proof == f.proof
        node.headersReceived() == 1

  asyncTest "a late subscriber is told about held aggregates and served on request":
    let n = setupWoofNode()
    let r = setupWaggleNode()
    await n.start()
    await r.switch.start()
    defer:
      await n.stop()
      await r.switch.stop()
    check n.woof.subscribe(topic).get().added
    let f = fixture()
    # nobody is subscribed yet, so nothing is pushed
    check n.woof.publish(topic, f.id, f.header, f.proof).get() == 0

    discard r.waggle.subscribe(topic).get()
    await connect(r, n)
    await r.waitForSubscribers()
    await n.waitForSubscribers()
    let announced = await r.nextReceived()
    check:
      announced.objectId == f.id.encode()
      announced.pieces.isNone
      ProofChunkMetadata.decode(announced.piecesMetadata.get()).get() ==
        ProofChunkMetadata(have: AllChunks, request: EmptyChunks)

    # the first requested chunk brings the header, the next one does not
    check (
      await r.waggle.send(
        n.switch.peerInfo.peerId,
        topic,
        message(f.id, metadata = metadata(EmptyChunks, chunkSet([5]))),
      )
    ).get()
    let first = decodePiece(await r.nextReceived()).get()
    check:
      first.signedHeader == Opt.some(f.header)
      first.chunk.index == 5
      first.chunk.chunk == f.chunks[5]
      first.chunk.inclusionProof == f.tree.branch(5)
    check (
      await r.waggle.send(
        n.switch.peerInfo.peerId,
        topic,
        message(f.id, metadata = metadata(chunkSet([5]), chunkSet([6]))),
      )
    ).get()
    let second = decodePiece(await r.nextReceived()).get()
    check:
      second.signedHeader.isNone
      second.chunk.index == 6
    # a chunk is never sent twice to the same peer
    check (
      await r.waggle.send(
        n.switch.peerInfo.peerId,
        topic,
        message(f.id, metadata = metadata(chunkSet([5]), chunkSet([6, 7]))),
      )
    ).get()
    let third = decodePiece(await r.nextReceived()).get()
    check third.chunk.index == 7
    check n.events.len == 0

  asyncTest "requests time out and move to a peer that serves them":
    let n = setupWoofNode(
      WoofConfig(requestTimeout: 200.milliseconds, requestTimeoutPerByte: ZeroDuration)
    )
    let silent = setupWaggleNode()
    let server = setupWaggleNode()
    await n.start()
    await silent.switch.start()
    await server.switch.start()
    defer:
      await n.stop()
      await silent.switch.stop()
      await server.switch.stop()
    let f = fixture(2000)
    let target = n.switch.peerInfo.peerId
    var served = 0
    # the server answers every request with the chunk, the header once
    proc serveRequests() {.async.} =
      var headerSent = false
      while true:
        let msg = await server.nextReceived()
        if msg.piecesMetadata.isNone:
          continue
        let request = ProofChunkMetadata.decode(msg.piecesMetadata.get()).get().request
        for index in request:
          let piece = Opt.some(f.piece(index, not headerSent))
          headerSent = true
          check (await server.waggle.send(target, topic, message(f.id, piece))).get()
          inc served

    let serving = serveRequests()
    defer:
      await serving.cancelAndWait()
    check n.woof.subscribe(topic).get().added
    for raw in [silent, server]:
      discard raw.waggle.subscribe(topic).get()
      await connect(raw, n)
      await raw.waitForSubscribers()
    await n.waitForSubscribers(2)

    for raw in [silent, server]:
      check (
        await raw.waggle.send(
          target, topic, message(f.id, metadata = metadata(AllChunks, EmptyChunks))
        )
      ).get()
    let completed = await n.waitForEvent(WoofEventKind.Completed)
    check:
      completed.proof == f.proof
      served == TotalProofChunks
      n.events.len == 0
    # the silent peer was asked for a chunk it never served
    var requestsToSilent = 0
    while not silent.events.empty():
      let event = await silent.events.popFirst()
      if event.kind == WaggleEventKind.Received and event.message.piecesMetadata.isSome:
        let request =
          ProofChunkMetadata.decode(event.message.piecesMetadata.get()).get().request
        if not request.isEmpty:
          inc requestsToSilent
    check requestsToSilent >= 1

  asyncTest "a request timer set before completion does not outlive it":
    # REQUEST_DELAY outlasts the pushes that complete the aggregate
    let nodes = setupWoofNodes(2, WoofConfig(requestDelay: 200.milliseconds))
    let (a, b) = (nodes[0], nodes[1])
    await startAll(nodes)
    defer:
      await stopAll(nodes)
    for node in nodes:
      check node.woof.subscribe(topic).get().added
    await connect(a, b)
    await a.waitForSubscribers()
    await b.waitForSubscribers()
    let f = fixture()
    discard a.woof.publish(topic, f.id, f.header, f.proof).get()
    discard await b.waitForEvent(WoofEventKind.Completed)
    # a timer loop spinning on the stale deadline never yields, so this hangs
    await sleepAsync(300.milliseconds)
    check b.events.len == 0

  asyncTest "a peer that holds every chunk is not told about new chunks":
    let n = setupWoofNode()
    let full = setupWaggleNode()
    let source = setupWaggleNode()
    let empty = setupWaggleNode()
    let raws = @[full, source, empty]
    await n.start()
    for raw in raws:
      await raw.switch.start()
    defer:
      await n.stop()
      for raw in raws:
        await raw.switch.stop()
    check n.woof.subscribe(topic).get().added
    for raw in raws:
      discard raw.waggle.subscribe(topic).get()
      await connect(raw, n)
      await raw.waitForSubscribers()
    await n.waitForSubscribers(raws.len)
    let target = n.switch.peerInfo.peerId
    let f = fixture()

    proc nextMetadata(raw: WaggleNode): Future[ProofChunkMetadata] {.async.} =
      while true:
        let msg = await raw.nextReceived()
        if msg.piecesMetadata.isSome:
          return ProofChunkMetadata.decode(msg.piecesMetadata.get()).get()

    # requests still reach a peer that holds every chunk; this one never serves
    check (
      await full.waggle.send(
        target, topic, message(f.id, metadata = metadata(AllChunks, EmptyChunks))
      )
    ).get()
    let request = await full.nextMetadata()
    check:
      request.have.isEmpty
      request.request.card == 1

    let index = if 7 in request.request: 8 else: 7
    check (
      await source.waggle.send(
        target, topic, message(f.id, Opt.some(f.piece(index, true)))
      )
    ).get()
    # a peer holding the same chunks as us still hears of them, so it does not
    # push them back, and so does a peer holding none
    for raw in [source, empty]:
      check (await raw.nextMetadata()).have == chunkSet([index])
    await sleepAsync(DefaultAnnounceInterval * 3)
    while not full.events.empty():
      let event = await full.events.popFirst()
      check not (
        event.kind == WaggleEventKind.Received and event.message.piecesMetadata.isSome
      )
    check n.events.len == 0

suite "WOOF validation":
  var
    n: WoofNode
    r: WaggleNode
    target: PeerId

  proc send(msg: ObjectPieces) {.async.} =
    check (await r.waggle.send(target, topic, msg)).get()

  proc rejected(reason: string) {.async.} =
    let event = await n.waitForEvent(WoofEventKind.Rejected)
    check:
      event.reason == reason
      event.peerId == r.switch.peerInfo.peerId

  asyncSetup:
    n = setupWoofNode()
    r = setupWaggleNode()
    target = n.switch.peerInfo.peerId
    await n.start()
    await r.switch.start()
    check n.woof.subscribe(topic).get().added
    discard r.waggle.subscribe(topic).get()
    await connect(r, n)
    await r.waitForSubscribers()
    await n.waitForSubscribers()

  asyncTeardown:
    await n.stop()
    await r.switch.stop()
    checkTrackers()

  asyncTest "malformed messages are rejected":
    let f = fixture()
    let announcement = metadata(chunkSet([0]), EmptyChunks).get().encode()
    # Waggle delivers a message that carries metadata or pieces
    await send(
      ObjectPieces(
        objectId: f.id.encode()[0 ..^ 2], piecesMetadata: Opt.some(announcement)
      )
    )
    await rejected("AggregateID must be 48 bytes")
    await send(
      ObjectPieces(objectId: f.id.encode(), piecesMetadata: Opt.some(@[byte 1]))
    )
    await rejected("ProofChunkMetadata must be 16 bytes")
    await send(ObjectPieces(objectId: f.id.encode(), pieces: Opt.some(@[byte 1, 2, 3])))
    await rejected("AggregatePiece is truncated")
    await send(
      ObjectPieces(
        objectId: f.id.encode(), pieces: Opt.some(newSeq[byte](MaxPieceLength + 1))
      )
    )
    await rejected("piece exceeds its maximum length")
    check not n.woof.isTracked(topic, f.id)

  asyncTest "chunks need a valid header, a bounded index and a valid branch, once per peer":
    let f = fixture()
    # a chunk without a header is ignored while none is held
    await send(message(f.id, Opt.some(f.piece(0, false))))
    # an invalid header rejects the sender
    var badHeader = f.piece(0, true)
    badHeader.signedHeader = Opt.some(@[byte 1, 2, 3])
    await send(message(f.id, Opt.some(badHeader)))
    await rejected("header is too short")
    check:
      not n.woof.isTracked(topic, f.id) or n.woof.held(topic, f.id).isEmpty
    # a header is kept only with a valid chunk
    var badBranch = f.piece(1, true)
    badBranch.chunk.inclusionProof[0][0] = badBranch.chunk.inclusionProof[0][0] xor 1
    await send(message(f.id, Opt.some(badBranch)))
    await rejected("invalid chunk inclusion proof")
    check n.woof.held(topic, f.id).isEmpty
    var badIndex = f.piece(2, true)
    badIndex.chunk.index = uint8(TotalProofChunks)
    await send(message(f.id, Opt.some(badIndex)))
    await rejected("chunk index out of range")
    # a valid first chunk, then the same chunk again from the same peer
    await send(message(f.id, Opt.some(f.piece(2, true))))
    checkUntilTimeout:
      n.woof.held(topic, f.id) == chunkSet([2])
    await send(message(f.id, Opt.some(f.piece(2, false))))
    await rejected("chunk already received from the peer")
    # with the header held, later chunks verify without one
    await send(message(f.id, Opt.some(f.piece(3, false))))
    checkUntilTimeout:
      n.woof.held(topic, f.id) == chunkSet([2, 3])
    check n.events.len == 0

  asyncTest "announcements must not withdraw chunks or request held ones":
    let f = fixture()
    await send(message(f.id, metadata = metadata(chunkSet([0, 1]), EmptyChunks)))
    await send(message(f.id, metadata = metadata(chunkSet([0]), EmptyChunks)))
    await rejected("announced chunks were withdrawn")
    await send(message(f.id, metadata = metadata(chunkSet([0, 1]), chunkSet([1, 2]))))
    await rejected("requested chunks the peer holds")
    # the valid chunk of a message rejected for its metadata is still used
    await send(
      message(
        f.id, Opt.some(f.piece(4, true)), metadata(chunkSet([0, 1, 4]), chunkSet([4]))
      )
    )
    await rejected("requested chunks the peer holds")
    check n.woof.held(topic, f.id) == chunkSet([4])

  asyncTest "one header per aggregator and slot, and one aggregate ID per sender":
    let first = fixture()
    var second = fixture()
    second.id.slot = first.id.slot
    second.id.aggregatorIndex = first.id.aggregatorIndex
    await send(message(first.id, Opt.some(first.piece(0, true))))
    checkUntilTimeout:
      n.woof.held(topic, first.id) == chunkSet([0])
    # the same sender names another aggregate of the aggregator
    await send(message(second.id, metadata = metadata(AllChunks, EmptyChunks)))
    await rejected("another aggregate of the aggregator was received from the peer")
    # another sender does the same: ignored, as a header is held
    let other = setupWaggleNode()
    await other.switch.start()
    defer:
      await other.switch.stop()
    discard other.waggle.subscribe(topic).get()
    await connect(other, n)
    await other.waitForSubscribers()
    await n.waitForSubscribers()
    check (
      await other.waggle.send(
        target, topic, message(second.id, Opt.some(second.piece(0, true)))
      )
    ).get()
    # a later valid chunk from the other sender shows the earlier one was processed
    check (
      await other.waggle.send(
        target, topic, message(first.id, Opt.some(first.piece(1, true)))
      )
    ).get()
    checkUntilTimeout:
      n.woof.held(topic, first.id) == chunkSet([0, 1])
    check:
      not n.woof.isTracked(topic, second.id)
      n.events.len == 0

  asyncTest "a peer told about one aggregate of an aggregator hears of no other":
    let announced = fixture()
    var held = fixture()
    held.id.slot = announced.id.slot
    held.id.aggregatorIndex = announced.id.aggregatorIndex
    # r announces an aggregate it never serves, so n requests a chunk from r
    await send(message(announced.id, metadata = metadata(AllChunks, EmptyChunks)))
    let request = await r.nextReceived()
    check:
      request.objectId == announced.id.encode()
      not ProofChunkMetadata.decode(request.piecesMetadata.get()).get().request.isEmpty
    # another peer brings a valid header of a different aggregate of the aggregator
    let other = setupWaggleNode()
    await other.switch.start()
    defer:
      await other.switch.stop()
    discard other.waggle.subscribe(topic).get()
    await connect(other, n)
    await other.waitForSubscribers()
    await n.waitForSubscribers()
    check (
      await other.waggle.send(
        target, topic, message(held.id, Opt.some(held.piece(0, true)))
      )
    ).get()
    # n announces the held chunk to other, but names nothing new to r
    let toOther = await other.nextReceived()
    check:
      toOther.objectId == held.id.encode()
      ProofChunkMetadata.decode(toOther.piecesMetadata.get()).get().have == chunkSet(
        [0]
      )
      not n.woof.isTracked(topic, announced.id)
    await sleepAsync(100.milliseconds)
    check:
      r.events.empty()
      n.events.len == 0

  asyncTest "pruning forgets aggregates below a slot and an ID validator can ignore or reject":
    let old = fixture(slot = 5)
    let recent = fixture(slot = 9)
    await send(message(old.id, Opt.some(old.piece(0, true))))
    await send(message(recent.id, Opt.some(recent.piece(0, true))))
    checkUntilTimeout:
      n.woof.held(topic, recent.id) == chunkSet([0])
    check:
      n.woof.trackedAggregates(topic) == 2
      n.woof.prune(topic, 9) == 1
      not n.woof.isTracked(topic, old.id)
      n.woof.isTracked(topic, recent.id)
    # after pruning, the sender may announce the old slot's aggregator again
    var replaced = fixture(slot = 5)
    await send(message(replaced.id, Opt.some(replaced.piece(0, true))))
    checkUntilTimeout:
      n.woof.held(topic, replaced.id) == chunkSet([0])
    check n.events.len == 0

  asyncTest "a rejecting ID validator penalizes the sender and an ignoring one is silent":
    await n.stop()
    await r.switch.stop()
    proc verdict(
        topicId: TopicId, id: AggregateId
    ): WoofVerdict {.gcsafe, raises: [].} =
      if id.slot == 1:
        WoofVerdict.Reject
      elif id.slot == 2:
        WoofVerdict.Ignore
      else:
        WoofVerdict.Accept

    n = setupWoofNode(validateId = verdict)
    r = setupWaggleNode()
    target = n.switch.peerInfo.peerId
    await n.start()
    await r.switch.start()
    check n.woof.subscribe(topic).get().added
    discard r.waggle.subscribe(topic).get()
    await connect(r, n)
    await r.waitForSubscribers()
    await n.waitForSubscribers()
    let rejectedId = fixture(slot = 1)
    let ignoredId = fixture(slot = 2)
    let accepted = fixture(slot = 3)
    await send(message(rejectedId.id, Opt.some(rejectedId.piece(0, true))))
    await rejected("aggregate ID failed validation")
    await send(message(ignoredId.id, Opt.some(ignoredId.piece(0, true))))
    await send(message(accepted.id, Opt.some(accepted.piece(0, true))))
    checkUntilTimeout:
      n.woof.held(topic, accepted.id) == chunkSet([0])
    check:
      not n.woof.isTracked(topic, rejectedId.id)
      not n.woof.isTracked(topic, ignoredId.id)
      n.events.len == 0
