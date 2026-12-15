# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/sequtils
import chronos
import ./waggle_node
import ../../../../libp2p/[switch, protocols/waggle/woof]
import ../../../tools/[crypto, switch_builder]

export waggle_node, woof, switch

type WoofNode* = ref object ## A switch with Waggle and WOOF mounted on it.
  switch*: Switch
  waggle*: Waggle
  woof*: Woof
  events*: AsyncQueue[WoofEvent] # every WOOF event, in order
  received*: seq[WaggleEvent] # every Waggle `Received` event, in order
  subscriptions*: AsyncQueue[WaggleEvent] # every Waggle `Subscribed` event

proc plainCodec*(): WoofCodec =
  ## Pieces travel uncompressed; the tests exercise the bounds, not Snappy.
  WoofCodec(
    compress: proc(data: seq[byte]): seq[byte] {.gcsafe, raises: [].} =
      data,
    decompress: proc(
        data: seq[byte], maxLength: int
    ): Result[seq[byte], string] {.gcsafe, raises: [].} =
      if data.len > maxLength:
        err("piece exceeds its maximum length")
      else:
        ok(data),
  )

proc testHeader*(root: Root, filler = 100): seq[byte] =
  ## A stand-in signed header: the committed root followed by opaque bytes.
  var header = @root
  header.add(newSeq[byte](filler))
  header

proc acceptEveryId*(
    topicId: TopicId, id: AggregateId
): WoofVerdict {.gcsafe, raises: [].} =
  WoofVerdict.Accept

proc rootFromHeader*(
    topicId: TopicId, id: AggregateId, signedHeader: seq[byte]
): Result[Root, string] {.gcsafe, raises: [].} =
  ## Reads the root a `testHeader` carries; shorter headers are invalid.
  if signedHeader.len < sizeof(Root):
    return err("header is too short")
  var root: Root
  copyMem(addr root[0], unsafeAddr signedHeader[0], sizeof(Root))
  ok(root)

proc setupWoofNode*(
    config = WoofConfig(),
    waggleConfig = WaggleConfig(),
    validateId: IdValidator = acceptEveryId,
    validateHeader: HeaderValidator = rootFromHeader,
): WoofNode =
  let node = WoofNode(
    events: newAsyncQueue[WoofEvent](), subscriptions: newAsyncQueue[WaggleEvent]()
  )
  proc onWaggleEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
    if event.kind == WaggleEventKind.Received:
      node.received.add(event)
    elif event.kind == WaggleEventKind.Subscribed:
      try:
        node.subscriptions.addLastNoWait(event)
      except AsyncQueueFullError:
        raiseAssert "an unbounded queue is never full"
    node.woof.handleEvent(event)

  proc onWoofEvent(event: WoofEvent) {.gcsafe, raises: [].} =
    try:
      node.events.addLastNoWait(event)
    except AsyncQueueFullError:
      raiseAssert "an unbounded queue is never full"

  node.switch = makeStandardSwitch()
  node.waggle = Waggle.new(
    config = waggleConfig, onEvent = onWaggleEvent, rng = rng(), switch = node.switch
  )
  node.switch.mount(node.waggle)
  node.woof = Woof.new(
    node.waggle,
    plainCodec(),
    validateId,
    validateHeader,
    onEvent = onWoofEvent,
    config = config,
    rng = rng(),
  )
  node

proc setupWoofNodes*(count: int, config = WoofConfig()): seq[WoofNode] =
  var nodes: seq[WoofNode]
  for _ in 0 ..< count:
    nodes.add(setupWoofNode(config))
  nodes

proc start*(node: WoofNode) {.async.} =
  await node.switch.start()
  await node.woof.start()

proc stop*(node: WoofNode) {.async.} =
  await node.woof.stop()
  await node.switch.stop()

proc startAll*(nodes: seq[WoofNode]) {.async.} =
  for node in nodes:
    await node.start()

proc stopAll*(nodes: seq[WoofNode]) {.async.} =
  for node in nodes:
    await node.stop()

proc waitForEvent*(node: WoofNode, kind: WoofEventKind): Future[WoofEvent] {.async.} =
  ## Awaits `node`'s next WOOF event, which must be of `kind`.
  let event = await node.events.popFirst()
  doAssert event.kind == kind, $event.kind & ": " & event.reason
  event

proc waitForSubscribers*(node: WoofNode, count = 1) {.async.} =
  ## Awaits `count` remote subscriptions to `node`.
  for _ in 0 ..< count:
    discard await node.subscriptions.popFirst()

proc connect*(dialer, target: WoofNode) {.async.} =
  await dialer.switch.connect(target.switch)

proc connect*(dialer: WaggleNode, target: WoofNode) {.async.} =
  await dialer.switch.connect(target.switch)

proc connect*(dialer: WoofNode, target: WaggleNode) {.async.} =
  await dialer.switch.connect(target.switch)

proc nextReceived*(node: WaggleNode): Future[ObjectPieces] {.async.} =
  ## Awaits the next message a plain Waggle node receives.
  while true:
    let event = await node.events.popFirst()
    if event.kind == WaggleEventKind.Received:
      return event.message

# Aggregates and raw messages

proc randomProof*(length: int): seq[byte] =
  rng().generateBytes(length)

proc randomRoot*(): Root =
  rng().generate(Root)

type Fixture* = object ## An aggregate as its aggregator holds it.
  id*: AggregateId
  proof*: seq[byte]
  chunks*: ProofChunks
  tree*: ChunkTree
  header*: seq[byte]

proc fixture*(length = 5000, slot = 7'u64, aggregator = 3'u64): Fixture =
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

proc piece*(f: Fixture, index: int, withHeader: bool): AggregatePiece =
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

proc message*(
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

proc metadata*(have, request: ChunkSet): Opt[ProofChunkMetadata] =
  Opt.some(ProofChunkMetadata(have: have, request: request))

proc decodePiece*(msg: ObjectPieces): Opt[AggregatePiece] =
  if msg.pieces.isNone:
    return Opt.none(AggregatePiece)
  Opt.some(AggregatePiece.decode(msg.pieces.get()).get())

proc headersReceived*(node: WoofNode): int =
  node.received.countIt(
    it.message.pieces.isSome and decodePiece(it.message).get().signedHeader.isSome
  )
