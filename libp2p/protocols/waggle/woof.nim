# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## WOOF (Waggle Proofs, EIP-8529): fast leanVM proof broadcast over Waggle.
##
## An aggregator splits a proof into `TotalProofChunks` chunks committed to by a
## signed Merkle root, and pushes them to peers. Every node verifies chunks
## against that root, announces the chunks it holds, requests the ones it
## lacks, and serves requests, until it holds the whole proof.
##
## This module owns the aggregate state and the dissemination described by the
## EIP, and uses Waggle for subscriptions, queues, and the wire. Consensus
## checks stay with the application: it validates aggregate IDs and headers,
## verifies reconstructed proofs, compresses pieces, and prunes slots.
##
## `WoofMode` selects one of the two parameter sets the devnets compare: announce
## and pull, where only the aggregator pushes, and WOOF with pushes, where every
## node also pushes for a while after its first chunk.

{.push raises: [], gcsafe.}

import std/[tables, sequtils, algorithm]
import chronos, chronicles, metrics
import ../waggle, ./woof/[messages, merkle]
import ../../peerid, ../../crypto/rng

export waggle, messages, merkle

logScope:
  topics = "libp2p woof"

declareCounter(
  libp2p_woof_chunks_sent,
  "WOOF chunks queued to peers, pushed or served on request",
  labels = ["kind"],
)
declareCounter(
  libp2p_woof_chunks_received,
  "valid WOOF chunks received, new or already held",
  labels = ["kind"],
)
declareCounter(
  libp2p_woof_headers,
  "WOOF signed headers sent, and received for an aggregate whose header was held",
  labels = ["kind"],
)
declareCounter(
  libp2p_woof_requests, "WOOF chunk requests made and timed out", labels = ["kind"]
)

const
  DefaultPushPeers* = 2 ## `PUSH_PEERS`
  DefaultPushPhase* = ZeroDuration ## `PUSH_PHASE`
  DefaultAnnounceInterval* = 50.milliseconds ## `ANNOUNCE_INTERVAL`
  DefaultAnnouncePeers* = 6 ## `ANNOUNCE_PEERS`
  DefaultMaxRequestsPerPeer* = 1 ## `MAX_REQUESTS_PER_PEER`
  DefaultRequestDelay* = ZeroDuration ## `REQUEST_DELAY`
  DefaultRequestTimeout* = 500.milliseconds ## `REQUEST_TIMEOUT`
  DefaultRequestTimeoutPerByte* = 16.microseconds ## `REQUEST_TIMEOUT_PER_BYTE`
  DefaultMaxAggregates* = 512
  WithPushesPushPhase* = 250.milliseconds ## `PUSH_PHASE` of WOOF with pushes
  WithPushesRequestDelay* = 100.milliseconds ## `REQUEST_DELAY` of WOOF with pushes

type
  WoofVerdict* = enum
    Accept
    Ignore ## drop the message
    Reject ## drop the message and penalize the sender

  IdValidator* =
    proc(topicId: TopicId, id: AggregateId): WoofVerdict {.gcsafe, raises: [].}
    ## Checks of the Validation section on an `AggregateID` that need consensus
    ## state: the slot is not in the future, its tracking window is open, the
    ## topic matches its fork digest, and the aggregator is in an aggregation
    ## committee of the slot. Called for aggregates not yet tracked.

  HeaderValidator* = proc(
    topicId: TopicId, id: AggregateId, signedHeader: seq[byte]
  ): Result[Root, string] {.gcsafe, raises: [].}
    ## Decodes a `SignedAggregateHeader`, checks that its root, slot and
    ## aggregator match `id`, runs the gossip checks of the PQ fork, verifies the
    ## signature, and returns `proof_chunks_root`. An error rejects the sender.

  Compressor* = proc(data: seq[byte]): seq[byte] {.gcsafe, raises: [].}
  Decompressor* = proc(data: seq[byte], maxLength: int): Result[seq[byte], string] {.
    gcsafe, raises: []
  .}
    ## Must fail without allocating when the length in the Snappy header exceeds
    ## `maxLength`.

  WoofCodec* = object
    ## Snappy block compression of pieces, supplied by the application.
    compress*: Compressor
    decompress*: Decompressor

  WoofConfig* = object
    pushPeers*: int = DefaultPushPeers
    pushPhase*: Duration = DefaultPushPhase
    announceInterval*: Duration = DefaultAnnounceInterval
    announcePeers*: int = DefaultAnnouncePeers
      ## peers told per round of announcements; 0 tells every peer in one round
    maxRequestsPerPeer*: int = DefaultMaxRequestsPerPeer
    requestDelay*: Duration = DefaultRequestDelay
    requestTimeout*: Duration = DefaultRequestTimeout
    requestTimeoutPerByte*: Duration = DefaultRequestTimeoutPerByte
    maxAggregates*: int = DefaultMaxAggregates ## tracked aggregates per topic
    maxMessageSize*: int = MaxWoofMessageSize

  WoofMode* = enum
    ## The parameter sets of ethereum/network-specs#2.
    AnnouncePull
      ## `PUSH_PHASE` and `REQUEST_DELAY` are zero: only the aggregator pushes;
      ## every other node announces what it holds and requests what it lacks
      ## as soon as it learns of it.
    WithPushes
      ## Every node pushes the chunks that become valid within `PUSH_PHASE` of its
      ## first chunk, and waits `REQUEST_DELAY` before requesting.

  WoofStats* = object ## Counters of one `Woof` instance, across its topics.
    chunksPushed*: uint64 ## chunks sent unrequested
    chunksServed*: uint64 ## chunks sent in answer to a request
    chunksReceived*: uint64 ## valid chunks that were new to the node
    duplicateChunks*: uint64 ## valid chunks that the node already held
    headersSent*: uint64
    duplicateHeaders*: uint64 ## headers received while one was held
    chunksRequested*: uint64
    requestTimeouts*: uint64

  WoofEventKind* = enum
    Completed ## every chunk is held and matches the root; `proof` is set
    Invalid ## the reconstructed proof does not match the committed root
    Rejected ## a message failed a REJECT check; the sender should be penalized

  WoofEvent* = object
    kind*: WoofEventKind
    topicId*: TopicId
    id*: AggregateId
    peerId*: PeerId
    connectionId*: ConnectionId
    proof*: seq[byte]
    reason*: string

  WoofEventHandler* = proc(event: WoofEvent) {.gcsafe, raises: [].}

  Peer = ref object ## What a node knows about one connection, for one aggregate.
    peerId: PeerId
    announced: ChunkSet ## the peer's latest `have`
    requested: ChunkSet ## the peer's latest `request`
    sent: ChunkSet ## chunks the node sent the peer
    received: ChunkSet ## valid chunks the peer sent the node
    headerSent: bool
    told: bool ## whether metadata was ever sent to the peer
    toldHave: ChunkSet
    toldRequest: ChunkSet
    unsentHave: Opt[ChunkSet]
      ## our `have` when an announcement to the peer could not be queued; the
      ## peer is not announced to again until it changes
    outstanding: Table[int, Moment] ## the node's requests to the peer, by deadline
    failed: ChunkSet ## requests to the peer that timed out

  Aggregate = ref object
    id: AggregateId
    root: Root
    header: seq[byte] ## empty until a valid header arrived
    chunks: array[TotalProofChunks, ProofChunk]
    have: ChunkSet
    tracked: Moment
    firstChunk: Moment
    own: bool
    complete: bool
    invalid: bool
    peers: Table[ConnectionId, Peer]
    announceAt: Opt[Moment]
    lastAnnounced: Opt[ConnectionId]
      ## the peer told last, from which the next round of announcements goes on
    requestAt: Opt[Moment]

  AggregatorKey = tuple[slot: Slot, aggregatorIndex: ValidatorIndex]

  Subscriber = tuple[connectionId: ConnectionId, peerId: PeerId]
  Candidate = tuple[queued: int, connectionId: ConnectionId, peerId: PeerId]

  Topic = ref object
    id: TopicId
    aggregates: Table[AggregateId, Aggregate]
    headers: Table[AggregatorKey, AggregateId]
      ## the one held header per aggregator and slot
    seen: Table[ConnectionId, Table[AggregatorKey, Root]] ## IDs received per sender
    named: Table[ConnectionId, Table[AggregatorKey, Root]] ## IDs sent per receiver

  Woof* = ref object
    waggle: Waggle
    codec: WoofCodec
    validateId: IdValidator
    validateHeader: HeaderValidator
    onEvent: WoofEventHandler
    config: WoofConfig
    topics: Table[TopicId, Topic]
    random: Rng
    running: bool
    wake: AsyncEvent
    loop: Future[void]
    counters: WoofStats

func init*(T: typedesc[WoofConfig], mode: WoofMode): WoofConfig =
  ## The EIP's parameters with `PUSH_PHASE` and `REQUEST_DELAY` of `mode`.
  case mode
  of WoofMode.AnnouncePull:
    WoofConfig(pushPhase: ZeroDuration, requestDelay: ZeroDuration)
  of WoofMode.WithPushes:
    WoofConfig(pushPhase: WithPushesPushPhase, requestDelay: WithPushesRequestDelay)

func announcesAndPulls*(config: WoofConfig): bool =
  ## Whether only the aggregator pushes and requests start at once.
  config.pushPhase == ZeroDuration and config.requestDelay == ZeroDuration

proc validate*(config: WoofConfig): Result[void, string] =
  if config.pushPeers < 0 or config.announcePeers < 0 or config.maxRequestsPerPeer <= 0:
    return err(
      "WOOF push and announce peers must be nonnegative and requests per peer positive"
    )
  if config.pushPhase < ZeroDuration or config.announceInterval < ZeroDuration or
      config.requestDelay < ZeroDuration or config.requestTimeout <= ZeroDuration or
      config.requestTimeoutPerByte < ZeroDuration:
    return err("Invalid WOOF timing")
  if config.maxAggregates <= 0 or config.maxMessageSize <= 0:
    return err("Invalid WOOF aggregate or message size limit")
  ok()

proc new*(
    T: typedesc[Woof],
    waggle: Waggle,
    codec: WoofCodec,
    validateId: IdValidator,
    validateHeader: HeaderValidator,
    onEvent: WoofEventHandler = nil,
    config = WoofConfig(),
    rng: Rng = nil,
): T =
  ## Route the Waggle events of WOOF topics to `handleEvent`. Set the Waggle
  ## message size limit to at least `config.maxMessageSize`.
  doAssert waggle != nil, "WOOF requires a Waggle instance"
  doAssert codec.compress != nil and codec.decompress != nil, "WOOF requires a codec"
  doAssert validateId != nil and validateHeader != nil, "WOOF requires validators"
  doAssert config.validate().isOk, "Invalid WOOF configuration"
  T(
    waggle: waggle,
    codec: codec,
    validateId: validateId,
    validateHeader: validateHeader,
    onEvent: onEvent,
    config: config,
    random:
      if rng == nil:
        newRng()
      else:
        rng,
    wake: newAsyncEvent(),
  )

proc notify(w: Woof, event: WoofEvent) =
  if w.onEvent != nil:
    w.onEvent(event)

proc reject(
    w: Woof, topic: Topic, event: WaggleEvent, id: AggregateId, reason: string
) =
  trace "WOOF message rejected",
    peerId = event.peerId, connectionId = event.connectionId, reason
  w.notify(
    WoofEvent(
      kind: WoofEventKind.Rejected,
      topicId: topic.id,
      id: id,
      peerId: event.peerId,
      connectionId: event.connectionId,
      reason: reason,
    )
  )

func key(id: AggregateId): AggregatorKey =
  (id.slot, id.aggregatorIndex)

func hasHeader(agg: Aggregate): bool =
  agg.header.len > 0

func knowsHeader(peer: Peer): bool =
  ## The Header section: a non-empty `have`, a chunk sent to us, or our header.
  not peer.announced.isEmpty or not peer.received.isEmpty or peer.headerSent

func knowsChunk(peer: Peer, index: int): bool =
  index in peer.announced or index in peer.sent or index in peer.received

func currentRequest(peer: Peer): ChunkSet =
  var request: ChunkSet
  for index in peer.outstanding.keys:
    request.incl(index)
  request

func holdsEverything(peer: Peer): bool =
  ## The peer is known to hold every chunk, so it has nothing to request or push.
  peer.announced + peer.sent + peer.received == AllChunks

func metadataDue(peer: Peer, have: ChunkSet): bool =
  ## Whether our `have` or our requests changed since we last told the peer. A
  ## peer that holds every chunk is not told about `have`, only about requests.
  let request = peer.currentRequest()
  if peer.holdsEverything():
    not request.isEmpty and request != peer.toldRequest
  else:
    not peer.told or peer.toldHave != have or peer.toldRequest != request

func pendingRequests(agg: Aggregate): ChunkSet =
  var pending: ChunkSet
  for peer in agg.peers.values:
    pending = pending + peer.currentRequest()
  pending

proc peer(agg: Aggregate, connectionId: ConnectionId, peerId: PeerId): Peer =
  agg.peers.withValue(connectionId, found):
    return found[]
  let created = Peer(peerId: peerId)
  agg.peers[connectionId] = created
  created

proc expectedChunkLength(agg: Aggregate): int =
  ## Length of the chunks still missing, estimated from the ones held.
  var longest = 0
  for index in agg.have:
    longest = max(longest, agg.chunks[index].chunk.len)
  if longest == 0: MaxProofChunkSize else: longest

proc requestTimeout(w: Woof, agg: Aggregate): Duration =
  w.config.requestTimeout + w.config.requestTimeoutPerByte * agg.expectedChunkLength()

proc remove(topic: Topic, agg: Aggregate) =
  topic.aggregates.del(agg.id)
  if topic.headers.getOrDefault(agg.id.key) == agg.id:
    topic.headers.del(agg.id.key)

proc track(topic: Topic, id: AggregateId, now: Moment, limit: int): Opt[Aggregate] =
  ## Start tracking an aggregate, evicting the oldest one without a header if full.
  topic.aggregates.withValue(id, found):
    return Opt.some(found[])
  if topic.aggregates.len >= limit:
    var oldest: Aggregate
    for agg in topic.aggregates.values:
      if agg.hasHeader:
        continue
      if oldest == nil or agg.id.slot < oldest.id.slot or
          (agg.id.slot == oldest.id.slot and agg.tracked < oldest.tracked):
        oldest = agg
    if oldest == nil:
      return Opt.none(Aggregate)
    topic.remove(oldest)
  let agg = Aggregate(id: id, tracked: now)
  topic.aggregates[id] = agg
  Opt.some(agg)

# Sending

proc send(
    w: Woof,
    topic: Topic,
    agg: Aggregate,
    connectionId: ConnectionId,
    peer: Peer,
    chunk = Opt.none(int),
    withMetadata = false,
): bool =
  ## Queue one message to a peer: a chunk, the header when the peer may lack it,
  ## and our metadata when it changed since we last told the peer.
  # Naming a second aggregate of the aggregator for the slot would get us rejected.
  let named =
    topic.named.getOrDefault(connectionId).getOrDefault(agg.id.key, agg.id.headerRoot)
  if named != agg.id.headerRoot:
    trace "WOOF message withheld, another aggregate was named to the peer",
      peerId = peer.peerId, connectionId, slot = agg.id.slot
    return false
  var msg = ObjectPieces(objectId: agg.id.encode())
  let request = peer.currentRequest()
  let announce =
    (peer.metadataDue(agg.have) or withMetadata) and
    not (agg.have.isEmpty and request.isEmpty)
  if announce:
    msg.piecesMetadata =
      Opt.some(ProofChunkMetadata(have: agg.have, request: request).encode())
  var includeHeader = false
  if chunk.isSome:
    includeHeader = not peer.knowsHeader()
    let piece = AggregatePiece(
      signedHeader:
        if includeHeader:
          Opt.some(agg.header)
        else:
          Opt.none(seq[byte]),
      chunk: agg.chunks[chunk.get()],
    )
    msg.pieces = Opt.some(w.codec.compress(piece.encode()))
  if msg.pieces.isNone and msg.piecesMetadata.isNone:
    return false
  if msg.encodedSize() > w.config.maxMessageSize:
    debug "WOOF message exceeds the topic size limit",
      messageSize = msg.encodedSize(), withHeader = includeHeader
    return false
  w.waggle.enqueue(connectionId, topic.id, msg).isOkOr:
    trace "WOOF message not queued", peerId = peer.peerId, connectionId, err = error
    return false
  topic.named.mgetOrPut(connectionId, default(Table[AggregatorKey, Root]))[agg.id.key] =
    agg.id.headerRoot
  if chunk.isSome:
    peer.sent.incl(chunk.get())
    if includeHeader:
      peer.headerSent = true
      inc w.counters.headersSent
      libp2p_woof_headers.inc(labelValues = ["sent"])
  if announce:
    peer.told = true
    peer.toldHave = agg.have
    peer.toldRequest = request
  true

proc sendRequested(
    w: Woof,
    topic: Topic,
    agg: Aggregate,
    connectionId: ConnectionId,
    peer: Peer,
    index: int,
): bool =
  ## Serve one requested chunk.
  if not w.send(topic, agg, connectionId, peer, Opt.some(index)):
    return false
  inc w.counters.chunksServed
  libp2p_woof_chunks_sent.inc(labelValues = ["serve"])
  true

proc subscribers(w: Woof, topic: Topic): seq[Subscriber] =
  var connections = w.waggle.subscriberConnections(topic.id)
  w.random.shuffle(connections)
  connections

proc push(
    w: Woof, topic: Topic, agg: Aggregate, index: int, source: ConnectionId
): int =
  ## Send a newly valid chunk to `pushPeers` peers not known to hold it,
  ## preferring the connections with the fewest queued messages.
  if agg.invalid or w.config.pushPeers == 0:
    return 0
  if not agg.own and Moment.now() - agg.firstChunk >= w.config.pushPhase:
    return 0
  var candidates: seq[Candidate]
  for (connectionId, peerId) in w.subscribers(topic):
    if connectionId == source:
      continue
    var known = false
    agg.peers.withValue(connectionId, peer):
      known = peer[].knowsChunk(index)
    if not known:
      candidates.add((w.waggle.queued(connectionId), connectionId, peerId))
  candidates.sort(
    proc(a, b: Candidate): int =
      cmp(a.queued, b.queued)
  )
  var sent = 0
  for candidate in candidates:
    if sent >= w.config.pushPeers:
      break
    let peer = agg.peer(candidate.connectionId, candidate.peerId)
    if w.send(topic, agg, candidate.connectionId, peer, Opt.some(index)):
      inc sent
  w.counters.chunksPushed += uint64(sent)
  if sent > 0:
    libp2p_woof_chunks_sent.inc(int64(sent), labelValues = ["push"])
  sent

proc serve(
    w: Woof, topic: Topic, agg: Aggregate, connectionId: ConnectionId, peer: Peer
) =
  ## Send the chunks the peer requested that we hold and never sent it.
  if agg.invalid:
    return
  for index in peer.requested * agg.have - peer.sent:
    discard w.sendRequested(topic, agg, connectionId, peer, index)

proc scheduleAnnounce(w: Woof, agg: Aggregate, now: Moment) =
  if agg.announceAt.isNone:
    agg.announceAt = Opt.some(now + w.config.announceInterval)
    w.wake.fire()

func announceDue(peer: Peer, have: ChunkSet): bool =
  ## Whether a round of announcements should tell the peer our `have`.
  peer.metadataDue(have) and peer.unsentHave != Opt.some(have)

proc announce(w: Woof, topic: Topic, agg: Aggregate, now: Moment) =
  ## One round of announcements: tell at most `announcePeers` subscribers whose
  ## view of our `have` is stale, except the peers that hold every chunk. The
  ## subscribers are taken in turn, from a random one for each aggregate, so
  ## that each is told within `ceil(P / ANNOUNCE_PEERS)` rounds. Rounds go on
  ## `announceInterval` apart until every subscriber was told.
  agg.announceAt = Opt.none(Moment)
  if agg.invalid or agg.have.isEmpty:
    return
  var connections = w.waggle.subscriberConnections(topic.id)
  if connections.len == 0:
    return
  connections.sort(
    proc(a, b: Subscriber): int =
      cmp(a.connectionId, b.connectionId)
  )
  var start = 0
  if agg.lastAnnounced.isNone:
    start = w.random.rand(0, connections.len - 1)
  else:
    while start < connections.len and
        connections[start].connectionId <= agg.lastAnnounced.get():
      inc start
    if start == connections.len:
      start = 0
  let limit =
    if w.config.announcePeers == 0: connections.len else: w.config.announcePeers
  var told = 0
  var remaining = false
  for offset in 0 ..< connections.len:
    let (connectionId, peerId) = connections[(start + offset) mod connections.len]
    let peer = agg.peer(connectionId, peerId)
    if not peer.announceDue(agg.have):
      continue
    if told >= limit:
      remaining = true
      break
    agg.lastAnnounced = Opt.some(connectionId)
    if w.send(topic, agg, connectionId, peer):
      peer.unsentHave = Opt.none(ChunkSet)
      inc told
    else:
      peer.unsentHave = Opt.some(agg.have)
  if remaining:
    agg.announceAt = Opt.some(now + w.config.announceInterval)

proc scheduleRequests(w: Woof, topic: Topic, agg: Aggregate, now: Moment) =
  ## Request missing chunks, rarest first, from peers that announced them, with at
  ## most `maxRequestsPerPeer` outstanding per peer.
  if agg.invalid or agg.complete or agg.own:
    # A request timer set before the aggregate completed would never expire.
    agg.requestAt = Opt.none(Moment)
    return
  let earliest = agg.tracked + w.config.requestDelay
  if now < earliest:
    if agg.requestAt.isNone:
      agg.requestAt = Opt.some(earliest)
      w.wake.fire()
    return
  agg.requestAt = Opt.none(Moment)
  let missing = AllChunks - agg.have - agg.pendingRequests()
  if missing.isEmpty:
    return
  var sendable: Table[ConnectionId, PeerId]
  for (connectionId, peerId) in w.subscribers(topic):
    sendable[connectionId] = peerId
  var announcers: array[TotalProofChunks, int]
  for connectionId, peer in agg.peers:
    if connectionId notin sendable:
      continue
    for index in peer.announced:
      inc announcers[index]
  var order: seq[int]
  for index in missing:
    if announcers[index] > 0:
      order.add(index)
  w.random.shuffle(order)
  order.sort(
    proc(a, b: int): int =
      cmp(announcers[a], announcers[b])
  )
  var changed: Table[ConnectionId, Peer]
  for index in order:
    var best: Peer
    var bestConnection: ConnectionId
    var bestRank = (high(int), high(int), high(int))
    for connectionId, peer in agg.peers:
      if connectionId notin sendable or index notin peer.announced or
          peer.outstanding.len >= w.config.maxRequestsPerPeer:
        continue
      let rank = (
        (if index in peer.failed: 1 else: 0),
        peer.outstanding.len,
        w.waggle.queued(connectionId),
      )
      if rank < bestRank:
        bestRank = rank
        best = peer
        bestConnection = connectionId
    if best == nil:
      continue
    best.outstanding[index] = now + w.requestTimeout(agg)
    changed[bestConnection] = best
    inc w.counters.chunksRequested
    libp2p_woof_requests.inc(labelValues = ["sent"])
  for connectionId, peer in changed:
    discard w.send(topic, agg, connectionId, peer, withMetadata = true)

proc complete(w: Woof, topic: Topic, agg: Aggregate) =
  var proof: seq[byte]
  for index in 0 ..< TotalProofChunks:
    proof.add(agg.chunks[index].chunk)
  let root = proofChunksRoot(proof).valueOr:
    raiseAssert "held chunks are bounded by MAX_STARK_PROOF_SIZE"
  if root != agg.root:
    agg.invalid = true
    debug "WOOF proof does not match its committed root", slot = agg.id.slot
    w.notify(
      WoofEvent(
        kind: WoofEventKind.Invalid,
        topicId: topic.id,
        id: agg.id,
        reason: "reconstructed proof does not match proof_chunks_root",
      )
    )
    return
  agg.complete = true
  trace "WOOF proof completed", slot = agg.id.slot, proofSize = proof.len
  w.notify(
    WoofEvent(
      kind: WoofEventKind.Completed, topicId: topic.id, id: agg.id, proof: proof
    )
  )

proc addChunk(
    w: Woof,
    topic: Topic,
    agg: Aggregate,
    chunk: ProofChunk,
    source: ConnectionId,
    now: Moment,
) =
  let index = int(chunk.index)
  if agg.have.isEmpty:
    agg.firstChunk = now
  agg.chunks[index] = chunk
  agg.have.incl(index)
  for peer in agg.peers.values:
    peer.outstanding.del(index)
  discard w.push(topic, agg, index, source)
  for connectionId, peer in agg.peers:
    if connectionId != source and index in peer.requested and index notin peer.sent:
      discard w.sendRequested(topic, agg, connectionId, peer, index)
  w.scheduleAnnounce(agg, now)
  if agg.have == AllChunks:
    w.complete(topic, agg)
  else:
    w.scheduleRequests(topic, agg, now)

# Receiving

proc receivePiece(
    w: Woof,
    topic: Topic,
    agg: Aggregate,
    event: WaggleEvent,
    piece: AggregatePiece,
    now: Moment,
): Opt[string] =
  ## Apply the header and chunk checks; return the REJECT reason, if any.
  let peer = agg.peer(event.connectionId, event.peerId)
  var root = agg.root
  var newHeader = false
  if not agg.hasHeader:
    if piece.signedHeader.isNone:
      trace "WOOF chunk without a header ignored", peerId = event.peerId
      return Opt.none(string)
    root = w.validateHeader(topic.id, agg.id, piece.signedHeader.get()).valueOr:
      return Opt.some(error)
    newHeader = true
  let index = int(piece.chunk.index)
  if index >= TotalProofChunks:
    return Opt.some("chunk index out of range")
  if index in peer.received:
    return Opt.some("chunk already received from the peer")
  if not (index in agg.have and agg.chunks[index].chunk == piece.chunk.chunk):
    if not verifyChunk(piece.chunk.chunk, piece.chunk.inclusionProof, index, root):
      return Opt.some("invalid chunk inclusion proof")
  peer.received.incl(index)
  if piece.signedHeader.isSome and not newHeader:
    inc w.counters.duplicateHeaders
    libp2p_woof_headers.inc(labelValues = ["duplicate"])
  if index in agg.have:
    inc w.counters.duplicateChunks
    libp2p_woof_chunks_received.inc(labelValues = ["duplicate"])
  else:
    inc w.counters.chunksReceived
    libp2p_woof_chunks_received.inc(labelValues = ["new"])
  if newHeader:
    agg.header = piece.signedHeader.get()
    agg.root = root
    topic.headers[agg.id.key] = agg.id
    # Other aggregates of the aggregator for the slot are no longer tracked.
    var others: seq[Aggregate]
    for other in topic.aggregates.values:
      if other != agg and other.id.key == agg.id.key:
        others.add(other)
    for other in others:
      topic.remove(other)
  if index notin agg.have:
    w.addChunk(topic, agg, piece.chunk, event.connectionId, now)
  Opt.none(string)

proc receiveMetadata(
    w: Woof,
    topic: Topic,
    agg: Aggregate,
    event: WaggleEvent,
    metadata: ProofChunkMetadata,
    now: Moment,
): Opt[string] =
  let peer = agg.peer(event.connectionId, event.peerId)
  if not (peer.announced <= metadata.have):
    return Opt.some("announced chunks were withdrawn")
  if not (metadata.request * (metadata.have + peer.received)).isEmpty:
    return Opt.some("requested chunks the peer holds")
  peer.announced = metadata.have
  peer.requested = metadata.request
  w.serve(topic, agg, event.connectionId, peer)
  w.scheduleRequests(topic, agg, now)
  Opt.none(string)

proc receive(w: Woof, topic: Topic, event: WaggleEvent) =
  let msg = event.message
  let now = Moment.now()
  var id: AggregateId
  if msg.encodedSize() > w.config.maxMessageSize:
    w.reject(topic, event, id, "message exceeds the topic size limit")
    return
  id = AggregateId.decode(msg.objectId).valueOr:
    w.reject(topic, event, id, error)
    return
  var metadata = Opt.none(ProofChunkMetadata)
  if msg.piecesMetadata.isSome:
    let decoded = ProofChunkMetadata.decode(msg.piecesMetadata.get()).valueOr:
      w.reject(topic, event, id, error)
      return
    metadata = Opt.some(decoded)
  var piece = Opt.none(AggregatePiece)
  if msg.pieces.isSome:
    let compressed = msg.pieces.get()
    if compressed.len > maxCompressedLen(MaxPieceLength):
      w.reject(topic, event, id, "compressed piece exceeds its maximum length")
      return
    let raw = w.codec.decompress(compressed, MaxPieceLength).valueOr:
      w.reject(topic, event, id, error)
      return
    if compressed.len > maxCompressedLen(raw.len):
      w.reject(topic, event, id, "piece is not compressed within bounds")
      return
    let decoded = AggregatePiece.decode(raw).valueOr:
      w.reject(topic, event, id, error)
      return
    piece = Opt.some(decoded)
  if metadata.isNone and piece.isNone:
    return
  if not topic.aggregates.hasKey(id):
    case w.validateId(topic.id, id)
    of WoofVerdict.Accept:
      discard
    of WoofVerdict.Ignore:
      trace "WOOF aggregate ignored", peerId = event.peerId, slot = id.slot
      return
    of WoofVerdict.Reject:
      w.reject(topic, event, id, "aggregate ID failed validation")
      return
  let previous =
    topic.seen.getOrDefault(event.connectionId).getOrDefault(id.key, id.headerRoot)
  if previous != id.headerRoot:
    w.reject(
      topic, event, id, "another aggregate of the aggregator was received from the peer"
    )
    return
  let held = topic.headers.getOrDefault(id.key, id)
  if held != id:
    trace "WOOF aggregate ignored, another header is held", slot = id.slot
    return
  let agg = topic.track(id, now, w.config.maxAggregates).valueOr:
    trace "WOOF aggregate limit reached", slot = id.slot
    return
  topic.seen.mgetOrPut(event.connectionId, default(Table[AggregatorKey, Root]))[id.key] =
    id.headerRoot
  var rejected = Opt.none(string)
  if piece.isSome:
    rejected = w.receivePiece(topic, agg, event, piece.get(), now)
  if metadata.isSome and topic.aggregates.hasKey(id):
    let outcome = w.receiveMetadata(topic, agg, event, metadata.get(), now)
    if rejected.isNone:
      rejected = outcome
  if rejected.isSome:
    w.reject(topic, event, id, rejected.get())

# Timers

proc nextDeadline(w: Woof): Opt[Moment] =
  var next = Opt.none(Moment)
  template consider(deadline: Moment) =
    if next.isNone or deadline < next.get():
      next = Opt.some(deadline)

  for topic in w.topics.values:
    for agg in topic.aggregates.values:
      if agg.announceAt.isSome:
        consider(agg.announceAt.get())
      if agg.requestAt.isSome:
        consider(agg.requestAt.get())
      for peer in agg.peers.values:
        for deadline in peer.outstanding.values:
          consider(deadline)
  next

proc tick(w: Woof, now: Moment) =
  for topic in w.topics.values:
    for agg in toSeq(topic.aggregates.values):
      if agg.announceAt.isSome and now >= agg.announceAt.get():
        w.announce(topic, agg, now)
      var timedOut = false
      for peer in agg.peers.values:
        var expired: seq[int]
        for index, deadline in peer.outstanding:
          if now >= deadline:
            expired.add(index)
        for index in expired:
          peer.outstanding.del(index)
          peer.failed.incl(index)
          timedOut = true
        w.counters.requestTimeouts += uint64(expired.len)
        if expired.len > 0:
          libp2p_woof_requests.inc(int64(expired.len), labelValues = ["timeout"])
      if timedOut or (agg.requestAt.isSome and now >= agg.requestAt.get()):
        w.scheduleRequests(topic, agg, now)

proc run(w: Woof) {.async: (raises: [CancelledError]).} =
  while w.running:
    w.tick(Moment.now())
    let next = w.nextDeadline()
    if next.isNone:
      await w.wake.wait()
    else:
      let delay = next.get() - Moment.now()
      if delay > ZeroDuration:
        discard await w.wake.wait().withTimeout(delay)
    w.wake.clear()

# Public API

proc handleEvent*(w: Woof, event: WaggleEvent) =
  ## Process a Waggle event; events of other topics are ignored. Call this from
  ## the Waggle event handler.
  let topic = w.topics.getOrDefault(event.topicId)
  if topic == nil:
    return
  case event.kind
  of WaggleEventKind.Received:
    w.receive(topic, event)
  of WaggleEventKind.Subscribed:
    let now = Moment.now()
    for agg in topic.aggregates.values:
      if not agg.have.isEmpty and not agg.invalid:
        w.scheduleAnnounce(agg, now)
  of WaggleEventKind.Unsubscribed:
    for agg in topic.aggregates.values:
      agg.peers.del(event.connectionId)
    topic.seen.del(event.connectionId)
    topic.named.del(event.connectionId)
  else:
    discard

proc subscribe*(w: Woof, topicId: TopicId): Result[SubscriptionAttempt, string] =
  ## Subscribe to a WOOF topic through Waggle and track its aggregates.
  let attempt = ?w.waggle.subscribe(topicId)
  if not w.topics.hasKey(topicId):
    w.topics[topicId] = Topic(id: topicId)
  ok(attempt)

proc unsubscribe*(w: Woof, topicId: TopicId): Future[bool] {.async: (raises: []).} =
  w.topics.del(topicId)
  await w.waggle.unsubscribe(topicId)

proc publish*(
    w: Woof,
    topicId: TopicId,
    id: AggregateId,
    signedHeader: seq[byte],
    proof: seq[byte],
): Result[int, string] =
  ## Broadcast our own aggregate: chunk the proof, hold it as valid, push each
  ## chunk, and announce. `id.headerRoot` and the `proof_chunks_root` in the
  ## header must have been computed by the caller, the latter with
  ## `proofChunksRoot`. Returns the number of queued chunk messages.
  let topic = w.topics.getOrDefault(topicId)
  if topic == nil:
    return err("Not subscribed to the WOOF topic")
  if signedHeader.len == 0 or signedHeader.len > MaxSignedAggregateHeaderSize:
    return err("Invalid signed header length")
  let chunks = ?proofChunks(proof)
  if topic.aggregates.hasKey(id):
    return err("Aggregate is already tracked")
  if topic.headers.hasKey(id.key):
    return err("Another aggregate of the aggregator for the slot is held")
  let now = Moment.now()
  let agg = topic.track(id, now, w.config.maxAggregates).valueOr:
    return err("WOOF aggregate limit reached")
  let tree = chunkTree(chunks)
  agg.root = tree.root()
  agg.header = signedHeader
  agg.own = true
  agg.complete = true
  agg.firstChunk = now
  agg.have = AllChunks
  for index in 0 ..< TotalProofChunks:
    agg.chunks[index] = ProofChunk(
      index: uint8(index), chunk: chunks[index], inclusionProof: tree.branch(index)
    )
  topic.headers[id.key] = id
  var sent = 0
  for index in 0 ..< TotalProofChunks:
    sent += w.push(topic, agg, index, 0)
  w.scheduleAnnounce(agg, now)
  ok(sent)

proc invalidate*(w: Woof, topicId: TopicId, id: AggregateId): bool =
  ## Mark a completed aggregate invalid after the application rejected its proof.
  ## Its chunks are no longer pushed, requested, or served.
  let topic = w.topics.getOrDefault(topicId)
  if topic == nil:
    return false
  let agg = topic.aggregates.getOrDefault(id)
  if agg == nil:
    return false
  agg.invalid = true
  true

proc prune*(w: Woof, topicId: TopicId, minSlot: Slot): int =
  ## Forget aggregates whose slot is below `minSlot`, once their tracking window
  ## ended. Returns how many were removed.
  let topic = w.topics.getOrDefault(topicId)
  if topic == nil:
    return 0
  var expired: seq[Aggregate]
  for agg in topic.aggregates.values:
    if agg.id.slot < minSlot:
      expired.add(agg)
  for agg in expired:
    topic.remove(agg)
  for records in [addr topic.seen, addr topic.named]:
    for keys in records[].mvalues:
      var stale: seq[AggregatorKey]
      for key in keys.keys:
        if key.slot < minSlot:
          stale.add(key)
      for key in stale:
        keys.del(key)
  expired.len

proc isTracked*(w: Woof, topicId: TopicId, id: AggregateId): bool =
  let topic = w.topics.getOrDefault(topicId)
  topic != nil and topic.aggregates.hasKey(id)

proc held*(w: Woof, topicId: TopicId, id: AggregateId): ChunkSet =
  ## Valid chunks held for an aggregate; empty when it is not tracked.
  let topic = w.topics.getOrDefault(topicId)
  if topic == nil:
    return EmptyChunks
  let agg = topic.aggregates.getOrDefault(id)
  if agg == nil: EmptyChunks else: agg.have

func config*(w: Woof): WoofConfig =
  w.config

func stats*(w: Woof): WoofStats =
  ## Counters since the instance was created; `stop` does not reset them.
  w.counters

proc trackedAggregates*(w: Woof, topicId: TopicId): int =
  let topic = w.topics.getOrDefault(topicId)
  if topic == nil: 0 else: topic.aggregates.len

proc start*(w: Woof) {.async: (raises: [CancelledError]).} =
  ## Run the announcement and request timers.
  if w.running:
    return
  w.running = true
  w.loop = w.run()

proc stop*(w: Woof) {.async: (raises: []).} =
  ## Stop the timers and forget every aggregate. Topic subscriptions are kept.
  w.running = false
  if w.loop != nil:
    await w.loop.cancelAndWait()
    w.loop = nil
  for topic in w.topics.values:
    topic.aggregates.clear()
    topic.headers.clear()
    topic.seen.clear()
    topic.named.clear()
