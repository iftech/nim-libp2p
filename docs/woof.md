# Experimental WOOF: proof broadcast over Waggle

WOOF (Waggle Proofs, [EIP-8529](https://github.com/ethereum/EIPs/pull/12792))
broadcasts the leanVM proof of a post-quantum attestation aggregate over
[Waggle](waggle.md). The aggregator splits the proof into 64 chunks, commits to
them with a Merkle root that its leanXMSS signature covers, and pushes the chunks
to peers. Every node verifies each chunk against the signed root, announces the
chunks it holds, requests the ones it lacks, and serves requests, until it holds
the whole proof.

`libp2p/protocols/waggle/woof` implements the networking side of the EIP:

- the SSZ containers carried in Waggle messages, with their size limits;
- chunking, the Merkle commitment, and chunk inclusion proofs;
- aggregate state, the validation rules that need no consensus state, and the
  push, announce, request and serve behaviour with the EIP's parameters.

The consensus side stays with the application: validating aggregate IDs and
headers against the beacon state, verifying reconstructed proofs, Snappy
compression, and the slot clock. WOOF is experimental, and the EIP is a draft.

## Get started

### Create WOOF over a mounted Waggle

WOOF needs a `Waggle` instance, a compression codec, and two validators. Route
the Waggle events of WOOF topics to `handleEvent`:

```nim
import libp2p/protocols/waggle/woof

var woof: Woof
proc onWaggleEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
  woof.handleEvent(event)

let waggle = Waggle.new(
  switch = switch,
  onEvent = onWaggleEvent,
  rng = rng,
  config = WaggleConfig(maxMessageSize: MaxWoofMessageSize),
)
switch.mount(waggle)
woof = Woof.new(waggle, codec, validateId, validateHeader, onEvent = onWoofEvent)
await switch.start()
await woof.start()
```

The EIP bounds a message of the topic at `MaxWoofMessageSize` bytes, so set the
Waggle message size limit to at least that value.

### Provide the codec

Pieces are Snappy block compressed, each on its own. nim-libp2p does not depend
on a Snappy implementation, so pass one:

```nim
let codec = WoofCodec(
  compress: proc(data: seq[byte]): seq[byte] {.gcsafe, raises: [].} =
    snappy.encode(data),
  decompress: proc(data: seq[byte], maxLength: int): Result[seq[byte], string] {.
      gcsafe, raises: []
  .} =
    let decoded = snappy.decode(data, maxLength.uint32)
    if decoded.len == 0 and data.len > 0:
      err("invalid or oversized Snappy block")
    else:
      ok(decoded),
)
```

`decompress` must fail without allocating when the length in the Snappy header
exceeds `maxLength`. WOOF checks the compressed length against the worst-case
output before and after decompressing.

### Provide the validators

`IdValidator` runs once per aggregate, on the first message that names it. It
returns `Accept`, `Ignore` to drop the message, or `Reject` to drop it and have
the sender penalized. It covers the checks that need the slot clock, the fork
digest, or the beacon state:

- the slot is not in the future, within the clock disparity allowance, and the
  tracking window of the aggregate has not ended;
- the message arrived on the topic of the fork digest of the slot's epoch;
- the aggregator index is in an aggregation committee of the slot.

`HeaderValidator` runs on the first chunk of an aggregate. It decodes the opaque
`SignedAggregateHeader`, checks that its root, slot and aggregator index match
the `AggregateId`, runs the gossip checks of the PQ fork on the header, verifies
the leanXMSS signature, and returns `proof_chunks_root`. An error rejects the
sender. Both callbacks are synchronous and run on the Waggle receive path.

### Subscribe and publish

Topics are the UTF-8 bytes of
`/eth2/{fork_digest}/beacon_aggregate_and_proof/ssz_snappy`:

```nim
discard woof.subscribe(topic).get()
```

An aggregator computes the root with `proofChunksRoot(proof)`, puts it in the
header it signs, and publishes:

```nim
let sent = woof.publish(topic, id, signedHeader, proof).get()
```

`publish` chunks the proof, holds every chunk as valid, pushes each chunk to
`pushPeers` subscribers, and announces. It returns the number of queued chunk
messages. `id.headerRoot` is not checked against the header: both come from the
application.

### Handle events

| Event | Meaning |
| --- | --- |
| `Completed` | Every chunk is held and the reconstructed proof matches the root. `proof` holds the bytes. |
| `Invalid` | The chunks do not reproduce the committed root. The aggregate is no longer pushed, requested, or served. |
| `Rejected` | A message from `peerId` failed a REJECT check; `reason` says which. Penalize the peer. |

On `Completed`, run the remaining `beacon_aggregate_and_proof` checks of the PQ
fork with the proof, including `stark_verify_aggregates`. If they fail, call
`invalidate(topic, id)` so the aggregate stops spreading.

Call `prune(topic, minSlot)` when slots end, to forget aggregates whose tracking
window closed, and the per-peer records about them. `IdValidator` should ignore
IDs of those slots afterwards.

## What WOOF does with a message

Each message is about one aggregate, with the `AggregateId` as the Waggle object
ID, an optional `ProofChunkMetadata`, and an optional compressed
`AggregatePiece` holding one chunk, its inclusion proof, and possibly the header.

Received messages go through the Validation section of the EIP. Size limits and
decoding come first, then the `IdValidator` for untracked aggregates, then the
per-sender rule that one sender names one aggregate per slot and aggregator. A
message about a second aggregate of an aggregator whose header is already held
is ignored.

A chunk is verified against the header: the one held, or the one the message
carries, after the `HeaderValidator` accepted it. A chunk without a header while
none is held is ignored. Chunk indexes are bounded, a peer may send each chunk
once, and the inclusion proof must verify. A header is kept only with a valid
chunk, so a node holds the header exactly when it holds a chunk.

Metadata must not withdraw announced chunks, nor request chunks the sender
announced or sent. A valid chunk is used even when the metadata of the same
message is rejected.

## Dissemination

The parameters follow the EIP's recommended values and can be changed in
`WoofConfig`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `pushPeers` | 2 | Peers each newly valid chunk is pushed to |
| `pushPhase` | 0 ms | Time after the first chunk during which a node pushes; not applied to the aggregator |
| `announceInterval` | 50 ms | Longest wait before announcing new chunks, so one announcement covers several |
| `maxRequestsPerPeer` | 1 | Outstanding requests per peer and aggregate |
| `requestDelay` | 0 ms | Wait after tracking starts before requesting |
| `requestTimeout` | 500 ms | Time before a requested chunk is requested again |
| `requestTimeoutPerByte` | 16 µs | Added to the timeout per byte of the chunk |
| `maxAggregates` | 512 | Tracked aggregates per topic |
| `maxMessageSize` | `MaxWoofMessageSize` | Bound on an encoded Waggle message |

With the defaults, only the aggregator pushes; every other node announces what
it holds and pulls what it lacks.

### Announce and pull, or pushes

[ethereum/network-specs#2](https://github.com/ethereum/network-specs/issues/2)
names two parameter sets, which the `pq-devnet-2-waggle-announce-pull` and
`pq-devnet-2-waggle` networks compare. `WoofConfig.init(mode)` returns the EIP's
values with the `pushPhase` and `requestDelay` of a `WoofMode`:

| `WoofMode` | `pushPhase` | `requestDelay` | Behaviour |
| --- | --- | --- | --- |
| `AnnouncePull` | 0 ms | 0 ms | Only the aggregator pushes. Every other node announces new chunks within `announceInterval` and requests missing ones as soon as a peer announces them. |
| `WithPushes` | 250 ms | 100 ms | A node also pushes the chunks that become valid within 250 ms of its first chunk of the aggregate, and requests nothing during the first 100 ms of tracking it. |

```nim
let config = WoofConfig.init(WoofMode.AnnouncePull)
woof = Woof.new(waggle, codec, validateId, validateHeader, onEvent, config)
```

`config.announcesAndPulls()` tells whether a configuration is announce and pull.
`WoofConfig()` already is, since those are the EIP's recommended values.

### Counters

`woof.stats` returns the counters of an instance, which `stop` does not reset:

| Field | Counts |
| --- | --- |
| `chunksPushed` | Chunks sent unrequested |
| `chunksServed` | Chunks sent in answer to a request |
| `chunksReceived` | Valid chunks that were new |
| `duplicateChunks` | Valid chunks already held, from another peer |
| `headersSent` | Signed headers sent with a chunk |
| `duplicateHeaders` | Headers received while one was held |
| `chunksRequested` | Chunks requested |
| `requestTimeouts` | Requests that timed out |

The same counts are exported as the metrics `libp2p_woof_chunks_sent{kind=push|serve}`,
`libp2p_woof_chunks_received{kind=new|duplicate}`,
`libp2p_woof_headers{kind=sent|duplicate}` and
`libp2p_woof_requests{kind=sent|timeout}`. Pushes prefer the connections with the fewest
queued messages. A node announces new chunks to every peer except one known to
hold all 64, which only receives metadata that carries a request. Requests go
rarest-first to peers that announced the chunk, and
move to another peer after a timeout. Requested chunks are served at once,
unless the peer already received them. The header goes with the first chunk a
peer receives from us, unless the peer showed it holds a chunk.

Peers are the connections whose remote end subscribed to the topic. Announcements
reach new subscribers as they appear. WOOF queues messages through Waggle with
`enqueue`, so Waggle's queue limits and `FullQueue` events apply.

## Tests

[`test_woof.nim`](../tests/libp2p/protocols/waggle/test_woof.nim) covers chunking
and the commitment, SSZ encoding and the size limits, push and pull over
switches, serving requests, request timeouts, and each rejection rule.
[`test_woof_announce_pull.nim`](../tests/libp2p/protocols/waggle/test_woof_announce_pull.nim)
compares the two modes: relays that announce and serve but never push, pushes
that stop after `pushPhase`, `requestDelay`, a proof that crosses a line of
relays by requests alone, and the push counts over a mesh. The tests
use an uncompressed codec and a stand-in header whose first 32 bytes are the root.

---

[← Back to Documentation Index](README.md)
