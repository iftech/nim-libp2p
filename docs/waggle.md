# Experimental Waggle dissemination

Waggle lets peers subscribe to binary topics and exchange object pieces. You
can handle each frame yourself or use managed dissemination to track which
pieces peers need. Your application defines, validates and combines the pieces.
Erasure coding, signing, peer discovery and peer scoring are application
responsibilities.

Import and mount Waggle to enable it. The experimental wire format follows
[Ethereum network-specs #334](https://github.com/ethereum/network-specs/blob/5c424d4fe05b3a0a623a864fa2b6a46be4ee9137/broadcast/waggle.md)
and is tested against a [pinned Rust implementation](../interop/waggle/README.md).

## Get started

### Create and mount the protocol

Given an existing `switch`, random number generator `rng`, and event handler
`handleEvent`, create Waggle before starting the switch:

```nim
import libp2p/protocols/waggle

let protocol = Waggle.new(switch = switch, onEvent = handleEvent, rng = rng)
switch.mount(protocol)
await switch.start()
```

Starting the protocol tracks existing and future connections through the switch's
connection manager. Connect to peers through your switch as usual; Waggle does
not discover or dial peers for you.

## Raw delivery on managed connections

Pass a `PiecesHandler` to keep automatic stream management while handling every
decoded frame yourself, including duplicates and metadata-only messages.

```nim
import chronos

proc onPieces(peer: PeerId, topicId: TopicId, msg: ObjectPieces) {.
    async: (raises: [CancelledError])
.} =
  await processFrame(peer, topicId, msg)

let topic = @[byte 1]
discard protocol.subscribe(topic, onPieces).get()
```

Waggle awaits the handler before reading another frame on that stream. Different
streams can run handlers concurrently. Raw delivery bypasses reconciliation,
automatic replies, forwarding and the `Received` event. Use `send` for replies.
The receive stream lifecycle events still apply. A stream failure may also
produce `StreamFailed` or `InvalidData`.

Repeat the call with the same handler to retry finished receivers. Unsubscribe
before changing handlers or switching to managed reconciliation. Unsubscribe
cancels and waits for the receiver, so do not await it from its own handler.

### Reply on the exact remote subscription

The `Subscribed` event carries a `PieceSender` for the stream the remote peer
opened. Save it for use outside the synchronous event callback.

```nim
let written = await sender.send(message)
```

Like `protocol.send(peer, topic, message)`, this returns an `LPResult[bool]`.
The sender shares the stream's write lock with other sends. If the subscription
ends before the write starts, it returns `ok(false)`, even if the peer has
already resubscribed. A failed write returns an error. Use the peer-based
method when any live subscription on that peer is suitable.

## Optional managed dissemination

To let Waggle reconcile pieces and forward updates, subscribe without a handler.
Choose one delivery mode per topic.

### Subscribe and publish

Topics are opaque byte sequences chosen by the application. Subscribing opens
receive streams on registered connections, including connections added later:

```nim
let topic = @[byte 1]
discard protocol.subscribe(topic).get()
```

To send an object, publish a `WaggleShard` describing its current state:

```nim
let sent = protocol.publish(topic, currentObjectSnapshot)
```

Handle the returned result: publication can fail when there are no subscribers,
the local state is invalid, or queues are full. A successful publication queues
transmissions; it does not confirm delivery to remote applications.

A published snapshot must include all pieces your application currently holds,
including pieces received from other peers. Keep that snapshot immutable. When
your state changes, publish a replacement.

To stop receiving a topic and discard its cached state:

```nim
discard await protocol.unsubscribe(topic)
```

### Define your object format

Waggle needs an application-defined `WaggleShard` and `WaggleMetadata` to decide
what to exchange. The [bit-set example](../tests/libp2p/protocols/waggle/utils.nim)
is a small implementation of both interfaces.

Implement these methods:

| Type | Method | Purpose |
| --- | --- | --- |
| `WaggleShard` | `objectId` | Identify the object the pieces belong to. |
| `WaggleShard` | `metadata` | Describe the object's available or wanted pieces. |
| `WaggleShard` | `actionFromMetadata` | Decide which pieces to send based on a peer's metadata. |
| `WaggleMetadata` | `clone` | Make an independent copy of the metadata. |
| `WaggleMetadata` | `bytes` | Encode metadata for transmission. |
| `WaggleMetadata` | `update` | Merge peer metadata, reporting whether it changed or rejecting invalid input. |

`metadata` and `clone` must return independent, non-nil snapshots, even when
no pieces are available.
The action returned by `actionFromMetadata` includes the pieces to send and the
peer metadata expected after sending them. Its `need` flag controls whether an
incoming message is passed to your application.

`PieceSend.peerMetadata` must be non-nil and describe the peer's state after
sending. Leave `WaggleAction.send` unset when there is no payload to send. A
present empty `pieces` payload remains present on the wire; its meaning belongs
to the application.

### Handle received pieces

The `onEvent` handler has this signature:

```nim
proc handleEvent(event: WaggleEvent) {.gcsafe, raises: [].}
```

For a `Received` event, validate the payload, integrate any useful pieces, then
publish a new snapshot. Waggle can only forward newly received pieces after your
application has integrated and republished them. A metadata-only event describes
the peer's state; it has no pieces to integrate. If it advertises an unknown
object, you can publish an empty snapshot to express what you need and begin
reconciliation.

The callback is synchronous and must not block. Calling `publish` from within
it is supported. Events identify the peer, connection, and topic:

| Event | Meaning |
| --- | --- |
| `ReceiveStreamOpened` | The local managed receiver wrote its subscription handshake. This does not acknowledge remote acceptance. |
| `ReceiveStreamClosed` | An opened local receiver ended and its stream was cleaned up, including on unsubscribe or stop. |
| `Received` | A message is available for the application to process. |
| `Subscribed` / `Unsubscribed` | A remote subscription opened or ended. Only `Subscribed` carries a `sender`. |
| `InvalidData` | A malformed message or unexpected subscriber write closed the offending stream. |
| `FullQueue` | A transmission could not enter a bounded queue. |
| `StreamFailed` | A stream operation failed, including local stream admission refusal or protocol negotiation rejection. |

On `Unsubscribed` and `ReceiveStreamClosed`, inspect `closeReason` and the
optional remote `resetCode`. A message without an object ID produces a
`Received` event without caching, automatic replies or advertisements.

Failed stream opens are reported, but are not retried automatically. Peer
penalties and retry policy belong to the application.

## How objects spread

`publish` keeps a snapshot in a per-topic LRU cache. For a new object, it sends to
a random subset of subscribers. For an updated object, it forwards missing pieces
to connections whose object state is already known.

Three settings control this work. Set them per topic with `setTopicConfig`:

| Setting | Default | Controls |
| --- | --- | --- |
| `publishFanout` | 50 | Initial transmissions to subscribers. Must be positive. |
| `forwardFanout` | 50 | Payload transmissions when forwarding updates to known peers. Must be positive. |
| `gossipFanout` | 50 | Additional metadata-only advertisements to connections with unknown object state. May be zero. |

Connections previously sent our metadata also receive changed metadata. These
observer updates continue even when `gossipFanout` is zero, and may carry no
payload. Receiving a message also triggers metadata advertisements to other
subscribers. There is no periodic heartbeat.

Publishing an unchanged snapshot can retry transmissions rejected by the local
queue or seed newly connected subscribers. Once queued, pieces are optimistically
treated as delivered; unchanged republication does not guarantee resending pieces
rejected by the remote application. Applications can express requests in metadata
and use their metadata update and action methods to select those pieces again.
Advertising metadata alone does not mark omitted pieces as delivered.
Each connection has its own subscriptions and peer state, including when several
connections belong to the same peer.

## Cache lifetime and cleanup

The `WaggleConfig.objectLifetime` setting defaults to five minutes and must be
positive. Local snapshots expire from their last publication. Peer views expire
from their creation or last received message. Reading a cache entry or sending
an advertisement does not renew its lifetime.

Expiry is lazy: entries are removed when their topic is accessed. An idle topic
may retain bounded expired allocations until its next access or protocol stop,
but expired snapshots are unavailable for reconciliation.

Use `removeObject(topic, objectId)` to forget a snapshot and its peer views
explicitly. It returns whether any state existed. Expiry and removal leave
already queued or in-flight transmissions alone and allow later republication.

Unsubscribe/resubscribe and connection closure clear the relevant peer views,
allowing a renewed subscription to synchronize again. Local unsubscribe also
removes the topic's cache.

Stopping Waggle unregisters its connection handlers, closes protocol streams,
waits for its tasks, and clears caches and peer views. Shared muxers stay open.
Local topic choices are retained; on restart, an attached protocol discovers
existing connections again. Remote peers must renew receive subscriptions that
were closed by the stop.

## Resource limits

`WaggleConfig` configures the following defaults:

| Resource | Default limit |
| --- | --- |
| Protobuf payload | 64 KiB |
| Topic ID | 1024 bytes |
| Streams and registered connections | 128 each |
| Streams per peer | 16 |
| Topic states (including local subscriptions) and topic configurations | 64 each |
| Cached objects per topic | 100 |
| Remote object views per topic and connection | 100 |
| Queued messages per connection, shared by its topic writers | 5000 |
| Queued protobuf bytes per connection | 4 MiB |

A busy topic can fill the shared queue. To limit its share on each connection,
set `TopicConfig.maxQueued` and/or `TopicConfig.maxQueuedBytes`. For example,
to limit a topic to 100 pending messages and 1 MiB per connection while keeping
the default fanout settings, use

```nim
var limits = WaggleConfig().defaultTopicConfig
limits.maxQueued = 100
limits.maxQueuedBytes = 1024 * 1024
discard protocol.setTopicConfig(topic, limits).get()
```

Zero (the default) leaves that dimension subject only to the connection limit.
Both limits exclude active writes. A full queue emits `FullQueue`. Limits apply
to new admissions and do not evict queued messages or reserve space for other
topics. Direct sends bypass the queues.

Use `protocol.capacity(connectionId, topic)` to check the remaining managed
queue slots and bytes. It returns `Opt[QueueCapacity]` and is empty when there
is no active writer for that subscription. The result reserves no space.

Subscriptions reserve a topic state until unsubscribe. Publishing without a local
subscription also uses a topic state. When the state limit is reached, empty
unsubscribed states are reclaimed, including states whose snapshots and peer
views have expired. If all slots are still in use, `subscribe` or `publish`
returns an error; a failed subscription leaves registration unchanged.

Pending stream opens and incoming handshakes count against stream limits. An
incoming subscription refused at admission is reset and emits `StreamFailed`,
with an empty topic because its handshake has not been read. An optional topic
whitelist rejects disallowed local and remote subscriptions.

These limits bound entry and queue counts. Your application must also bound
snapshot sizes and the work done by callbacks.

## Using Waggle without a Switch

For a manually upgraded transport stack, construct Waggle without `switch` and
register each running muxer with `protocol.addConnection(muxer)`. Route incoming
streams through a multistream selector containing the protocol.

The [managed protocol tests](../tests/libp2p/protocols/waggle/test_managed.nim)
include examples of registering connections directly. Most applications should
use the Switch constructor path shown above.

Events require a registered connection. Passing a switch to `Waggle.new`
registers connections automatically when the protocol starts. Mount it before
starting the switch. Managed topics subscribed before start are opened at start.
Repeating `subscribe(topic)` reopens finished receivers; failures are not retried
automatically. `subscribers(topic)` lists each peer once even when it has multiple
connections.

`subscribe(topic)` returns a `SubscriptionAttempt`. Its `added` field says whether
this call registered a new local topic. `blockedConnections` lists the connection
IDs denied by local stream limits. The topic remains registered, and other current
and future connections are still attempted. Validation failures return an error
without changing registration.

A failure handler can retry and check whether its event's `connectionId` remains
in `blockedConnections`. A connection absent from that list may still be opening;
negotiation and later stream failures arrive through events. Explicit admission
failures only appear in the report; automatic admission failures on new connections
or background reopening emit `StreamFailed`. This avoids recursive failure events
when a handler retries against an unchanged limit.

Events identify the peer, a nonzero `ConnectionId`, and the topic as `topicId`
(`TopicId`, an alias for opaque bytes). Direct streams without registration use
their message handler and returned Results.

## Direct stream API

Use the direct API when your application needs to manage streams and wire
messages itself. Open a stream with `await switch.dial(peerId, WaggleCodec)`
before passing it to `subscribe(stream, topic, handler)`:

| Operation | Behavior |
| --- | --- |
| `subscribe(stream, topic, handler)` | Owns a receive stream opened for `WaggleCodec` and runs until EOF, cancellation, or a returned error. |
| `subscribers(topic)` | Lists peers eligible to receive messages. |
| `send(peer, topic, message)` | Returns `ok(true)` after writing, or `ok(false)` if no writable subscription exists. Returns stream failures as errors; cancellation propagates. |

The mounted protocol handles incoming subscriptions. Each direct subscription's
future lasts for the subscription's lifetime; cancel and await it to unsubscribe
and complete stream cleanup, even when the protocol is stopped.

Direct subscriptions call their handler in wire order, applying backpressure
while it runs. Concurrent sends are serialized per stream without an internal
message queue. Bound outstanding send calls and apply your own write deadlines.
Failed or cancelled writes reset the stream because a partial frame may have
reached the peer. Cancellation while waiting for a write lock leaves another
caller's active write alone.

Direct sends bypass managed reconciliation. Use managed publishing for cached
objects rather than mixing direct sends with tracked state.

## Wire format and interoperability

The protocol still negotiates `/waggle/1.0`, but the previous field numbering
is incompatible. Upgrade peers together. The overlapping field numbers make
automatic detection unreliable.

Each frame starts with an unsigned varint length. The subscriber sends one
proto3 `TopicSubscription` with the topic in bytes field 1 (default empty).
Topics are limited to 1024 bytes. The handshake has its own 1027-byte limit,
independent of the object frame limit. The publisher sends `ObjectPieces`
frames on the same stream.

| Field | Optional bytes |
| --- | --- |
| 1 | Object ID |
| 2 | Piece metadata |
| 3 | Piece payload |

All fields preserve presence. In Nim, use `objectId: Opt.some(id)` to supply
an ID, including an empty one. A zero-length protobuf message has no fields
and is valid.

The subscriber sends no further data. A write-side FIN leaves the subscription
active. To unsubscribe, reset the stream with `0x8ef53bcf`. A publisher can
signal lack of interest with `0x8ef53bd0`. Yamux sends and receives codes.
Mplex sends an ordinary reset. QUIC sends the code in `RESET_STREAM` for
the send side and `STOP_SENDING` for the receive side. After a local FIN,
the peer still receives the code in `STOP_SENDING`.

For QUIC, `remoteResetCode` prefers the peer's `RESET_STREAM` code and
falls back to `STOP_SENDING`. Codes above the 32-bit libp2p range map
to `0x1008` (`CODE_OUT_OF_RANGE`).

For duplicate subscriptions on the same connection and topic, the highest
stream ID wins regardless of handshake completion order. If IDs are unavailable,
the existing subscription stays active. Stream limits apply before the handshake.
Opposite directions and separate connections are independent.

See the [interop guide](../interop/waggle/README.md) for the six cross-language
scenarios.

Nim tests cover reconciliation, duplicate suppression, queue pressure, cache
bounds and expiry, topic isolation, malformed messages, connection changes,
subscription renewal, and cleanup. A TCP/Noise/Mplex exchange test covers the
Switch constructor path. Rust interop covers wire exchange, managed
reconciliation, three-peer convergence, subscription renewal, reconnect, and
queue-full recovery over both TCP/Noise/Yamux and QUIC v1.
