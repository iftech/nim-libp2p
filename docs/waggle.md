# Experimental Waggle dissemination

Waggle exchanges pieces of an object between peers subscribed to a topic. Each
peer advertises which pieces it has or needs, so other peers can send useful
pieces instead of repeatedly sending the whole object.

Applications define what an object and its pieces mean. Waggle manages topic
streams, tracks peer state, and queues pieces for transmission. Your application
validates received pieces, combines them, and publishes its updated state.
Erasure coding, signing, peer discovery, and peer scoring are application
responsibilities.

Waggle is optional: import and mount it to enable it on a switch. The protocol
and API are experimental and may change. This implementation follows
[specs#732](https://github.com/libp2p/specs/pull/732) at revision `9328b68` and is
tested against a [pinned Rust implementation](../interop/waggle/README.md).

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
| `Received` | A message is available for the application to process. |
| `Subscribed` / `Unsubscribed` | A remote subscription opened or ended. |
| `InvalidData` | A malformed message or unexpected subscriber write closed the offending stream. |
| `FullQueue` | A transmission could not enter a bounded queue. |
| `StreamFailed` | A stream operation failed, including local stream admission refusal or protocol negotiation rejection. |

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

Publishing an unchanged snapshot can retry rejected transmissions or seed newly
connected subscribers. Peer state advances only after a message enters its
queue; advertising metadata alone does not mark omitted pieces as delivered.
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

## Applications that own their dissemination

Managed publishing suits objects whose pieces merge as snapshots. An application
with its own request and serve rules can instead queue messages itself with
`enqueue(connectionId, topic, message)`, list reachable connections with
`subscriberConnections(topic)`, and read a connection's backlog with
`queued(connectionId)`. Such messages bypass the reconciliation state, so do not
mix them with `publish` on the same topic. [WOOF](woof.md) is built this way.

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

The protocol negotiates `/waggle/1.0`. Each frame contains an unsigned varint
length followed by a protobuf message. The subscriber opens a stream and sends
one `TopicSubscription` with the topic in required bytes field 1. The remote
then sends `ObjectPieces` messages back on that stream:

| Field | Contents | Required? |
| --- | --- | --- |
| 2 | Object ID bytes | Yes |
| 3 | Piece metadata bytes | No |
| 4 | Piece payload bytes | No |

Absent optional fields differ from present, empty byte strings. Topic and object
IDs are opaque bytes and may be empty. Unknown protobuf fields are ignored;
missing required fields and malformed messages are rejected.

The subscriber sends no more bytes after the handshake. Closing or cancelling
its subscription ends it; reopening requires a new stream and handshake. Two
peers wanting mutual delivery each open their own subscription stream.

Framing and stream direction remain provisional in the draft. This
implementation follows the pinned Rust implementation described in the
[interop guide](../interop/waggle/README.md), which also explains how to run the
five cross-language scenarios.

Nim tests cover reconciliation, duplicate suppression, queue pressure, cache
bounds and expiry, topic isolation, malformed messages, connection changes,
subscription renewal, and cleanup. A TCP/Noise/Mplex exchange test covers the
Switch constructor path. Rust interop covers wire exchange, managed
reconciliation, three-peer convergence, subscription renewal, reconnect, and
queue-full recovery through switches configured with TCP, Noise, and Yamux.
