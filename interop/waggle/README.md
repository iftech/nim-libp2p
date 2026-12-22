# Waggle Nim/Rust interoperability

This suite checks that Nim and Rust peers can exchange Waggle messages and
reconcile pieces of an object. It runs six scenarios over each of two transports,
TCP/Noise/Yamux and QUIC v1. Both peers must complete successfully for a
scenario to pass.

The Rust peer imports the unmodified [`sigp/waggle`](https://github.com/sigp/waggle-rs)
implementation at commit `eefbdbd5441dd5dc34c67b70c0fc5fa8534be321`. The code in
this directory provides the test fixtures, coordination, and assertions.

## Run the suite

Install Nim, Rust 1.98.1, and Python 3, then configure the repository's Nim
dependencies with `make setup`. CI uses Nim 2.2.14.
The QUIC scenarios require the stream reset API from
[nim-lsquic #194](https://github.com/iftech/nim-lsquic/pull/194).
The dependency pin includes the corresponding LSQUIC submodule.

From the repository root, build both peers and run them together:

```sh
(cd interop/waggle/rust-peer && cargo build --locked)
nim c --threads:on -d:chronicles_log_level=WARN interop/waggle/nim-peer/src/peer.nim
python3 interop/waggle/run.py
```

Running Cargo from `rust-peer` lets `rust-toolchain.toml` select the pinned
compiler. From the repository root, Cargo needs an explicit `+1.98.1` override.

The runner prints twelve success messages. Each transport runs `wire`, `raw`,
`reconcile`, `topology`, `lifecycle` and `pressure`. Unknown messages, duplicates, incorrect contents,
premature exits, and timeouts fail the run.

[`rust-toolchain.toml`](rust-peer/rust-toolchain.toml) selects Rust 1.98.1, and
`Cargo.lock` pins the transitive dependencies, including the protobuf framing
codec. To match [Waggle PR #3](https://github.com/sigp/waggle-rs/pull/3),
[Cargo.toml](rust-peer/Cargo.toml) pins dknopik/rust-libp2p at `f2cdd39`
and patches rust-yamux to `057584b` for coded resets.

## What each scenario verifies

| Scenario | What happens | What must pass |
| --- | --- | --- |
| `wire` | Nim and Rust each send ten messages across two binary topics. | Topic isolation, object IDs, optional fields, and payload bytes match exactly. |
| `raw` | The same fixtures run through Nim’s raw managed subscriptions and subscription-scoped senders. | Every frame matches the direct wire scenario on its original topic. |
| `reconcile` | Nim and Rust start with complementary pieces of one object. | Both reconstruct the object, receiving only their missing piece without duplicate delivery. |
| `topology` | Two Nim peers connect through a Rust relay, with one different piece at each of the three peers. | All three reconstruct the complete object by integrating and republishing pieces. |
| `lifecycle` | Rust drops and renews its idle data subscription. Nim then unsubscribes, resubscribes and reconnects with the same identity. | Each peer observes the other’s unsubscribe code without a data write. Nim receives the expected updates. |
| `pressure` | Nim's queue holds one message. It publishes two objects, then retries the rejected second snapshot after the first is acknowledged. | The second publication reports a full queue; Rust later receives both payloads exactly once. |

Each scenario exchanges acknowledgements before reporting success. For example,
in `wire`, Rust confirms receipt of all ten Nim messages. Nim then checks that
confirmation and all ten Rust messages before sending the final acknowledgement.
A peer cannot pass merely by sending its own messages.

### Wire fixtures

The `wire` and `raw` scenarios send five frames on each topic:

- **Metadata only:** opaque binary object IDs and metadata, with no payload.
- **Binary payload:** 256 bytes, requiring a multi-byte frame length. Nim omits
  metadata on this message; the Rust fixture includes metadata.
- **Empty fields:** metadata and payload are present but empty, checking that
  empty fields remain distinct from absent fields.
- **Absent fields** encode a zero-length message.
- **Empty object ID** encodes a present zero-length ID with no other fields.

Nonempty fixture IDs and control messages use `R` and `N` prefixes in their object IDs
to distinguish Rust- and Nim-originated messages. These are test conventions;
Waggle treats object IDs as opaque bytes. The Nim names and byte values live in
[`constants.nim`](nim-peer/src/constants.nim) and match the Rust fixtures.

### Rust fixture behavior

The Rust peer consumes Waggle's topic receivers and sends through each remote
subscription's `PieceSender`. The fixture tracks known bits per connection for
the reconciliation and topology scenarios. It sends only missing pieces and
advertises the updated bitset. Topology starts after both Nim peers have
subscribed to both topics.

Lifecycle uses the control topic to coordinate dropping and recreating the Rust
data receiver. Nim must observe the unsubscribe before it requests renewal.
Both peers verify the unsubscribe reason over each transport. Neither side
probes the idle data stream with a write.

These scenarios verify the coordinated exchanges described above. They do not
establish metadata-only gossip recovery under constrained payload fanout.

## How the peers run

Each Nim peer selects its transport from the Rust listen address, passes its Switch to
`Waggle.new(switch = switch, ...)`, mounts Waggle, and starts the switch.
Connections, reconnects, and shutdown use the Switch APIs.

The `wire` scenario uses `switch.dial` to open direct subscription streams.
The `raw` scenario lets Waggle manage the streams and awaits an application
handler on each incoming frame. Both wait for the Rust fixtures on both topics
before replying because the two subscription directions open independently.
The remaining scenarios use managed reconciliation. Control acknowledgements
use direct sends.

The runner starts fresh peer processes for every scenario:

1. Rust listens on IPv4 loopback using TCP or QUIC over UDP and writes its address and
   peer ID to a temporary file.
2. Once the address is ready, the runner starts the Nim peer, or two Nim peers for
   `topology`. Each connects to Rust and opens its subscriptions; Rust also opens
   subscriptions on the same connection.
3. The peers exchange and validate messages. The runner checks both exit codes.
4. The runner prints the Rust log, removes temporary files, and stops any
   surviving peer processes on success or failure.

Rust readiness has a 20-second deadline. Each peer has a 60-second exchange
deadline, and the runner also bounds its subprocess waits. Ports and identities
are generated for each run; no startup sleeps are required.

## Where to find the code

| File | Purpose |
| --- | --- |
| [`run.py`](run.py) | Starts peers, enforces deadlines, and collects results. |
| [`peer.nim`](nim-peer/src/peer.nim) | Nim entry point and wire fixtures. |
| [`managed.nim`](nim-peer/src/managed.nim) | Nim reconciliation scenario. |
| [`network.nim`](nim-peer/src/network.nim) | Nim topology, lifecycle, and queue-pressure scenarios. |
| [`main.rs`](rust-peer/src/main.rs) | Rust fixtures and a separate handler for each scenario, with shared swarm setup. |

The `run-waggle-interop` job in
[`.github/workflows/interop.yml`](../../.github/workflows/interop.yml) runs this
suite in CI. For the application API, see the [Waggle guide](../../docs/waggle.md).
