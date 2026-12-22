// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Status Research & Development GmbH

use std::{
    collections::{HashMap, HashSet},
    fs,
    time::Duration,
};

use anyhow::{Context, bail, ensure};
use futures::StreamExt;
use libp2p::{
    PeerId, noise,
    swarm::{ConnectionId, SwarmEvent},
    tcp, yamux,
};
use waggle::{
    behaviour::{Behaviour, Event},
    config::Config,
    handler::{ObjectPieces, PieceSender, TopicEvent},
};

const RUST: u8 = b'R';
const NIM: u8 = b'N';

fn topic(index: u8) -> Vec<u8> {
    vec![0, 255, index]
}

struct Message {
    id: Vec<u8>,
    metadata: Vec<u8>,
    pieces: Option<Vec<u8>>,
}

const CASES: u8 = 5;

fn fixture(origin: u8, index: u8, case: u8) -> ObjectPieces {
    ObjectPieces {
        object_id: match case {
            3 => None,
            4 => Some(Vec::new().into()),
            _ => Some(vec![origin, index, case].into()),
        },
        metadata: match case {
            1 if origin == NIM => None,
            2 => Some(Vec::new().into()),
            3 | 4 => None,
            _ => Some(vec![0, 255, 1].into()),
        },
        pieces: match case {
            1 => Some((0..=255).collect::<Vec<u8>>().into()),
            2 => Some(Vec::new().into()),
            _ => None,
        },
    }
}

async fn listen(address_file: &str, topics: &[u8]) -> anyhow::Result<Peer> {
    let mut swarm = libp2p::SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )?
        .with_quic()
        .with_behaviour(|_| Behaviour::new(Config::default()))?
        .with_swarm_config(|config| config.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    let mut receivers = HashMap::new();
    for &index in topics {
        let id = topic(index);
        let receiver = swarm
            .behaviour_mut()
            .subscribe(id.clone())
            .context("duplicate topic")?;
        receivers.insert(id, receiver.boxed());
    }
    let address = match std::env::args().nth(3).as_deref() {
        Some("quic") => "/ip4/127.0.0.1/udp/0/quic-v1",
        None | Some("yamux") => "/ip4/127.0.0.1/tcp/0",
        Some(other) => bail!("unknown transport: {other}"),
    };
    swarm.listen_on(address.parse()?)?;

    loop {
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr { address, .. } => {
                let temporary = format!("{address_file}.tmp");
                fs::write(
                    &temporary,
                    format!("{address}/p2p/{}", swarm.local_peer_id()),
                )?;
                fs::rename(&temporary, address_file)?;
                return Ok(Peer {
                    swarm,
                    receivers,
                    senders: HashMap::new(),
                    known: HashMap::new(),
                });
            }
            SwarmEvent::ListenerError { error, .. } => bail!("listener error: {error}"),
            SwarmEvent::ListenerClosed {
                addresses, reason, ..
            } => {
                bail!("listener closed for {addresses:?}: {reason:?}")
            }
            event => eprintln!("waiting for listen address: {event:?}"),
        }
    }
}

struct Peer {
    swarm: libp2p::Swarm<Behaviour>,
    receivers: HashMap<Vec<u8>, futures::stream::BoxStream<'static, TopicEvent>>,
    senders: HashMap<(ConnectionId, Vec<u8>), PieceSender>,
    // The bitset fixtures reconcile a single object on the data topic.
    known: HashMap<ConnectionId, u8>,
}

#[derive(Debug)]
enum Update {
    Subscribed {
        peer_id: PeerId,
        topic_id: Vec<u8>,
    },
    Unsubscribed {
        reason: waggle::handler::UnsubscribeReason,
        peer_id: PeerId,
        topic_id: Vec<u8>,
    },
    Received {
        peer_id: PeerId,
        topic_id: Vec<u8>,
        received: ObjectPieces,
    },
    Disconnected {
        peer_id: PeerId,
        cause: String,
    },
}

impl Peer {
    fn broadcast(&self, topic_id: Vec<u8>, msg: Message) -> anyhow::Result<()> {
        let pieces = ObjectPieces {
            object_id: Some(msg.id.into()),
            metadata: Some(msg.metadata.into()),
            pieces: msg.pieces.map(Into::into),
        };
        self.send_pieces(topic_id, pieces)
    }

    fn send_pieces(&self, topic_id: Vec<u8>, pieces: ObjectPieces) -> anyhow::Result<()> {
        let mut sent = false;
        for ((_, id), sender) in &self.senders {
            if *id == topic_id {
                sender.try_send(pieces.clone())?;
                sent = true;
            }
        }
        ensure!(sent, "no subscriber for {topic_id:?}");
        Ok(())
    }

    fn reconcile(&mut self, have: u8) -> anyhow::Result<()> {
        for ((conn, id), sender) in &self.senders {
            if *id != topic(1) {
                continue;
            }
            let known = self.known.entry(*conn).or_default();
            let missing = have & !*known;
            sender.try_send(ObjectPieces {
                object_id: Some(vec![1].into()),
                metadata: Some(vec![have].into()),
                pieces: (missing != 0).then(|| vec![missing].into()),
            })?;
            *known |= missing;
        }
        Ok(())
    }

    async fn next(&mut self) -> anyhow::Result<Update> {
        loop {
            let topics = self
                .receivers
                .iter_mut()
                .map(|(id, receiver)| Box::pin(async move { (id.clone(), receiver.next().await) }));
            tokio::select! {
                event = self.swarm.select_next_some() => match event {
                    SwarmEvent::Behaviour(Event::Subscribed { peer_id, topic_id, connection_id, sender }) => {
                        let old = self.senders.insert((connection_id, topic_id.clone()), sender);
                        ensure!(old.is_none(), "duplicate subscription");
                        return Ok(Update::Subscribed { peer_id, topic_id });
                    }
                    SwarmEvent::Behaviour(Event::Unsubscribed { peer_id, topic_id, connection_id, reason }) => {
                        self.senders.remove(&(connection_id, topic_id.clone()));
                        return Ok(Update::Unsubscribed { peer_id, topic_id, reason });
                    }
                    SwarmEvent::ConnectionClosed { peer_id, cause, .. } => {
                        return Ok(Update::Disconnected { peer_id, cause: format!("{cause:?}") });
                    }
                    event => eprintln!("skipped swarm event: {event:?}"),
                },
                ((topic_id, event), _, _) = futures::future::select_all(topics) => {
                    if let TopicEvent::Pieces { peer_id, connection_id, pieces } = event.context("topic closed")? {
                        if topic_id == topic(1) && pieces.object_id.as_deref() == Some(&[1][..])
                            && let Some(meta) = &pieces.metadata
                        {
                            ensure!(meta.len() == 1 && meta[0] <= 7, "invalid bitset");
                            *self.known.entry(connection_id).or_default() |= meta[0];
                        }
                        return Ok(Update::Received { peer_id, topic_id, received: pieces });
                    }
                }
            }
        }
    }
}

async fn run(address_file: &str) -> anyhow::Result<()> {
    let mut peer = listen(address_file, &[0, 1]).await?;
    let mut subscriptions = HashSet::new();
    let mut received = [0u8; 2];
    let mut remote = None;
    loop {
        match peer.next().await? {
            Update::Subscribed { peer_id, topic_id } => {
                ensure!(
                    remote.is_none_or(|peer| peer == peer_id),
                    "unexpected subscriber"
                );
                remote = Some(peer_id);
                let index = *topic_id.last().context("empty topic")?;
                ensure!(
                    index < 2 && topic_id == topic(index),
                    "wrong subscription topic"
                );
                ensure!(subscriptions.insert(index), "duplicate subscription");
                for case in 0..CASES {
                    peer.send_pieces(topic_id.clone(), fixture(RUST, index, case))?;
                }
            }
            Update::Received {
                peer_id,
                topic_id,
                received: msg,
            } => {
                ensure!(Some(peer_id) == remote, "unexpected sender");
                if msg.object_id.as_deref() == Some(&[NIM, 255][..]) {
                    ensure!(received == [CASES; 2], "ack before all Nim messages");
                    ensure!(
                        topic_id == topic(0)
                            && msg.metadata.is_none()
                            && msg.pieces.as_deref() == Some(&[1][..]),
                        "invalid final ack"
                    );
                    println!(
                        "Rust verified 10 Nim messages across 2 topics and the final acknowledgement"
                    );
                    return Ok(());
                }
                let index = *topic_id.last().context("empty topic")?;
                ensure!(index < 2 && topic_id == topic(index), "wrong topic");
                let case = &mut received[index as usize];
                ensure!(
                    *case < CASES && msg == fixture(NIM, index, *case),
                    "wrong or duplicate frame"
                );
                *case += 1;
                if received == [CASES; 2] {
                    peer.broadcast(
                        topic(0),
                        Message {
                            id: vec![RUST, 255],
                            metadata: vec![],
                            pieces: Some(vec![1]),
                        },
                    )?;
                }
            }
            Update::Disconnected { cause, .. } => {
                bail!("connection closed before final ack: {cause}")
            }
            event => eprintln!("unhandled wire event: {event:?}"),
        }
    }
}

async fn reconcile(address_file: &str) -> anyhow::Result<()> {
    let mut peer = listen(address_file, &[1]).await?;
    let mut have = 2;
    let mut deliveries = 0;
    let mut remote = None;
    loop {
        match peer.next().await? {
            Update::Subscribed { peer_id, topic_id } => {
                ensure!(
                    remote.is_none() && topic_id == topic(1),
                    "unexpected subscription"
                );
                remote = Some(peer_id);
                peer.reconcile(have)?;
            }
            Update::Received {
                peer_id,
                topic_id,
                received: msg,
            } => {
                let id = msg
                    .object_id
                    .as_deref()
                    .context("missing fixture object id")?;
                ensure!(
                    remote == Some(peer_id) && topic_id == topic(1),
                    "unexpected sender or topic"
                );
                if id == [NIM, 255] {
                    ensure!(have == 3 && deliveries == 1, "incomplete reconstruction");
                    ensure!(
                        msg.metadata.as_deref() == Some(&[3][..])
                            && msg.pieces.as_deref() == Some(&[3][..]),
                        "invalid final ack"
                    );
                    println!(
                        "Rust reconciled complementary pieces with Nim; duplicate payload suppressed"
                    );
                    return Ok(());
                }
                ensure!(id == [1], "invalid object ID");
                if let Some(body) = msg.pieces {
                    ensure!(body.as_ref() == [1], "expected only the missing piece");
                    deliveries += 1;
                    ensure!(deliveries == 1, "duplicate application delivery");
                    have |= body[0];
                    peer.reconcile(have)?;
                    peer.broadcast(
                        topic(1),
                        Message {
                            id: vec![RUST, 255],
                            metadata: vec![have],
                            pieces: Some(vec![have]),
                        },
                    )?;
                }
            }
            Update::Disconnected { cause, .. } => bail!("early close: {cause}"),
            event => eprintln!("unhandled reconcile event: {event:?}"),
        }
    }
}

async fn topology(address_file: &str) -> anyhow::Result<()> {
    let mut peer = listen(address_file, &[0, 1]).await?;
    let mut have = 2;
    let mut data_subscribers = HashSet::new();
    let mut control_subscribers = HashSet::new();
    let mut started = false;
    let mut ready = HashSet::new();
    let mut acknowledgements = HashSet::new();

    loop {
        match peer.next().await? {
            Update::Subscribed { peer_id, topic_id } => {
                ensure!(topic_id == topic(0) || topic_id == topic(1), "wrong topic");
                if topic_id == topic(0) {
                    control_subscribers.insert(peer_id);
                } else {
                    ensure!(data_subscribers.insert(peer_id), "duplicate subscription");
                    ensure!(data_subscribers.len() <= 2, "too many peers");
                }

                if !started && data_subscribers.len() == 2 && control_subscribers.len() == 2 {
                    started = true;
                    peer.reconcile(have)?;
                    peer.broadcast(
                        topic(0),
                        Message {
                            id: vec![RUST, 1],
                            metadata: vec![],
                            pieces: Some(vec![1]),
                        },
                    )?;
                }
            }
            Update::Unsubscribed {
                peer_id, topic_id, ..
            } => {
                if topic_id == topic(1) {
                    data_subscribers.remove(&peer_id);
                }
            }
            Update::Received {
                peer_id,
                topic_id,
                received: msg,
            } => {
                let id = msg
                    .object_id
                    .as_deref()
                    .context("missing fixture object id")?;
                if topic_id == topic(0) {
                    ensure!(
                        have == 7 && msg.pieces.as_deref() == Some(&[7][..]),
                        "premature confirmation"
                    );
                    ensure!(
                        id.len() >= 2 && id[0] == NIM && [1, 4].contains(&id[1]),
                        "invalid control object"
                    );
                    if id.len() == 2 {
                        ensure!(ready.insert(peer_id), "duplicate ready");
                        if ready.len() == 2 {
                            peer.broadcast(
                                topic(0),
                                Message {
                                    id: vec![RUST, 255],
                                    metadata: vec![],
                                    pieces: Some(vec![7]),
                                },
                            )?;
                        }
                    } else {
                        ensure!(
                            id.len() == 3 && id[2] == 255 && ready.len() == 2,
                            "invalid final ack"
                        );
                        ensure!(acknowledgements.insert(peer_id), "duplicate ack");
                        if acknowledgements.len() == 2 {
                            println!(
                                "Rust relayed complementary pieces between two Nim peers; all three reconstructed 7"
                            );
                            return Ok(());
                        }
                    }
                } else {
                    ensure!(topic_id == topic(1) && id == [1], "unexpected data");
                    if let Some(body) = msg.pieces {
                        ensure!(
                            body.len() == 1 && body[0] <= 7 && body[0] & !have != 0,
                            "duplicate or invalid pieces"
                        );
                        have |= body[0];
                        peer.reconcile(have)?;
                    }
                }
            }
            Update::Disconnected { .. } => bail!("unexpected disconnect"),
        }
    }
}

async fn lifecycle(address_file: &str) -> anyhow::Result<()> {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Phase {
        AwaitingSubscription,
        Initial,
        Resubscribed,
        Reconnected,
    }

    let mut peer = listen(address_file, &[0, 1]).await?;
    let mut data_subscribers = HashSet::new();
    let mut phase = Phase::AwaitingSubscription;
    let mut unsubscribed = false;
    let mut closed = false;
    let mut identity = None;

    loop {
        match peer.next().await? {
            Update::Subscribed { peer_id, topic_id } => {
                ensure!(topic_id == topic(0) || topic_id == topic(1), "wrong topic");
                if topic_id == topic(1) {
                    ensure!(data_subscribers.insert(peer_id), "duplicate subscription");
                    ensure!(
                        identity.is_none_or(|id| id == peer_id),
                        "identity changed on reconnect"
                    );
                    identity = Some(peer_id);
                    phase = match phase {
                        Phase::AwaitingSubscription => Phase::Initial,
                        Phase::Initial => {
                            ensure!(unsubscribed, "resubscribed before close");
                            Phase::Resubscribed
                        }
                        Phase::Resubscribed => {
                            ensure!(closed, "expected a new connection");
                            Phase::Reconnected
                        }
                        Phase::Reconnected => bail!("too many subscriptions"),
                    };
                    peer.broadcast(
                        topic(1),
                        Message {
                            id: vec![1],
                            metadata: vec![phase as u8],
                            pieces: Some(vec![phase as u8]),
                        },
                    )?;
                }
            }
            Update::Unsubscribed {
                peer_id,
                topic_id,
                reason,
            } => {
                if topic_id == topic(1) {
                    ensure!(Some(peer_id) == identity, "unexpected unsubscribe sender");
                    data_subscribers.remove(&peer_id);
                    if phase == Phase::Initial {
                        ensure!(
                            matches!(reason, waggle::handler::UnsubscribeReason::Unsubscribed),
                            "unexpected reset: {reason:?}"
                        );
                        ensure!(!unsubscribed, "duplicate unsubscribe");
                        unsubscribed = true;
                        peer.broadcast(
                            topic(0),
                            Message {
                                id: vec![RUST, 0],
                                metadata: vec![],
                                pieces: Some(vec![1]),
                            },
                        )?;
                    }
                }
            }
            Update::Received {
                peer_id,
                topic_id,
                received: msg,
            } => {
                let id = msg
                    .object_id
                    .as_deref()
                    .context("missing fixture object id")?;
                ensure!(Some(peer_id) == identity, "unexpected sender");
                ensure!(topic_id == topic(0), "unexpected data");
                if id == [NIM, 0] {
                    ensure!(
                        phase == Phase::Initial && msg.pieces.as_deref() == Some(&[1][..]),
                        "invalid unsubscribe request"
                    );
                    drop(
                        peer.receivers
                            .remove(&topic(1))
                            .context("already unsubscribed")?,
                    );
                    continue;
                }
                if id == [NIM, 1] {
                    ensure!(
                        phase == Phase::Initial && msg.pieces.as_deref() == Some(&[1][..]),
                        "invalid resubscribe request"
                    );
                    let receiver = peer
                        .swarm
                        .behaviour_mut()
                        .subscribe(topic(1))
                        .context("failed to resubscribe")?;
                    peer.receivers.insert(topic(1), receiver.boxed());
                    continue;
                }
                ensure!(
                    phase == Phase::Reconnected && closed && unsubscribed,
                    "lifecycle incomplete: sender={peer_id}, identity={identity:?}, phase={phase:?}, closed={closed}, unsubscribed={unsubscribed}"
                );
                ensure!(
                    id == [NIM, 255] && msg.pieces.as_deref() == Some(&[3][..]),
                    "invalid ack"
                );
                println!(
                    "Rust verified unsubscribe/resubscribe and reconnect with the same Nim identity"
                );
                return Ok(());
            }
            Update::Disconnected { peer_id, cause, .. } => {
                ensure!(
                    phase == Phase::Resubscribed && Some(peer_id) == identity && !closed,
                    "unexpected disconnect: peer={peer_id}, identity={identity:?}, phase={phase:?}, closed={closed}, unsubscribed={unsubscribed}, cause={cause}"
                );
                closed = true;
                data_subscribers.remove(&peer_id);
            }
        }
    }
}

async fn pressure(address_file: &str) -> anyhow::Result<()> {
    let mut peer = listen(address_file, &[0, 1]).await?;
    let mut data_subscribers = HashSet::new();
    let mut control_subscribers = HashSet::new();
    let mut started = false;
    let mut phase = 0u8;
    let mut remote = None;

    loop {
        match peer.next().await? {
            Update::Subscribed { peer_id, topic_id } => {
                ensure!(
                    remote.is_none_or(|peer| peer == peer_id),
                    "unexpected subscriber"
                );
                remote = Some(peer_id);
                ensure!(topic_id == topic(0) || topic_id == topic(1), "wrong topic");
                if topic_id == topic(0) {
                    control_subscribers.insert(peer_id);
                } else {
                    ensure!(data_subscribers.insert(peer_id), "duplicate subscription");
                }

                if !started && data_subscribers.len() == 1 && control_subscribers.len() == 1 {
                    started = true;
                    peer.broadcast(
                        topic(0),
                        Message {
                            id: vec![RUST, 0],
                            metadata: vec![],
                            pieces: Some(vec![0]),
                        },
                    )?;
                }
            }
            Update::Unsubscribed {
                peer_id, topic_id, ..
            } => {
                if topic_id == topic(1) {
                    data_subscribers.remove(&peer_id);
                }
            }
            Update::Received {
                peer_id,
                topic_id,
                received: msg,
            } => {
                let id = msg
                    .object_id
                    .as_deref()
                    .context("missing fixture object id")?;
                ensure!(Some(peer_id) == remote, "unexpected sender");
                if topic_id == topic(0) {
                    ensure!(
                        phase == 2 && id == [NIM, 255] && msg.pieces.as_deref() == Some(&[2][..]),
                        "invalid pressure ack"
                    );
                    println!(
                        "Rust verified both payloads after Nim queue saturation and unchanged-snapshot retry"
                    );
                    return Ok(());
                }

                ensure!(
                    started
                        && phase < 2
                        && topic_id == topic(1)
                        && id == [phase + 1]
                        && msg.metadata.as_deref() == Some(&[1][..])
                        && msg.pieces.as_deref() == Some(&[1][..]),
                    "invalid pressure payload or duplicate"
                );
                phase += 1;
                peer.broadcast(
                    topic(0),
                    Message {
                        id: vec![RUST, phase],
                        metadata: vec![],
                        pieces: Some(vec![phase]),
                    },
                )?;
            }
            Update::Disconnected { .. } => bail!("unexpected disconnect"),
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let path = std::env::args()
        .nth(1)
        .context("usage: waggle-interop-peer <address-file>")?;
    let mode = std::env::args().nth(2);
    let scenario = async {
        match mode.as_deref() {
            None | Some("wire" | "raw") => run(&path).await,
            Some("reconcile") => reconcile(&path).await,
            Some("topology") => topology(&path).await,
            Some("lifecycle") => lifecycle(&path).await,
            Some("pressure") => pressure(&path).await,
            Some(scenario) => bail!("unknown scenario: {scenario}"),
        }
    };
    tokio::time::timeout(Duration::from_secs(60), scenario)
        .await
        .context("Waggle scenario did not complete within 60 seconds")??;
    Ok(())
}
