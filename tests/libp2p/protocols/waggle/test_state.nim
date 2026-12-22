# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos
import ./utils
import ../../../../libp2p/protocols/waggle/state
import ../../../tools/[unittest, crypto]

const
  topic = @[byte 1]
  firstPiece = 0b001
  secondPiece = 0b010
  thirdPiece = 0b100
  # BitShard and its BitMetadata track three pieces, so both reject metadata naming a fourth
  fourthPiece = 0b1000
  invalidBitMetadata = "invalid bit metadata"

suite "Waggle reconciliation state":
  test "reconciliation sends only missing pieces and suppresses repeated metadata":
    let state = WaggleState.new(10, 2)
    let peer = PeerId.random()
    check state.store(topic, BitShard(id: @[byte 1], have: 3)).get()
    let tx = state.prepare(topic, 1, peer, @[byte 1]).get().get()
    check tx.message.pieces == Opt.some(@[byte 3])
    check tx.message.piecesMetadata == Opt.some(@[byte 3])
    tx.commit()
    check state.prepare(topic, 1, peer, @[byte 1]).get().isNone
    check state.store(topic, BitShard(id: @[byte 1], have: 7)).get()
    let next = state.prepare(topic, 1, peer, @[byte 1]).get().get()
    check next.message.pieces == Opt.some(@[byte 4])
    check next.message.piecesMetadata == Opt.some(@[byte 7])

  test "metadata gossip does not mark omitted pieces as sent":
    let state = WaggleState.new(10, 2)
    let peer = PeerId.random()
    discard state.store(topic, BitShard(id: @[byte 1], have: 7)).get()
    let gossip =
      state.prepare(topic, 1, peer, @[byte 1], metadataOnly = true).get().get()
    check gossip.message.pieces.isNone
    gossip.commit()
    let pieces = state.prepare(topic, 1, peer, @[byte 1]).get().get()
    check pieces.message.pieces == Opt.some(@[byte 7])
    check pieces.message.piecesMetadata.isNone

  test "incoming metadata selects replies and controls application delivery":
    let state = WaggleState.new(10, 2)
    let peer = PeerId.random()
    discard state.store(topic, BitShard(id: @[byte 1], have: 3)).get()
    let incoming = ObjectPieces(
      objectId: Opt.some(@[byte 1]),
      piecesMetadata: Opt.some(@[byte 5]),
      pieces: Opt.some(@[byte 4]),
    )
    let action = state.received(topic, 1, peer, incoming).get()
    check action.emit
    check action.reply.get().message.pieces == Opt.some(@[byte 2])
    check not state.peerView(topic, 1, @[byte 1]).advertised
    action.reply.get().commit()
    check state.peerView(topic, 1, @[byte 1]).advertised
    check not state
      .received(
        topic,
        1,
        peer,
        ObjectPieces(objectId: Opt.some(@[byte 1]), piecesMetadata: Opt.some(@[byte 5])),
      )
      .get().active

  test "unknown objects are surfaced and duplicate advertisements suppressed":
    let state = WaggleState.new(2, 1)
    let peer = PeerId.random()
    let msg =
      ObjectPieces(objectId: Opt.some(@[byte 1]), piecesMetadata: Opt.some(@[byte 1]))
    check state.received(topic, 1, peer, msg).get().emit
    check not state.received(topic, 1, peer, msg).get().active
    let payload =
      ObjectPieces(objectId: Opt.some(@[byte 1]), pieces: Opt.some(@[byte 1]))
    check state.received(topic, 1, peer, payload).get().emit
    check state.received(@[byte 2], 1, peer, msg).isErr

  test "LRU eviction and remote view bounds release state":
    let state = WaggleState.new(2, 2)
    let peer = PeerId.random()
    for id in 1.byte .. 2.byte:
      discard state.store(topic, BitShard(id: @[id], have: 1)).get()
    discard state.prepare(topic, 1, peer, @[byte 1]).get()
    discard state.store(topic, BitShard(id: @[byte 3], have: 1)).get()
    check state.cachedObjects(topic) == 2
    check state.prepare(topic, 1, peer, @[byte 2]).get().isNone
    for id in 1.byte .. 10.byte:
      discard state
        .received(
          topic,
          2,
          peer,
          ObjectPieces(objectId: Opt.some(@[id]), piecesMetadata: Opt.some(@[byte 1])),
        )
        .get()
    check state.trackedObjects(topic, 2) == 2
    state.removeConnection(2)
    check state.trackedObjects(topic, 2) == 0
    state.removeTopic(topic)
    check state.cachedObjects(topic) == 0
    check state.trackedObjects(topic, 1) == 0

  test "invalid metadata is rejected without advancing tracked state":
    let state = WaggleState.new(2, 1)
    let peer = PeerId.random()
    discard state.store(topic, BitShard(id: @[byte 1], have: 1)).get()
    state.prepare(topic, 1, peer, @[byte 1]).get().get().commit()
    check state.received(
      topic,
      1,
      peer,
      ObjectPieces(objectId: Opt.some(@[byte 1]), piecesMetadata: Opt.some(@[byte 255])),
    ).isErr
    check state.prepare(topic, 1, peer, @[byte 1]).get().isNone

  test "invalid metadata does not refresh expiry but valid duplicates do":
    let lifetime = 10.seconds
    let peer = PeerId.random()
    let now = Moment.now()
    for valid in [false, true]:
      let state = WaggleState.new(2, 1, lifetime)
      let objectId = @[byte 1]
      discard state.store(topic, BitShard(id: objectId, have: 1), now).get()
      state.prepare(topic, 1, peer, objectId, now = now).get().get().commit()
      let received = state.received(
        topic,
        1,
        peer,
        ObjectPieces(
          objectId: Opt.some(objectId),
          piecesMetadata: Opt.some(@[if valid: 1.byte else: 255.byte]),
        ),
        now + 9.seconds,
      )
      check received.isOk == valid
      check state.peerView(topic, 1, objectId, now + lifetime).known == valid
      check not state.peerView(topic, 1, objectId, now + 9.seconds + lifetime).known

  test "local reads refresh eviction order":
    let state = WaggleState.new(2, 1)
    let peer = PeerId.random()
    discard state.store(topic, BitShard(id: @[byte 1], have: 1)).get()
    discard state.store(topic, BitShard(id: @[byte 2], have: 1)).get()
    check state.prepare(topic, 1, peer, @[byte 1]).get().isSome
    discard state.store(topic, BitShard(id: @[byte 3], have: 1)).get()
    check state.prepare(topic, 1, peer, @[byte 2]).get().isNone
    check state.prepare(topic, 1, peer, @[byte 1]).get().isSome
    check state.prepare(topic, 1, peer, @[byte 3]).get().isSome

  test "replacing a full cache entry refreshes eviction order":
    let state = WaggleState.new(2, 1)
    let peer = PeerId.random()
    discard state.store(topic, BitShard(id: @[byte 1], have: 1)).get()
    discard state.store(topic, BitShard(id: @[byte 2], have: 1)).get()
    check state.store(topic, BitShard(id: @[byte 1], have: 3)).get()
    check state.prepare(topic, 1, peer, @[byte 2]).get().isSome
    discard state.store(topic, BitShard(id: @[byte 1], have: 3)).get()
    discard state.store(topic, BitShard(id: @[byte 3], have: 1)).get()
    check state.prepare(topic, 1, peer, @[byte 2]).get().isNone
    check state.prepare(topic, 1, peer, @[byte 1]).get().get().message.pieces ==
      Opt.some(@[byte 3])
    check state.prepare(topic, 1, peer, @[byte 3]).get().isSome

  test "duplicate remote advertisements refresh eviction order":
    let state = WaggleState.new(2, 1)
    let peer = PeerId.random()
    let first =
      ObjectPieces(objectId: Opt.some(@[byte 1]), piecesMetadata: Opt.some(@[byte 1]))
    let second =
      ObjectPieces(objectId: Opt.some(@[byte 2]), piecesMetadata: Opt.some(@[byte 1]))
    let third =
      ObjectPieces(objectId: Opt.some(@[byte 3]), piecesMetadata: Opt.some(@[byte 1]))
    check state.received(topic, 1, peer, first).get().active
    check state.received(topic, 1, peer, second).get().active
    check not state.received(topic, 1, peer, first).get().active
    check state.received(topic, 1, peer, third).get().active
    check state.peerView(topic, 1, first.objectId.get()).known
    check not state.peerView(topic, 1, second.objectId.get()).known
    check state.peerView(topic, 1, third.objectId.get()).known

  test "both bit metadata consumers reject invalid encodings":
    let metadata = BitMetadata(have: 1)
    let shard = BitShard(id: @[byte 1], have: 1)
    let peer = PeerId.random()
    for data in [newSeq[byte](), @[byte 1, 2], @[byte 8]]:
      check metadata.update(data).error == "invalid bit metadata"
      check metadata.have == 1
      check shard.actionFromMetadata(peer, 1, Opt.some(data)).error ==
        "invalid bit metadata"

  test "expiry stops serving objects and forgets stale peer views":
    let state = WaggleState.new(2, 1, 10.seconds)
    let peer = PeerId.random()
    let now = Moment.now()
    discard state.store(topic, BitShard(id: @[byte 1], have: 1), now).get()
    state.prepare(topic, 1, peer, @[byte 1], now = now).get().get().commit()
    check state.peerView(topic, 1, @[byte 1], now).known
    check state.hasLocal(topic, @[byte 1], now + 9.seconds)
    check not state.hasLocal(topic, @[byte 1], now + 10.seconds)
    check state.prepare(topic, 1, peer, @[byte 1], now = now + 10.seconds).get().isNone
    check not state.peerView(topic, 1, @[byte 1], now + 10.seconds).known
    discard state.store(topic, BitShard(id: @[byte 1], have: 1), now + 10.seconds).get()
    check state.prepare(topic, 1, peer, @[byte 1], now = now + 10.seconds).get().isSome

  test "cached object counts expire snapshots on access":
    let state = WaggleState.new(2, 1, 10.seconds)
    let now = Moment.now()
    discard state.store(topic, BitShard(id: @[byte 1], have: 1), now).get()
    discard state.store(topic, BitShard(id: @[byte 2], have: 1), now + 5.seconds).get()
    check state.cachedObjects(topic, now + 9.seconds) == 2
    check state.cachedObjects(topic, now + 10.seconds) == 1
    check state.cachedObjects(topic, now + 15.seconds) == 0

  test "tracked object counts expire peer views on access":
    let state = WaggleState.new(2, 1, 10.seconds)
    let peer = PeerId.random()
    let now = Moment.now()
    for id in [1.byte, 2.byte]:
      discard state
        .received(
          topic,
          1,
          peer,
          ObjectPieces(objectId: Opt.some(@[id]), piecesMetadata: Opt.some(@[byte 1])),
          now + (int(id) - 1) * 5.seconds,
        )
        .get()
    check state.trackedObjects(topic, 1, now + 9.seconds) == 2
    check state.trackedObjects(topic, 1, now + 10.seconds) == 1
    check state.trackedObjects(topic, 1, now + 15.seconds) == 0

  test "removal clears one object's snapshot and views without disturbing another":
    let state = WaggleState.new(2, 1)
    let peer = PeerId.random()
    for id in [1.byte, 2.byte]:
      discard state.store(topic, BitShard(id: @[id], have: 1)).get()
      state.prepare(topic, 1, peer, @[id]).get().get().commit()
    check state.removeObject(topic, @[byte 1])
    check not state.removeObject(topic, @[byte 1])
    check not state.hasLocal(topic, @[byte 1])
    check not state.peerView(topic, 1, @[byte 1]).known
    check state.hasLocal(topic, @[byte 2])
    check state.peerView(topic, 1, @[byte 2]).known

  test "metadata discovery creates an observer without claiming to know its pieces":
    let state = WaggleState.new(2, 1)
    let peer = PeerId.random()
    discard state.store(topic, BitShard(id: @[byte 1], have: 1)).get()
    check state.peerView(topic, 1, @[byte 1]) == (false, false)
    state.prepare(topic, 1, peer, @[byte 1], metadataOnly = true).get().get().commit()
    check state.peerView(topic, 1, @[byte 1]) == (false, true)
    discard state
      .received(
        topic,
        1,
        peer,
        ObjectPieces(objectId: Opt.some(@[byte 1]), piecesMetadata: Opt.some(@[byte 0])),
      )
      .get()
    check state.peerView(topic, 1, @[byte 1]) == (true, true)

  test "topic admission reclaims expired snapshots and peer views":
    let state = WaggleState.new(2, 1, 10.seconds)
    let peer = PeerId.random()
    let now = Moment.now()
    let other = @[byte 2]
    discard state.store(topic, BitShard(id: @[byte 1], have: 1), now).get()
    state.prepare(topic, 1, peer, @[byte 1], now = now).get().get().commit()
    check state.reserveTopic(other, now + 9.seconds).isErr
    check state.reserveTopic(other, now + 10.seconds).isOk

  test "live peer views prevent reclamation after the snapshot expires":
    let state = WaggleState.new(2, 1, 10.seconds)
    let peer = PeerId.random()
    let now = Moment.now()
    discard state.store(topic, BitShard(id: @[byte 1], have: 1), now).get()
    discard state
      .received(
        topic,
        1,
        peer,
        ObjectPieces(objectId: Opt.some(@[byte 1]), piecesMetadata: Opt.some(@[byte 1])),
        now + 5.seconds,
      )
      .get()
    check state.reserveTopic(@[byte 2], now + 10.seconds).isErr
    check state.reserveTopic(@[byte 2], now + 15.seconds).isOk

  test "empty reserved topics keep capacity until explicitly removed":
    let state = WaggleState.new(2, 1, 10.seconds)
    let now = Moment.now()
    let snapshot = BitShard(id: @[byte 1], have: 1)
    check state.reserveTopic(topic, now).isOk
    check state.store(@[byte 2], snapshot, now + 10.seconds).isErr
    check state.store(topic, snapshot, now + 10.seconds).isOk
    check state.removeObject(topic, snapshot.objectId())
    check state.reserveTopic(@[byte 2], now + 20.seconds).isErr
    check state.reserveTopic(topic, now + 20.seconds).isOk
    state.removeTopic(topic)
    check state.reserveTopic(@[byte 2], now + 20.seconds).isOk

  test "metadata without pieces that changes tracked state is answered with the missing pieces":
    const objectId = @[byte 1]
    let state = WaggleState.new(2, 1)
    let peer = PeerId.random()
    discard state.store(topic, BitShard(id: objectId, have: firstPiece)).get()
    # sending the peer the first piece starts the node's tracked state of the peer
    state.prepare(topic, 1, peer, objectId).get().get().commit()
    # the node caches a snapshot holding both pieces
    discard
      state.store(topic, BitShard(id: objectId, have: firstPiece or secondPiece)).get()

    # the peer's metadata names the third piece, and the message carries no pieces
    let action = state
      .received(
        topic,
        1,
        peer,
        ObjectPieces(
          objectId: Opt.some(objectId), piecesMetadata: Opt.some(@[byte thirdPiece])
        ),
      )
      .get()
    check:
      # the third piece merges into the tracked state, so the message is no duplicate
      action.active
      # the tracked state holds the third piece, which the node lacks
      action.emit
      # the tracked state lacks the second piece
      action.reply.get().message ==
        ObjectPieces(
          objectId: Opt.some(objectId),
          # the node's metadata names both pieces it holds
          piecesMetadata: Opt.some(@[byte(firstPiece or secondPiece)]),
          pieces: Opt.some(@[byte secondPiece]),
        )
    # the node commits the reply once it enters the queue
    action.reply.get().commit()
    # the committed reply records the second piece as sent, so the node has nothing more to send
    check state.prepare(topic, 1, peer, objectId).get().isNone

  test "metadata the shard rejects for a cached object stays in the peer view until replaced":
    const objectId = @[byte 1]
    let state = WaggleState.new(2, 1)
    let peer = PeerId.random()
    # the node caches the object, so its shard checks the peer's metadata
    discard state.store(topic, BitShard(id: objectId, have: firstPiece)).get()
    let rejectedMessage = ObjectPieces(
      objectId: Opt.some(objectId), piecesMetadata: Opt.some(@[byte fourthPiece])
    )
    let validMessage = ObjectPieces(
      objectId: Opt.some(objectId), piecesMetadata: Opt.some(@[byte firstPiece])
    )

    check:
      # the node has no tracked state of the peer, so it stores the metadata before the shard checks it
      state.received(topic, 1, peer, rejectedMessage).error == invalidBitMetadata
      # the stored metadata makes the same message a duplicate, which the shard never sees
      not state.received(topic, 1, peer, rejectedMessage).get().active
      # valid metadata replaces the rejected bytes, so the shard accepts it
      state.received(topic, 1, peer, validMessage).isOk
