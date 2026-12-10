# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos, std/tables
import ../../../libp2p/protocols/pubsub/[gossipsub, peertable, rpc/messages]
import ../../tools/[unittest]
import ./utils

when defined(gcDestructors):
  {.warning: "GossipSub backoff allocation checks are disabled under ARC/ORC".}

const
  topic = "foobar"
  departed = 10_000
    # peers that left in the last pruneBackoff: each one has a backoff entry
    # on every mesh topic
  copied = departed * 39 div 4
    # a quarter of the PeerId bytes alone that one copy of the table allocates

proc departedPeerId(i: int): PeerId =
  var data = newSeq[byte](39)
  for j in 0 ..< 8:
    data[j] = byte((i shr (8 * j)) and 0xFF)
  PeerId(data: data)

proc addDeparted(g: TestGossipSub, expire: Moment) =
  for i in 0 ..< departed:
    g.backingOff.mgetOrPut(topic, initTable[PeerId, Moment]())[departedPeerId(i)] =
      expire

template bytesAllocated(body: untyped): int =
  ## Bytes `body` allocates, freed or not: refc releases memory only when a
  ## collection runs, and none runs while the collector is disabled (under
  ## ARC/ORC freed memory is returned at once and this measures less)
  when defined(gcDestructors):
    body
    0
  else:
    GC_disable()
    var allocated: int
    try:
      let before = getOccupiedMem()
      body
      allocated = getOccupiedMem() - before
    finally:
      GC_enable()
    allocated

suite "GossipSub backoff table":
  teardown:
    checkTrackers()

  asyncTest "heartbeat backoff sweep and rebalanceMesh do not copy the table":
    # a mesh within bounds: rebalanceMesh grafts and prunes nobody
    let (gossipSub, conns, _) =
      setupGossipSubWithPeers(8, topic, populateGossipsub = true, populateMesh = true)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.addDeparted(Moment.now() + 1.minutes)

    let swept = bytesAllocated:
      handleBackingOff(gossipSub.backingOff, topic)
    let rebalanced = bytesAllocated:
      gossipSub.rebalanceMesh(topic)

    when not defined(gcDestructors):
      checkpoint "sweep " & $swept & " bytes, rebalanceMesh " & $rebalanced & " bytes"
      check:
        swept < copied
        rebalanced < copied
    check:
      gossipSub.backingOff[topic].len == departed
      gossipSub.mesh[topic].len == 8

  asyncTest "rebalanceMesh - skips the backing-off peer next to departed ones":
    let (gossipSub, conns, peers) =
      setupGossipSubWithPeers(10, topic, populateGossipsub = true)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.addDeparted(Moment.now() + 1.minutes)
    gossipSub.backingOff[topic][peers[0].peerId] = Moment.now() + 1.minutes

    gossipSub.rebalanceMesh(topic)
    check:
      peers[0] notin gossipSub.mesh[topic]
      gossipSub.mesh[topic].len == gossipSub.parameters.d

  asyncTest "GRAFT and PRUNE look up the backoff table without copying it":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(2, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.addDeparted(Moment.now() + 1.minutes)
    gossipSub.mesh[topic].incl(peers[1])

    var prunes: seq[ControlPrune]
    let grafted = bytesAllocated:
      prunes = gossipSub.handleGraft(peers[0], @[ControlGraft(topicID: topic)])
    let pruned = bytesAllocated:
      gossipSub.handlePrune(
        peers[1], @[ControlPrune(topicID: topic, peers: @[], backoff: 60)]
      )

    when not defined(gcDestructors):
      checkpoint "GRAFT " & $grafted & " bytes, PRUNE " & $pruned & " bytes"
      check:
        grafted < copied
        pruned < copied
    check:
      prunes.len == 0
      peers[0] in gossipSub.mesh[topic]
      peers[1] notin gossipSub.mesh[topic]
      peers[1].peerId in gossipSub.backingOff[topic]

  asyncTest "handleBackingOff - unknown topic and entries expiring by now":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(3, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)

    # no table for the topic: none is created
    handleBackingOff(gossipSub.backingOff, topic)
    check topic notin gossipSub.backingOff

    let now = Moment.now()
    gossipSub.backingOff[topic] = initTable[PeerId, Moment]()
    gossipSub.backingOff[topic][peers[0].peerId] = now # expires by the sweep
    gossipSub.backingOff[topic][peers[1].peerId] = now - 1.nanoseconds
    gossipSub.backingOff[topic][peers[2].peerId] = now + 1.minutes
    handleBackingOff(gossipSub.backingOff, topic)
    check:
      gossipSub.backingOff[topic].len == 1
      peers[2].peerId in gossipSub.backingOff[topic]

    # every entry expired: the (empty) table stays
    gossipSub.backingOff[topic][peers[2].peerId] = now
    handleBackingOff(gossipSub.backingOff, topic)
    check:
      topic in gossipSub.backingOff
      gossipSub.backingOff[topic].len == 0

  asyncTest "handlePrune - keeps a later backoff, extends an earlier one":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(2, topic)
    defer:
      await teardownGossipSub(gossipSub, conns)
    let
      later = Moment.now() + 1.hours
      earlier = Moment.now() + 1.seconds
    gossipSub.backingOff[topic] = initTable[PeerId, Moment]()
    gossipSub.backingOff[topic][peers[0].peerId] = later
    gossipSub.backingOff[topic][peers[1].peerId] = earlier
    for peer in peers:
      gossipSub.mesh[topic].incl(peer)
    for peer in peers:
      gossipSub.handlePrune(
        peer, @[ControlPrune(topicID: topic, peers: @[], backoff: 60)]
      )
    check:
      gossipSub.backingOff[topic][peers[0].peerId] == later
      gossipSub.backingOff[topic][peers[1].peerId] > earlier + 60.seconds

  asyncTest "handleGraft - backoff on another topic does not count":
    let (gossipSub, conns, peers) = setupGossipSubWithPeers(1, @[topic, "other"])
    defer:
      await teardownGossipSub(gossipSub, conns)
    gossipSub.backingOff["other"] = initTable[PeerId, Moment]()
    gossipSub.backingOff["other"][peers[0].peerId] = Moment.now() + 1.hours

    let prunes = gossipSub.handleGraft(peers[0], @[ControlGraft(topicID: topic)])
    check:
      prunes.len == 0
      peers[0] in gossipSub.mesh[topic]
      peers[0].behaviourPenalty == 0.0

  asyncTest "rebalanceMesh above dHigh does not copy the backoff table":
    # Keep pruning and logging work fixed while increasing the backoff table.
    var allocated: array[2, int]
    for i in 0 .. 1:
      let (gossipSub, conns, _) = setupGossipSubWithPeers(
        20, topic, populateGossipsub = true, populateMesh = true
      )
      defer:
        await teardownGossipSub(gossipSub, conns)
      if i == 1:
        gossipSub.addDeparted(Moment.now() + 1.minutes)
      allocated[i] = bytesAllocated:
        gossipSub.rebalanceMesh(topic)

      check gossipSub.mesh[topic].len == gossipSub.parameters.d

    when not defined(gcDestructors):
      checkpoint "rebalanceMesh above dHigh: empty backoff " & $allocated[0] &
        " bytes, large backoff " & $allocated[1] & " bytes"
      check allocated[1] - allocated[0] < copied

  asyncTest "rebalanceMesh - opportunistic grafting skips just-pruned peers":
    let (gossipSub, conns, peers) =
      setupGossipSubWithPeers(21, topic, populateGossipsub = true)
    defer:
      await teardownGossipSub(gossipSub, conns)
    for i in 0 ..< 20:
      gossipSub.grafted(peers[i], topic)
      gossipSub.mesh[topic].incl(peers[i])
    # peers[20] is only in gossipsub: the control candidate
    gossipSub.parameters.opportunisticGraftThreshold = 1.0
    gossipSub.addDeparted(Moment.now() + 1.minutes)

    gossipSub.rebalanceMesh(topic)

    var pruned, regrafted = 0
    for i in 0 ..< 20:
      if peers[i].peerId in gossipSub.backingOff[topic]:
        inc pruned
        if peers[i] in gossipSub.mesh[topic]:
          inc regrafted
    check:
      pruned > 0
      regrafted == 0
      peers[20] in gossipSub.mesh[topic]
