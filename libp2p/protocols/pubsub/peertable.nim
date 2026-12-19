# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import std/[tables, sets, sequtils, strutils]
import ./pubsubpeer, ../../peerid

export tables, sets

export PeerId, PubSubPeer

type PeerTable* = Table[string, HashSet[PubSubPeer]] # topic string to peer map

proc `$`*(table: PeerTable): string =
  var s = "PeerTable "
  s.add("topics (" & $table.len & ")")

  for topic, peers in table:
    s.add(" topic: ")
    s.add($topic)
    s.add(" peers: ")
    s.add("(" & $peers.len & ") [")
    s.add(peers.mapIt($it).join(", "))
    s.add("]")
  s

proc hasPeerId*(t: PeerTable, topic: string, peerId: PeerId): bool =
  if topic in t:
    try:
      for peer in t[topic]:
        if peer.peerId == peerId:
          return true
    except KeyError:
      raiseAssert "checked with in"
  false

func addPeer*(table: var PeerTable, topic: string, peer: PubSubPeer): bool =
  # returns true if the peer was added,
  # false if it was already in the collection
  not table.mgetOrPut(topic, initHashSet[PubSubPeer]()).containsOrIncl(peer)

func removePeer*(table: var PeerTable, topic: string, peer: PubSubPeer) =
  table.withValue(topic, peers):
    peers[].excl(peer)
    if peers[].len == 0:
      table.del(topic)

func hasPeer*(table: PeerTable, topic: string, peer: PubSubPeer): bool =
  try:
    (topic in table) and (peer in table[topic])
  except KeyError:
    raiseAssert "checked with in"

func peers*(table: PeerTable, topic: string): int =
  if topic in table:
    try:
      table[topic].len
    except KeyError:
      raiseAssert "checked with in"
  else:
    0

func outboundPeers*(table: PeerTable, topic: string): int =
  if topic in table:
    try:
      table[topic].countIt(it.outbound)
    except KeyError:
      raiseAssert "checked with in"
  else:
    0
