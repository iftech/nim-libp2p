# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Included by waggle.nim to keep session and connection internals private.

proc dispatch(p: Waggle, session: TopicSession, tx: Transmission): bool =
  if p.enqueue(session, tx.message):
    tx.commit()
    true
  else:
    false

proc config(p: Waggle, topicId: TopicId): TopicConfig =
  p.topicConfigs.getOrDefault(topicId, p.defaultTopicConfig)

proc setTopicConfig*(
    p: Waggle, topicId: TopicId, config: TopicConfig
): Result[void, string] =
  ?config.validate()
  if topicId.len > p.maxTopicSize:
    return err("Waggle topic exceeds maximum length")
  if not p.topicConfigs.hasKey(topicId) and p.topicConfigs.len >= p.maxTopics:
    return err("Waggle topic configuration limit reached")
  p.topicConfigs[topicId] = config
  ok()

proc eligible(
    p: Waggle, topicId: TopicId, exceptLink: WaggleConnection = nil
): seq[TopicSession] =
  var sessions: seq[TopicSession]
  for session in p.streams:
    if session.link != nil and session.link != exceptLink and
        session.link.muxer in p.registeredMuxers and not session.receiving and
        session.ready and session.topicId == topicId and not session.stream.closed:
      sessions.add(session)
  p.random.shuffle(sessions)
  return sessions

proc advertise(
    p: Waggle, topicId: TopicId, objectId: ObjectId, exceptLink: WaggleConnection = nil
): int =
  if p.stopping:
    return 0
  var sent = 0
  var discovered = 0
  let config = p.config(topicId)
  for session in p.eligible(topicId, exceptLink):
    if p.stopping:
      break
    if session.stream.closed:
      continue
    let link = session.link
    let view = p.state.peerView(topicId, link.id, objectId)
    # Existing observers receive every change; discovery has its own budget.
    if not view.advertised and (view.known or discovered >= config.gossipFanout):
      continue
    let prepared = p.state.prepare(
      topicId, link.id, link.muxer.connection.peerId, objectId, metadataOnly = true
    ).valueOr:
      p.notify(
        WaggleEventKind.InvalidData,
        link,
        topicId,
        ObjectPieces(objectId: objectId),
        error,
      )
      continue
    let tx = prepared.valueOr:
      continue
    if p.dispatch(session, tx):
      inc sent
      if not view.advertised:
        inc discovered
  return sent

proc removeObject*(p: Waggle, topicId: TopicId, objectId: ObjectId): bool =
  ## Forget the snapshot and peer views. Already queued transmissions are retained.
  p.state.removeObject(topicId, objectId)

proc disseminate(
    p: Waggle,
    topicId: TopicId,
    objectId: ObjectId,
    candidates: seq[TopicSession],
    existing, changed: bool,
): tuple[sent: int, attempted: bool] =
  var sent = 0
  var seeded = 0
  var forwarded = 0
  var attempted = false
  # Forwarding uses known peer state; initial publication may seed unknown peers.
  let config = p.config(topicId)
  for session in candidates:
    if p.stopping:
      break
    if session.stream.closed:
      continue
    let link = session.link
    let known = p.state.peerView(topicId, link.id, objectId).known
    if existing and changed and not known:
      continue
    let forwarding = known
    let limit = if forwarding: config.forwardFanout else: config.publishFanout
    let payloads = if forwarding: forwarded else: seeded
    if not forwarding and payloads >= limit:
      continue
    let prepared = p.state.prepare(
      topicId, link.id, link.muxer.connection.peerId, objectId
    ).valueOr:
      attempted = true
      p.notify(
        WaggleEventKind.InvalidData,
        link,
        topicId,
        ObjectPieces(objectId: objectId),
        error,
      )
      continue
    let tx = prepared.valueOr:
      continue
    let budgeted = not forwarding or tx.message.pieces.isSome
    if budgeted and payloads >= limit:
      continue
    attempted = true
    if p.dispatch(session, tx):
      inc sent
      if budgeted:
        if forwarding:
          inc forwarded
        else:
          inc seeded
  return (sent, attempted)

proc publish*(p: Waggle, topicId: TopicId, shard: WaggleShard): Result[int, string] =
  ## Cache a current snapshot and queue initial publication or selective forwarding.
  ## Updated snapshots also advertise metadata to observers and discovery peers.
  if p.stopping or shard == nil:
    return err("Waggle is stopped or the shard is nil")
  let candidates = p.eligible(topicId)
  if candidates.len == 0:
    return err("No peers subscribed to the topic")
  let objectId = shard.objectId()
  let existing = p.state.hasLocal(topicId, objectId)
  let changed = ?p.state.store(topicId, shard)
  var (sent, attempted) =
    p.disseminate(topicId, objectId, candidates, existing, changed)
  if existing:
    sent += p.advertise(topicId, objectId)
  if sent == 0 and (changed or attempted):
    err("Message not sent on any connection")
  else:
    ok(sent)

proc processReceived(
    p: Waggle, link: WaggleConnection, topicId: TopicId, msg: ObjectPieces
) =
  if topicId notin p.topics or p.stopping or link notin p.links:
    return
  let action = p.state.received(topicId, link.id, link.muxer.connection.peerId, msg).valueOr:
    p.notify(WaggleEventKind.InvalidData, link, topicId, msg, error)
    return
  if not action.active:
    return
  if action.reply.isSome:
    let session = p.target(link, topicId)
    if session.isSome:
      discard p.dispatch(session.get(), action.reply.get())
  if action.emit:
    p.notify(WaggleEventKind.Received, link, topicId, msg)
  discard p.advertise(topicId, msg.objectId, link)
