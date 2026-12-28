# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/[sequtils, strformat]
import chronos, chronicles, results
import ../../[peerid, switch, multihash]
import ../../utils/future
import ../protocol
import ./[protobuf, types, find, rpc, kademlia_metrics, local_record]

logScope:
  topics = "libp2p kademlia"

const
  KadCompareLocalRecordCause = "could not compare with the local record"
  KadInvalidKeyValueCause = "invalid key/value pair"
  KadValueRejectedCause = "Value rejected, we have a better one"
  KadValueTooLargeCause = "value exceeds maxValueSize"

proc dispatchPutVal*(
    kad: KadDHT, peer: PeerId, key: RecordKey, value: Value
): Future[LPResult[void]] {.async: (raises: [CancelledError]).} =
  let msg = Message(
    msgType: Opt.some(MessageType.putValue),
    key: Opt.some(key.toKey()),
    record: Opt.some(Record(key: Opt.some(key.toKey()), value: Opt.some(value))),
  )
  let reply = ?await kad.dispatchRpc(peer, msg)

  trace "Kademlia put-value RPC completed",
    peerId = peer, messageType = "putValue", replyType = $reply.msgType

  if reply != msg:
    trace "Kademlia put-value RPC reply rejected",
      peerId = peer, messageType = "putValue", replyType = $reply.msgType

  ok()

proc putValue*(
    kad: KadDHT, key: RecordKey, value: Value
): Future[LPResult[int]] {.async: (raises: [CancelledError]), gcsafe.} =
  ## Stores `value` locally and on the closest peers. Returns the number of
  ## peers that acknowledged it; 0 means no copy exists outside this node.
  ## The caller decides what count counts as success. An error means the
  ## value was rejected before replication.
  if value.len > kad.config.limits.maxValueSize:
    return
      err(fmt"{value.len} > {kad.config.limits.maxValueSize}", KadValueTooLargeCause)

  let record = EntryRecord(value: value, time: Timestamp.now())

  if not kad.config.validator.isValid(key, record):
    return err(KadInvalidKeyValueCause)

  let isBest = kad.isBestValue(key, record).valueOr:
    return err(error, KadCompareLocalRecordCause)
  if not isBest:
    return err(KadValueRejectedCause)

  let peers = await kad.findNode(key.toKey())

  let storedLocally = kad.putBestLocalRecord(key, record)

  var attempted, succeeded, failed, cancelled, pending: int
  var outcome = "cancelled"
  defer:
    debug "Put-value replication finished",
      key,
      outcome,
      storedLocally,
      peers = peers.len,
      attempted,
      succeeded,
      failed,
      cancelled,
      pending

  for chunk in peers.toChunks(kad.config.alpha):
    let batch = chunk.mapIt(kad.dispatchPutVal(it, key, value))
    attempted += batch.len
    try:
      await batch.allFuturesWaitOrTimeout(kad.config.timeout)
    finally:
      let results = countFutureOutcomes(batch)
      var rejected: int
      for fut in batch:
        if fut.completed() and fut.value().isErr():
          rejected.inc()
      succeeded += results.succeeded - rejected
      failed += results.failed + rejected
      cancelled += results.cancelled
      pending += results.pending
  outcome = "completed"
  ok(succeeded)

proc handlePutValue*(
    kad: KadDHT, stream: Stream, msg: Message
) {.async: (raises: [CancelledError]).} =
  let record = msg.record.valueOr:
    trace "Put-value request rejected",
      reason = "missingRecord", messageType = "putValue", stream
    return

  let msgKey = msg.key.valueOr:
    trace "Put-value request rejected",
      reason = "missingKey", messageType = "putValue", stream
    return

  let key = RecordKey.init(msgKey).valueOr:
    trace "Put-value request rejected",
      reason = "invalidKeyLength", messageType = "putValue", stream, err = error
    return

  if record.key != msgKey:
    trace "Put-value request rejected",
      reason = "keyMismatch", messageType = "putValue", stream
    return

  let value = record.value.valueOr:
    trace "Put-value request rejected",
      reason = "missingValue", messageType = "putValue", stream
    return

  if value.len > kad.config.limits.maxValueSize:
    trace "PUT_VALUE dropped: value exceeds maxValueSize",
      stream, size = value.len, cap = kad.config.limits.maxValueSize
    await stream.reset()
    return

  let entryRecord = EntryRecord(value: value, time: Timestamp.now())

  # Value sanitisation done. Start insertion process
  if not kad.config.validator.isValid(key, entryRecord):
    trace "Put-value request rejected",
      reason = "invalidRecord", messageType = "putValue", stream
    return

  if not kad.putBestLocalRecord(key, entryRecord):
    await stream.reset()
    return

  # consistent with following link, echo message without change
  # https://github.com/libp2p/js-libp2p/blob/cf9aab5c841ec08bc023b9f49083c95ad78a7a07/packages/kad-dht/src/rpc/handlers/put-value.ts#L22
  let encoded = msg.encode(kad.config.hideConnectionStatus)
  kad_message_sent_bytes.inc(encoded.len.int64, labelValues = [$MessageType.putValue])
  try:
    await stream.writeLp(encoded)
  except LPStreamError as exc:
    trace "Kademlia put-value RPC reply write failed",
      err = exc.msg, stream, messageType = $MessageType.putValue
    return
