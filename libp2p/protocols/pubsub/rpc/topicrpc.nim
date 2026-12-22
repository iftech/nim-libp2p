# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import protobuf_serialization, protobuf_serialization/pkg/results
import ./messages
import ../../../utils/protobuf
import ../../../peerid

const
  TopicRpcPayloadCountCause = "TopicRPC must contain exactly one payload"
  TopicRpcPublishTopicCause = "topic must be omitted from publish payload"
  TopicRpcEmptyPublishCause = "empty publish application payload"
  TopicRpcPartialTopicCause = "topic must be omitted from partial payload"
  TopicRpcEmptyPartialCause = "empty partial application payload"

type
  TopicRPCHeader* {.proto2.} = object
    topic* {.fieldNumber: 1.}: Opt[string]

  TopicScopedMessage* {.proto, implicit.} = object
    fromPeer* {.fieldNumber: 1, ext.}: PeerId
    data* {.fieldNumber: 2.}: seq[byte]
    seqno* {.fieldNumber: 3.}: seq[byte]
    # Presence is retained solely to reject the reserved wire field.
    topic* {.fieldNumber: 4.}: Opt[string]
    signature* {.fieldNumber: 5.}: seq[byte]
    key* {.fieldNumber: 6.}: seq[byte]

  TopicRPC* {.proto2.} = object
    publish* {.fieldNumber: 1.}: Opt[TopicScopedMessage]
    partial* {.fieldNumber: 2.}: Opt[PartialMessageExtensionRPC]

Protobuf.serializerFor([TopicRPCHeader, TopicRPC])

proc topicRPC*(msg: Message): TopicRPC =
  TopicRPC(
    publish: Opt.some(
      TopicScopedMessage(
        fromPeer: msg.fromPeer,
        data: msg.data,
        seqno: msg.seqno,
        signature: msg.signature,
        key: msg.key,
      )
    )
  )

proc topicRPC*(msg: PartialMessageExtensionRPC): TopicRPC =
  var partial = msg
  partial.topicID = Opt.none(string)
  TopicRPC(partial: Opt.some(partial))

proc toRPC*(msg: sink TopicRPC, topic: string): Result[RPCMsg, string] =
  if msg.publish.isSome and msg.partial.isSome:
    return err(TopicRpcPayloadCountCause)
  if msg.publish.isNone and msg.partial.isNone:
    return err(TopicRpcPayloadCountCause)
  if msg.publish.isSome:
    var m = msg.publish.get()
    if m.topic.isSome:
      return err(TopicRpcPublishTopicCause)
    if m.data.len == 0:
      return err(TopicRpcEmptyPublishCause)
    return ok(
      RPCMsg.withMessages(
        Message(
          fromPeer: move(m.fromPeer),
          data: move(m.data),
          seqno: move(m.seqno),
          topic: topic,
          signature: move(m.signature),
          key: move(m.key),
        )
      )
    )
  var partial = msg.partial.get()
  if partial.topicID.isSome:
    return err(TopicRpcPartialTopicCause)
  # Metadata-only requests are valid partial-message extension traffic.
  if partial.partialMessage.isSome and partial.partialMessage.get().len == 0:
    return err(TopicRpcEmptyPartialCause)
  partial.topicID = Opt.some(topic)
  ok(RPCMsg(partialMessageExtension: Opt.some(move(partial))))
