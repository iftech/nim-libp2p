# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import protobuf_serialization, protobuf_serialization/pkg/results
import ../../utils/protobuf

export results

# https://github.com/ethereum/network-specs/blob/5c424d4/broadcast/waggle.md
type
  TopicSubscription* {.proto3.} = object
    topicId* {.fieldNumber: 1.}: seq[byte]

  # protobuf_serialization disallows Opt in proto3. Proto2 optional bytes have
  # identical framing and retain presence even for a zero-length value.
  ObjectPieces* {.proto2.} = object
    objectId* {.fieldNumber: 1.}: Opt[seq[byte]]
    piecesMetadata* {.fieldNumber: 2.}: Opt[seq[byte]]
    pieces* {.fieldNumber: 3.}: Opt[seq[byte]]

Protobuf.serializerFor(
  [TopicSubscription, ObjectPieces], withMetrics = true, domain = "waggle"
)

func encodedSize*(msg: ObjectPieces): int =
  Protobuf.computeSize(msg)
