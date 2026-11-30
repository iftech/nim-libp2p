# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Bounds the decoding work of one gossipsub RPC by walking its protobuf wire
## bytes before RPCMsg.decode, without allocating.

{.push raises: [].}

import results, protobuf_serialization/internal
import ./types
import ../rpc/messages

proc expectFields[T](expected: openArray[string]) {.compileTime.} =
  var actual: seq[string]
  for name, _ in fieldPairs(T()):
    actual.add name
  doAssert actual == @expected, $T & " changed; revise the RPC field walker"

static:
  expectFields[RPCMsg](
    @[
      "subscriptions", "messages", "control", "partialMessageExtension",
      "testExtension", "pingpongExtension", "preambleExtension",
    ]
  )
  expectFields[ControlMessage](
    @["ihave", "iwant", "graft", "prune", "idontwant", "extensions"]
  )
  expectFields[ControlPrune](@["topicID", "peers", "backoff"])
  expectFields[PreambleExtensionRPC](@["preamble", "imreceiving"])
  expectFields[SubOpts](
    @["subscribe", "topic", "requestsPartial", "supportsSendingPartial"]
  )
  expectFields[Message](@["fromPeer", "data", "seqno", "topic", "signature", "key"])
  expectFields[ControlIHave](@["topicID", "messageIDs"])
  expectFields[ControlIWant](@["messageIDs"])
  expectFields[ControlGraft](@["topicID"])
  expectFields[PeerInfoMsg](@["peerId", "signedPeerRecord"])
  expectFields[ControlExtensions](
    @[
      "partialMessageExtension", "testExtension", "topicStreams", "pingpongExtension",
      "preambleExtension",
    ]
  )
  expectFields[PartialMessageExtensionRPC](
    @["topicID", "groupID", "partialMessage", "partsMetadata"]
  )
  expectFields[TestExtensionRPC](@[])
  expectFields[PingPongExtensionRPC](@["ping", "pong"])
  expectFields[Preamble](@["topicID", "messageID", "messageLength"])
  expectFields[IMReceiving](@["messageID", "messageLength"])

type
  RpcFieldKind = enum
    ## How RPCMsg.decode reads a length-delimited field (see rpc/messages.nim)
    rfkLeaf # bytes, string or unknown field: not decoded further
    rfkRpc # RPCMsg
    rfkFlat # message whose fields are all leaves
    rfkControl # ControlMessage
    rfkPrune # ControlPrune
    rfkPreambleExt # PreambleExtensionRPC

  RpcLimitsCheck* = enum
    rpcWithinLimits
    rpcOverLimits # exceeds a message count or field limit
    rpcMalformed # RPCMsg.decode fails on it too

func nestedKind(kind: RpcFieldKind, field: uint64): RpcFieldKind =
  case kind
  of rfkRpc:
    case field
    of fieldNumberOf(RPCMsg, "subscriptions").uint64,
        fieldNumberOf(RPCMsg, "messages").uint64,
        fieldNumberOf(RPCMsg, "partialMessageExtension").uint64,
        fieldNumberOf(RPCMsg, "pingpongExtension").uint64,
        fieldNumberOf(RPCMsg, "testExtension").uint64:
      rfkFlat
    # subscriptions, published messages, extensions
    of fieldNumberOf(RPCMsg, "control").uint64:
      rfkControl
    of fieldNumberOf(RPCMsg, "preambleExtension").uint64:
      rfkPreambleExt
    else:
      rfkLeaf
  of rfkControl:
    case field
    of fieldNumberOf(ControlMessage, "ihave").uint64,
        fieldNumberOf(ControlMessage, "iwant").uint64,
        fieldNumberOf(ControlMessage, "graft").uint64,
        fieldNumberOf(ControlMessage, "idontwant").uint64,
        fieldNumberOf(ControlMessage, "extensions").uint64:
      rfkFlat
    # ihave, iwant, graft, idontwant, extensions
    of fieldNumberOf(ControlMessage, "prune").uint64:
      rfkPrune
    else:
      rfkLeaf
  of rfkPrune:
    if field == fieldNumberOf(ControlPrune, "peers").uint64: rfkFlat else: rfkLeaf
  of rfkPreambleExt:
    if field == fieldNumberOf(PreambleExtensionRPC, "preamble").uint64 or
        field == fieldNumberOf(PreambleExtensionRPC, "imreceiving").uint64:
      rfkFlat
    else:
      rfkLeaf
  of rfkLeaf, rfkFlat:
    rfkLeaf

func readVarint(data: openArray[byte], pos: var int, last: int): Opt[uint64] =
  var v = 0'u64
  for shift in countup(0, 63, 7):
    if pos >= last:
      return Opt.none(uint64)
    let b = data[pos]
    inc pos
    v = v or (uint64(b and 0x7f) shl shift)
    if (b and 0x80) == 0:
      return Opt.some(v)
  Opt.none(uint64)

func skipValue(
    data: openArray[byte], pos: var int, last: int, key: uint64, first: var int
): bool =
  ## Moves pos past the value of `key`, within `last`. A length-delimited
  ## value's payload is data[first ..< pos]
  case key and 7
  of 0:
    readVarint(data, pos, last).isSome
  of 1, 5:
    let size = if (key and 7) == 1: 8 else: 4
    if last - pos < size:
      return false
    pos += size
    true
  of 2:
    let len = readVarint(data, pos, last).valueOr:
      return false
    if len > uint64(last - pos):
      return false
    first = pos
    pos += int(len)
    true
  else:
    false

func countFields(
    data: openArray[byte], first, last: int, kind: RpcFieldKind, limit: int
): Opt[int] =
  ## Number of fields RPCMsg.decode reads from the `kind` message in
  ## data[first ..< last], nested messages included. Counting stops once it
  ## exceeds `limit`. None when the bytes cannot be decoded
  var pos = first
  var n = 0
  while pos < last and n <= limit:
    let key = readVarint(data, pos, last).valueOr:
      return Opt.none(int)
    var payload = pos
    if not skipValue(data, pos, last, key, payload):
      return Opt.none(int)
    inc n
    let sub =
      if (key and 7) == 2:
        nestedKind(kind, key shr 3)
      else:
        rfkLeaf
    if sub != rfkLeaf:
      let nested = countFields(data, payload, pos, sub, limit - n).valueOr:
        return Opt.none(int)
      n += nested
  Opt.some(n)

func checkRpcLimits*(data: openArray[byte]): RpcLimitsCheck =
  ## Bounds the decoding work of one RPC from its wire bytes: more than
  ## MaxMessagesPerRpc messages, MaxFieldsPerMessage fields in one published
  ## message, MaxNonMessageFieldsPerRpc fields outside published messages, or
  ## MaxFieldsPerRpc fields in total is over the limits. The walk stops at the
  ## first limit exceeded. Whatever RPCMsg.decode accepts parses here.
  var pos, messages, fields, nonMessageFields = 0
  while pos < data.len:
    let key = readVarint(data, pos, data.len).valueOr:
      return rpcMalformed
    var payload = pos
    if not skipValue(data, pos, data.len, key, payload):
      return rpcMalformed
    let published = key == (fieldNumberOf(RPCMsg, "messages").uint64 shl 3 or 2'u64)
    if published:
      inc messages
      if messages > MaxMessagesPerRpc:
        return rpcOverLimits
    else:
      inc nonMessageFields
    inc fields
    let kind =
      if (key and 7) == 2:
        nestedKind(rfkRpc, key shr 3)
      else:
        rfkLeaf
    if kind != rfkLeaf:
      let limit =
        if published:
          min(MaxFieldsPerMessage, MaxFieldsPerRpc - fields)
        else:
          min(MaxNonMessageFieldsPerRpc - nonMessageFields, MaxFieldsPerRpc - fields)
      let nested = countFields(data, payload, pos, kind, limit).valueOr:
        return rpcMalformed
      if published and nested > MaxFieldsPerMessage:
        return rpcOverLimits
      if not published:
        nonMessageFields += nested
      fields += nested
    if fields > MaxFieldsPerRpc or nonMessageFields > MaxNonMessageFieldsPerRpc:
      return rpcOverLimits
  rpcWithinLimits
