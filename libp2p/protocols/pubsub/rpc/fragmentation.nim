# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import chronicles, protobuf_serialization, protobuf_serialization/codec
import protobuf_serialization/pkg/results
import ../../../peerid
import ./messages

export RPCMsg

logScope:
  topics = "libp2p pubsub"

const MaxControlBytesPerRpc* = 128 * 1024
  ## Outbound subscription and control budget, including protobuf framing.
  ## Matches the control limit used by Lighthouse and Grandine.

func lengthDelimitedSize(payloadLen: int): int =
  # All fields sized here have a one-byte tag.
  1 + computeSize(puint64(payloadLen)) + payloadLen

func controlSize*(msg: RPCMsg): int =
  var size = 0
  for sub in msg.subscriptions:
    size += lengthDelimitedSize(Protobuf.computeSize(sub))
  if msg.control.isSome:
    size += lengthDelimitedSize(Protobuf.computeSize(msg.control.get()))
  return size

func withoutIds(entry: ControlIHave): ControlIHave =
  ControlIHave(topicID: entry.topicID)

func withoutIds(entry: ControlIWant): ControlIWant =
  ControlIWant()

iterator splitControl*(msg: RPCMsg, limit: int): RPCMsg =
  ## Preserves order within each control field, sending IDONTWANT IDs first.
  ## Messages and extensions accompany the first part. ID lists may span parts;
  ## other entries are indivisible and are dropped if they cannot fit alone.
  var
    rpc: RPCMsg
    control = ControlMessage()
    subscriptionsSize = 0
    controlPayloadSize = 0
  static:
    var fields: seq[string]
    for name, _ in fieldPairs(ControlMessage()):
      fields.add(name)
    doAssert fields == @["ihave", "iwant", "graft", "prune", "idontwant", "extensions"],
      "Update splitControl when ControlMessage fields change"

  # Copy only the fields retained in the first part, not the control being split.
  for name, dest, source in fieldPairs(rpc, msg):
    when name != "subscriptions" and name != "control":
      dest = source

  template sizeWith(extra: int): int =
    subscriptionsSize + lengthDelimitedSize(controlPayloadSize + extra)

  template flush() =
    if controlPayloadSize > 0:
      rpc.control = Opt.some(move(control))
    yield move(rpc)
    rpc = RPCMsg()
    control = ControlMessage()
    subscriptionsSize = 0
    controlPayloadSize = 0

  # Capability negotiation must precede ordinary control on the receiving peer.
  if msg.control.isSome and msg.control.get().extensions.isSome:
    let extensions = msg.control.get().extensions
    let size = lengthDelimitedSize(Protobuf.computeSize(extensions.get()))
    if lengthDelimitedSize(size) > limit:
      warn "control extensions exceed RPC budget; extensions will not be sent",
        encodedSize = size, maxControlSize = limit
    else:
      control.extensions = extensions
      controlPayloadSize = size

  for sub in msg.subscriptions:
    let size = lengthDelimitedSize(Protobuf.computeSize(sub))
    if size > limit:
      warn "subscription exceeds control RPC budget; subscription will not be sent",
        encodedSize = size, maxControlSize = limit
      continue
    let controlBytes =
      if controlPayloadSize > 0:
        lengthDelimitedSize(controlPayloadSize)
      else:
        0
    if subscriptionsSize + size + controlBytes > limit:
      flush()
    rpc.subscriptions.add(sub)
    subscriptionsSize += size

  if msg.control.isSome:
    let original = msg.control.get()

    template addEntry(field: untyped, entry: untyped, payloadSize: int) =
      let size = lengthDelimitedSize(payloadSize)
      if lengthDelimitedSize(size) > limit:
        warn "control entry exceeds RPC budget; entry will not be sent",
          encodedSize = size, maxControlSize = limit
      else:
        if sizeWith(size) > limit:
          flush()
        control.field.add(entry)
        controlPayloadSize += size

    template addIds(field: untyped) =
      for entry in original.field:
        let entrySize = lengthDelimitedSize(Protobuf.computeSize(entry))
        if sizeWith(entrySize) <= limit:
          control.field.add(entry)
          controlPayloadSize += entrySize
          continue
        var part = entry.withoutIds()
        let emptySize = Protobuf.computeSize(part)
        var partSize = emptySize
        for id in entry.messageIDs:
          let idSize = lengthDelimitedSize(id.len)
          if lengthDelimitedSize(lengthDelimitedSize(emptySize + idSize)) > limit:
            warn "control message ID exceeds RPC budget; ID will not be sent",
              encodedSize = idSize, maxControlSize = limit
            continue
          if sizeWith(lengthDelimitedSize(partSize + idSize)) > limit:
            if part.messageIDs.len > 0:
              control.field.add(move(part))
              controlPayloadSize += lengthDelimitedSize(partSize)
              part = entry.withoutIds()
              partSize = emptySize
            flush()
          part.messageIDs.add(id)
          partSize += idSize
        if part.messageIDs.len > 0 or entry.messageIDs.len == 0:
          addEntry(field, move(part), partSize)

    # Suppress unwanted relays before a large IHAVE list delays the notification.
    addIds(idontwant)
    addIds(ihave)
    addIds(iwant)
    for entry in original.graft:
      addEntry(graft, entry, Protobuf.computeSize(entry))
    for entry in original.prune:
      addEntry(prune, entry, Protobuf.computeSize(entry))

  if controlPayloadSize > 0 or Protobuf.computeSize(rpc) > 0:
    flush()
