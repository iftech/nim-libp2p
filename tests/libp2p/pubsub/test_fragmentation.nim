# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/strutils
import results
import ../../../libp2p/protocols/pubsub/rpc/[messages, protobuf, fragmentation]
import ../../tools/unittest

suite "Control RPC fragmentation":
  test "mixed fields survive splitting exactly once and in order":
    var ids: seq[MessageId]
    for size in [0, 1, 127, 128, 255, 16383, 16384]:
      ids.add(newSeq[byte](size))
    let control = ControlMessage(
      ihave: @[
        ControlIHave(topicID: "first", messageIDs: ids),
        ControlIHave(topicID: "second", messageIDs: ids),
        ControlIHave(topicID: "empty"),
      ],
      iwant: @[ControlIWant(messageIDs: ids)],
      idontwant: @[ControlIWant(messageIDs: ids)],
      graft: @[ControlGraft(topicID: "grafted")],
      prune: @[ControlPrune(topicID: "pruned", backoff: 42)],
      extensions: Opt.some(ControlExtensions(topicStreams: Opt.some(true))),
    )
    let msg = RPCMsg(
      subscriptions: @[
        SubOpts(topic: Opt.some("first"), subscribe: Opt.some(true)),
        SubOpts(topic: Opt.some("second"), subscribe: Opt.some(false)),
      ],
      control: Opt.some(control),
      messages: @[Message(topic: "first", data: @[1.byte])],
      pingpongExtension: Opt.some(PingPongExtensionRPC(ping: Opt.some(@[2.byte]))),
    )
    let original = msg.encode(false)
    for limit in [16450, 32768, MaxControlBytesPerRpc]:
      var
        subscriptions: seq[SubOpts]
        first, second, wanted, unwanted: seq[MessageId]
        grafts: seq[ControlGraft]
        prunes: seq[ControlPrune]
        empty, extensions, parts: int
      for part in msg.splitControl(limit):
        # Measure actual wire bytes independently of the splitter's accounting.
        let envelope = RPCMsg(subscriptions: part.subscriptions, control: part.control)
        check:
          envelope.encode(false).len <= limit
          envelope.encode(false).len == part.controlSize()
        if parts == 0:
          check:
            part.messages == msg.messages
            part.pingpongExtension == msg.pingpongExtension
            part.control.get().extensions == control.extensions
        else:
          check:
            part.messages.len == 0
            part.pingpongExtension.isNone
        inc parts
        subscriptions.add(part.subscriptions)
        if part.control.isSome:
          let c = part.control.get()
          for entry in c.ihave:
            case entry.topicID
            of "first":
              first.add(entry.messageIDs)
            of "second":
              second.add(entry.messageIDs)
            of "empty":
              inc empty
            else:
              raiseAssert "unexpected IHAVE topic: " & entry.topicID
          for entry in c.iwant:
            wanted.add(entry.messageIDs)
          for entry in c.idontwant:
            unwanted.add(entry.messageIDs)
          grafts.add(c.graft)
          prunes.add(c.prune)
          if c.extensions.isSome:
            check c.extensions == control.extensions
            inc extensions
      check:
        subscriptions == msg.subscriptions
        first == ids
        second == ids
        wanted == ids
        unwanted == ids
        grafts == control.graft
        prunes == control.prune
        empty == 1
        extensions == 1
        msg.encode(false) == original

  test "IDONTWANT precedes fragmented IHAVE traffic":
    let unwanted = @[@[1.byte], @[2.byte]]
    let advertised = @[newSeq[byte](100), newSeq[byte](100)]
    let msg = RPCMsg.withControl(
      ControlMessage(
        ihave: @[ControlIHave(topicID: "topic", messageIDs: advertised)],
        idontwant: @[ControlIWant(messageIDs: unwanted)],
        graft: @[ControlGraft(topicID: "topic")],
        prune: @[ControlPrune(topicID: "other")],
      )
    )
    var parts = 0
    var received: seq[MessageId]
    for part in msg.splitControl(128):
      check part.encode(false).len <= 128
      let control = part.control.get()
      if parts == 0:
        check control.idontwant == msg.control.get().idontwant
      else:
        check control.idontwant.len == 0
      for entry in control.ihave:
        received.add(entry.messageIDs)
      inc parts
    check:
      parts > 1
      received == advertised

  test "exact byte boundary includes both nested length prefixes":
    let msg = RPCMsg.withControl(
      ControlMessage(
        ihave:
          @[ControlIHave(topicID: "topic", messageIDs: @[newSeq[byte](127), @[1.byte]])]
      )
    )
    let size = msg.encode(false).len
    for limit in [size - 1, size, size + 1]:
      var parts = 0
      var ids: seq[MessageId]
      for part in msg.splitControl(limit):
        check part.encode(false).len <= limit
        for entry in part.control.get().ihave:
          ids.add(entry.messageIDs)
        inc parts
      check:
        parts == (if limit < size: 2 else: 1)
        ids == msg.control.get().ihave[0].messageIDs

  test "subscriptions split and indivisible oversized entries do not block valid fields":
    let sub = SubOpts(topic: Opt.some("topic"), subscribe: Opt.some(true))
    let msg = RPCMsg(
      subscriptions: @[sub, SubOpts(topic: Opt.some(repeat('x', 200))), sub],
      control: Opt.some(
        ControlMessage(
          ihave: @[
            ControlIHave(topicID: "topic", messageIDs: @[newSeq[byte](200), @[1.byte]])
          ],
          graft: @[ControlGraft(topicID: repeat('x', 200)), ControlGraft(topicID: "ok")],
        )
      ),
    )
    var
      subscriptions: seq[SubOpts]
      ids: seq[MessageId]
      grafts: seq[ControlGraft]
    for part in msg.splitControl(16):
      check part.encode(false).len <= 16
      subscriptions.add(part.subscriptions)
      if part.control.isSome:
        for entry in part.control.get().ihave:
          ids.add(entry.messageIDs)
        grafts.add(part.control.get().graft)
    check:
      subscriptions == @[sub, sub]
      ids == @[@[1.byte]]
      grafts == @[ControlGraft(topicID: "ok")]
