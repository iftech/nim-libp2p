# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import ./[constants, common]
import chronos
import ../../../../tests/libp2p/protocols/waggle/utils
import ../../../../libp2p/builders

proc networkInterop*(address, mode: string, initial: byte = 1) {.async.} =
  let
    client = newInteropPeer(address)
    peer = client.peer
    switch = client.switch

  var have = initial
  var phase = 0.byte
  var unsubscribed = false
  let rustUnsubscribed = Future[void].Raising([CancelledError]).init()
  let confirmed = Future[void].Raising([CancelledError]).init()
  let readinessReceived = Future[void].Raising([CancelledError]).init()
  let reconstructed = Future[void].Raising([CancelledError]).init()
  var dataSubscribed, controlSubscribed: Future[void].Raising([CancelledError])
  var fullQueues = 0
  var waggle: Waggle
  let dataTopic = @[byte 0, 255, 1]
  let controlTopic = @[byte 0, 255, 0]

  proc onEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
    if event.kind == WaggleEventKind.FullQueue and mode == PressureScenario:
      inc fullQueues
      return

    doAssert event.kind notin {WaggleEventKind.InvalidData, WaggleEventKind.FullQueue}
    if mode == LifecycleScenario and event.kind == WaggleEventKind.Unsubscribed and
        event.topicId == dataTopic and phase == 1 and not rustUnsubscribed.finished:
      doAssert event.peerId == peer
      doAssert event.closeReason == WaggleCloseReason.Unsubscribed
      doAssert event.resetCode == Opt.some(WaggleUnsubscribe)
      rustUnsubscribed.complete()
    if event.kind == WaggleEventKind.Subscribed and event.peerId == peer:
      if event.topicId == dataTopic and not dataSubscribed.finished:
        dataSubscribed.complete()
      elif event.topicId == controlTopic and not controlSubscribed.finished:
        controlSubscribed.complete()
    if event.kind != WaggleEventKind.Received:
      return

    let msg = event.message
    if event.topicId == controlTopic:
      if mode == PressureScenario:
        doAssert msg.objectId.get().len == 2 and
          msg.objectId.get()[0] == RustObjectPrefix
        let ack = msg.objectId.get()[1]
        doAssert msg.pieces == Opt.some(@[ack])

        if ack == 0:
          doAssert not readinessReceived.finished
          readinessReceived.complete()
        else:
          doAssert ack == phase + 1
          doAssert ack <= 2
          phase = ack
        return

      if msg.objectId.get() == @[RustObjectPrefix, 1]:
        doAssert mode == TopologyScenario and msg.pieces == Opt.some(@[byte 1])
        readinessReceived.complete()
      elif msg.objectId.get() == @[RustObjectPrefix, 0]:
        doAssert mode == LifecycleScenario and phase == 1
        doAssert msg.pieces == Opt.some(@[byte 1])
        unsubscribed = true
      else:
        doAssert mode == TopologyScenario and
          msg.objectId.get() == @[RustObjectPrefix, 255]
        doAssert have == 7 and msg.pieces == Opt.some(@[byte 7])
        doAssert not confirmed.finished
        confirmed.complete()
      return

    doAssert event.topicId == dataTopic and msg.objectId.get() == @[byte 1]
    if msg.pieces.isNone:
      return

    let pieces = msg.pieces.get()
    doAssert pieces.len == 1

    if mode == TopologyScenario:
      doAssert pieces[0] > 0 and pieces[0] <= 7
      let newPieces = pieces[0] and not have
      doAssert newPieces > 0
      have = have or pieces[0]
      if readinessReceived.finished:
        doAssert waggle.publish(dataTopic, BitShard(id: @[byte 1], have: have)).isOk
      if have == 7:
        reconstructed.complete()
    else:
      doAssert pieces[0] == phase + 1
      doAssert pieces[0] <= 3
      phase = pieces[0]

  waggle = client.mountWaggle(
    onEvent,
    config = WaggleConfig(maxQueued: (if mode == PressureScenario: 1 else: 5000)),
  )

  defer:
    await client.stop()

  doAssert waggle.subscribe(dataTopic).get().added
  doAssert waggle.subscribe(controlTopic).get().added

  await switch.start()

  let connections = if mode == LifecycleScenario: 2 else: 1
  for epoch in 0 ..< connections:
    dataSubscribed = Future[void].Raising([CancelledError]).init()
    controlSubscribed = Future[void].Raising([CancelledError]).init()
    client.disconnected = Future[void].Raising([CancelledError]).init()
    await client.connect()
    try:
      doAssert await dataSubscribed.withTimeout(EventTimeout),
        "Timed out waiting for Rust data subscription"
      doAssert await controlSubscribed.withTimeout(EventTimeout),
        "Timed out waiting for Rust control subscription"

      if mode == PressureScenario:
        doAssert await readinessReceived.withTimeout(EventTimeout),
          "Timed out waiting for Rust readiness"

        doAssert waggle.publish(dataTopic, BitShard(id: @[byte 1], have: 1)).get() == 1
        doAssert waggle.publish(dataTopic, BitShard(id: @[byte 2], have: 1)).isErr
        doAssert fullQueues == 1

        while phase != 1:
          await sleepAsync(10.milliseconds)

        doAssert waggle.publish(dataTopic, BitShard(id: @[byte 2], have: 1)).get() == 1

        while phase != 2:
          await sleepAsync(10.milliseconds)

        doAssert (
          await waggle.send(
            peer,
            controlTopic,
            ObjectPieces(
              objectId: Opt.some(@[NimObjectPrefix, 255]), pieces: Opt.some(@[byte 2])
            ),
          )
        ).get()

        doAssert await client.disconnected.withTimeout(EventTimeout),
          "Timed out waiting for Rust disconnect"
      elif mode == TopologyScenario:
        doAssert await readinessReceived.withTimeout(EventTimeout),
          "Timed out waiting for Rust readiness"

        doAssert waggle.publish(dataTopic, BitShard(id: @[byte 1], have: have)).isOk

        doAssert await reconstructed.withTimeout(EventTimeout),
          "Timed out waiting for all pieces"

        doAssert (
          await waggle.send(
            peer,
            controlTopic,
            ObjectPieces(
              objectId: Opt.some(@[NimObjectPrefix, initial]),
              pieces: Opt.some(@[byte 7]),
            ),
          )
        ).get()

        doAssert await confirmed.withTimeout(EventTimeout),
          "Timed out waiting for Rust topology acknowledgement"

        doAssert (
          await waggle.send(
            peer,
            controlTopic,
            ObjectPieces(
              objectId: Opt.some(@[NimObjectPrefix, initial, 255]),
              pieces: Opt.some(@[byte 7]),
            ),
          )
        ).get()

        doAssert await client.disconnected.withTimeout(EventTimeout),
          "Timed out waiting for Rust disconnect"
      elif epoch == 0:
        while phase != 1:
          await sleepAsync(10.milliseconds)

        # Coordinate on the control stream so an idle data stream must close by itself.
        for step in [0.byte, 1.byte]:
          doAssert (
            await waggle.send(
              peer,
              controlTopic,
              ObjectPieces(
                objectId: Opt.some(@[NimObjectPrefix, step]),
                pieces: Opt.some(@[byte 1]),
              ),
            )
          ).get()
          if step == 0:
            doAssert await rustUnsubscribed.withTimeout(EventTimeout),
              "Timed out waiting for Rust to unsubscribe"
            dataSubscribed = Future[void].Raising([CancelledError]).init()

        doAssert await dataSubscribed.withTimeout(EventTimeout),
          "Timed out waiting for Rust to resubscribe"
        doAssert await waggle.unsubscribe(dataTopic)

        while not unsubscribed:
          await sleepAsync(10.milliseconds)

        doAssert waggle.subscribe(dataTopic).get().added

        while phase != 2:
          await sleepAsync(10.milliseconds)
      else:
        while phase != 3:
          await sleepAsync(10.milliseconds)

        doAssert (
          await waggle.send(
            peer,
            controlTopic,
            ObjectPieces(
              objectId: Opt.some(@[NimObjectPrefix, 255]), pieces: Opt.some(@[byte 3])
            ),
          )
        ).get()

        doAssert await client.disconnected.withTimeout(EventTimeout),
          "Timed out waiting for Rust disconnect"
    finally:
      await switch.disconnect(peer)

    while waggle.subscribers(dataTopic).len > 0 or
        waggle.subscribers(controlTopic).len > 0:
      await sleepAsync(10.milliseconds)

  echo "Nim verified ", mode, " interoperability"
