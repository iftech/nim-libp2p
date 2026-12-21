# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/[os, strutils]
import ./[constants, common, managed, network]
import chronos
import ../../../../libp2p/[builders, protocols/waggle]

proc topic(index: byte): seq[byte] =
  @[byte 0, 255, index]

proc fixture(index, kind: byte, fromRust: bool): ObjectPieces =
  if kind == AbsentKind:
    return ObjectPieces()
  if kind == EmptyIdKind:
    return ObjectPieces(objectId: Opt.some(newSeq[byte]()))
  var message = ObjectPieces(
    objectId:
      Opt.some(@[if fromRust: RustObjectPrefix else: NimObjectPrefix, index, kind])
  )
  if kind != PayloadKind or fromRust:
    message.piecesMetadata = Opt.some(
      if kind == EmptyFieldsKind:
        newSeq[byte]()
      else:
        @[byte 0, 255, 1]
    )
  if kind != MetadataOnlyKind:
    var payload: seq[byte]
    if kind == PayloadKind:
      for i in 0 .. 255:
        payload.add(byte i)
    message.pieces = Opt.some(payload)
  return message

proc awaitStage(
    stage: Future[void], receiving: seq[Future[LPResult[void]]], description: string
) {.async.} =
  var pending = @[FutureBase(stage)]
  for task in receiving:
    pending.add(task)
  try:
    discard await race(pending).wait(EventTimeout)
    for task in receiving:
      if task.finished:
        let outcome = task.read()
        if outcome.isErr:
          raise newException(
            IOError,
            "Subscription failed while waiting for " & description & ": " &
              $outcome.error,
          )
        raise
          newException(IOError, "Subscription closed while waiting for " & description)
    await stage
  except AsyncTimeoutError:
    raise newException(IOError, "Timed out waiting for " & description)

proc run(address: string, raw = false) {.async.} =
  let subscribed = Future[void].Raising([CancelledError]).init()
  var senders: array[2, PieceSender]
  let
    client = newInteropPeer(address)
    peer = client.peer
    switch = client.switch
    waggle = client.mountWaggle(
      proc(event: WaggleEvent) =
        if event.kind == WaggleEventKind.Subscribed and event.peerId == peer and
            event.topicId in [topic(0), topic(1)]:
          let index = event.topicId[^1]
          doAssert senders[index] == nil
          senders[index] = event.sender
          if senders[0] != nil and senders[1] != nil:
            subscribed.complete()
    )
  var receiving: seq[Future[LPResult[void]]]
  defer:
    for task in receiving:
      await task.cancelAndWait()
    await client.stop()

  await switch.start()
  await client.connect()

  var received: array[2, byte]
  let fixturesReceived = Future[void].Raising([CancelledError]).init()
  let confirmed = Future[void].Raising([CancelledError]).init()
  proc onPieces(
      source: PeerId, t: seq[byte], msg: ObjectPieces
  ) {.async: (raises: [CancelledError]).} =
    doAssert source == peer
    if msg.objectId == Opt.some(@[RustObjectPrefix, 255]):
      doAssert received == [EmptyIdKind + 1, EmptyIdKind + 1]
      doAssert t == topic(0)
      doAssert msg.piecesMetadata == Opt.some(newSeq[byte]())
      doAssert msg.pieces == Opt.some(@[byte 1])
      doAssert not confirmed.finished
      confirmed.complete()
    else:
      doAssert t in [topic(0), topic(1)]
      let index = t[^1]
      let kind = received[index]
      doAssert kind in FixtureKinds and msg == fixture(index, kind, fromRust = true)
      inc received[index]
      if received == [EmptyIdKind + 1, EmptyIdKind + 1]:
        fixturesReceived.complete()

  for index in 0.byte .. 1.byte:
    if raw:
      doAssert waggle.subscribe(topic(index), onPieces).get().added
    else:
      let stream = await switch.dial(peer, WaggleCodec)
      receiving.add(waggle.subscribe(stream, topic(index), onPieces))
  await awaitStage(subscribed, receiving, "Rust subscriptions to both topics")
  # The two directions open independently. Wait for Rust to accept both
  # subscriptions before replying through its senders.
  await awaitStage(fixturesReceived, receiving, "Rust fixtures on both topics")
  for index in 0.byte .. 1.byte:
    for kind in FixtureKinds:
      let msg = fixture(index, kind, fromRust = false)
      if raw:
        doAssert (await senders[index].send(msg)).get()
      else:
        doAssert (await waggle.send(peer, topic(index), msg)).get()
  await awaitStage(confirmed, receiving, "Rust acknowledgement")
  doAssert (
    await waggle.send(
      peer,
      topic(0),
      ObjectPieces(
        objectId: Opt.some(@[NimObjectPrefix, 255]), pieces: Opt.some(@[byte 1])
      ),
    )
  ).get()
  # The Rust peer exits only after validating our final acknowledgement.
  await awaitStage(
    client.disconnected, @[], "Rust disconnect after the final acknowledgement"
  )
  echo "Nim verified 10 Rust messages across 2 topics and Rust's acknowledgement"

when isMainModule:
  const usage =
    "usage: peer <multiaddress/p2p/peer-id> [raw|reconcile|topology [1|4]|lifecycle|pressure]"
  if paramCount() notin [1, 2, 3] or "/p2p/" notin paramStr(1):
    quit(usage, 1)
  if paramCount() >= 2:
    case paramStr(2)
    of "raw":
      if paramCount() != 2:
        quit(usage, 1)
      waitFor run(paramStr(1), raw = true).wait(60.seconds)
    of ReconcileScenario:
      if paramCount() != 2:
        quit(usage, 1)
      waitFor managedInterop(paramStr(1)).wait(60.seconds)
    of TopologyScenario:
      if paramCount() == 3 and paramStr(3) notin ["1", "4"]:
        quit(usage, 1)
      let initial = if paramCount() == 3 and paramStr(3) == "4": 4.byte else: 1.byte
      waitFor networkInterop(paramStr(1), paramStr(2), initial).wait(60.seconds)
    of LifecycleScenario, PressureScenario:
      if paramCount() != 2:
        quit(usage, 1)
      waitFor networkInterop(paramStr(1), paramStr(2)).wait(60.seconds)
    else:
      quit(usage, 1)
  else:
    waitFor run(paramStr(1)).wait(60.seconds)
