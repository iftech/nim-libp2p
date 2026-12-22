# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[importutils, strutils, tables]
import chronos, chronicles, json_serialization, stew/byteutils
import
  ../../../libp2p/[
    errors,
    stream/connection,
    transports/transport,
    transports/tcptransport,
    multiaddress,
    muxers/mplex/mplex,
    peerinfo,
    crypto/crypto,
    crypto/curve25519,
    crypto/mlkem768,
    protocols/protocol,
    protocols/secure/noise,
    protocols/secure/noisecommon,
    protocols/secure/noisehfs,
    protocols/secure/secure,
    upgrademngrs/upgrade,
    utils/redact,
  ]
import ../../tools/[unittest, crypto, futures, multiaddress, switch_builder]

const
  TestCodec = ProtoCodec("/test/proto/1.0.0")
  jsonMarker = Json.encode(Redacted)

  # Field offsets inside the XXhfs handshake messages.
  DhLen = 32 # an X25519 public key
  TagLen = 16 # a ChaChaPoly tag
  Ekem1Len = MLKEM768CiphertextLen + TagLen
  Ekem1Start = DhLen # message B: e, ekem1, s, payload
  StaticStartB = Ekem1Start + Ekem1Len
  PayloadStartB = StaticStartB + DhLen + TagLen
  PayloadStartC = DhLen + TagLen # message C: s, payload

  Completed = "handshake completed"

type
  TestProto = ref object of LPProtocol

  HsMessage = enum
    msgA
    msgB
    msgC

  ResponderFault = enum
    honest
    kemMixedBeforeEncrypt
    ekem1TagFlipped
    staticTagFlipped

  RejectionOutcome = object
    error: string
    responderCompleted: bool
    timeoutRestored: bool

  MessageBFactory = proc(messageA: seq[byte]): seq[byte] {.gcsafe, raises: [].}

proc new(T: typedesc[TestProto]): T =
  let p = T()
  proc handle(stream: Stream, proto: ProtoCodec) {.async: (raises: [CancelledError]).} =
    try:
      let msg = string.fromBytes(await stream.readLp(1024))
      check "Hello!" == msg
      await stream.writeLp("Hello!")
    except LPStreamError:
      raiseAssert "LPStreamError while handling connection"
    finally:
      await stream.close()

  p.codec = TestCodec
  p.handler = handle
  p

proc hybridSwitch(hfsFirst = true): Switch =
  ## A switch with both NoiseHFS and classical Noise mounted. `hfsFirst`
  ## flips the order of the two builder calls, which must not matter.
  var b = SwitchBuilder.new().withRng(rng())
  b =
    if hfsFirst:
      b.withNoiseHFS().withNoise()
    else:
      b.withNoise().withNoiseHFS()
  b.withAddress(TcpWildcardAddress).withTcpTransport().withMplex().build()

proc securedWith(dialer, listener: Switch): Future[ProtoCodec] {.async.} =
  ## Dials `listener` from `dialer`, exchanges one message, and returns the
  ## secure channel codec multistream-select settled on for the connection.
  let conn = await dialer.dial(listener.peerId, listener.peerAddrs, TestCodec)
  await conn.writeLp("Hello!")
  check string.fromBytes(await conn.readLp(1024)) == "Hello!"
  await conn.close()

  let muxer = dialer.connManager.getConnections()[listener.peerId][0]
  SecureConn(muxer.connection).stream.protocol

proc hsFrame(body: seq[byte]): seq[byte] =
  ## A Noise handshake message as it goes on the wire: a 2-byte big-endian
  ## length, then the body.
  @[byte(body.len shr 8), byte(body.len and 0xff)] & body

proc readHsFrame(conn: Connection): Future[seq[byte]] {.async.} =
  ## Reads one Noise handshake message off the wire and returns its body.
  var lenBytes: array[2, byte]
  await conn.readExactly(addr lenBytes[0], lenBytes.len)
  var body = newSeq[byte]((lenBytes[0].int shl 8) or lenBytes[1].int)
  if body.len > 0:
    await conn.readExactly(addr body[0], body.len)
  return body

proc handshakeOutcome(noise: NoiseHFS, conn: Connection): Future[string] {.async.} =
  ## Runs `noise`'s side of a handshake over `conn` and says how it ended:
  ## `Completed`, or the name of the error it raised.
  try:
    let sconn = await noise.secure(conn, Opt.none(PeerId))
    await sconn.close()
    return Completed
  except NoiseHFSHandshakeError as e:
    return e.msg
  except NoiseDecryptTagError:
    return "NoiseDecryptTagError"
  except LPStreamError as e:
    return $e.name
  finally:
    await conn.close()

proc rejectedIdentity(
    wrongPeerId = false, invalidSignature = false
): Future[RejectionOutcome] {.async.} =
  let
    serverKey = PrivateKey.random()
    serverInfo = PeerInfo.newUnsignedPeerInfo(serverKey).get()
    otherKey = PrivateKey.random()
    serverNoise = NoiseHFS.new(rng(), serverKey)
    serverTransport: TcpTransport = TcpTransport.new(upgrade = Upgrade())
    clientTransport: TcpTransport = TcpTransport.new(upgrade = Upgrade())

  if invalidSignature:
    privateAccess(NoiseHFS)
    serverNoise.localPrivateKey = otherKey

  await serverTransport.start(@[TcpWildcardAddress])

  proc acceptHandler(): Future[bool] {.async.} =
    let conn = await serverTransport.accept()
    try:
      let sconn = await serverNoise.secure(conn, Opt.none(PeerId))
      await sconn.close()
      return true
    except LPStreamError:
      return false
    finally:
      await conn.close()

  var outcome: RejectionOutcome
  let responder = acceptHandler()
  try:
    let
      clientNoise = NoiseHFS.new(rng(), PrivateKey.random())
      expectedPeerId =
        if wrongPeerId:
          PeerInfo.newUnsignedPeerInfo(otherKey).get().peerId
        else:
          serverInfo.peerId
      conn = await clientTransport.dial(serverTransport.addrs[0])
      timeoutBefore = conn.timeout

    try:
      let sconn = await clientNoise.secure(conn, Opt.some(expectedPeerId))
      await sconn.close()
    except NoiseHandshakeError as e:
      outcome.error = e.msg
    finally:
      outcome.timeoutRestored = conn.timeout == timeoutBefore
      await conn.close()

    outcome.responderCompleted = await responder
  finally:
    await responder.cancelAndWait()
    await serverTransport.stop()
    await clientTransport.stop()
  return outcome

proc responderError(messageA: seq[byte]): Future[string] {.async.} =
  ## Sends `messageA` to a NoiseHFS responder as the first handshake message
  ## and returns the message of the error its handshake raises.
  let
    serverNoise = NoiseHFS.new(rng(), PrivateKey.random())
    transport1: TcpTransport = TcpTransport.new(upgrade = Upgrade())
    transport2: TcpTransport = TcpTransport.new(upgrade = Upgrade())
  await transport1.start(@[TcpWildcardAddress])

  proc acceptHandler(): Future[string] {.async.} =
    let conn = await transport1.accept()
    try:
      let sconn = await serverNoise.secure(conn, Opt.none(PeerId))
      await sconn.close()
      return "handshake completed"
    except NoiseHFSHandshakeError as e:
      return e.msg
    finally:
      await conn.close()

  let
    acceptFut = acceptHandler()
    conn = await transport2.dial(transport1.addrs[0])
  await conn.write(hsFrame(messageA))
  let errorMsg = await acceptFut

  await conn.close()
  await transport1.stop()
  await transport2.stop()
  return errorMsg

proc initiatorError(makeMessageB: MessageBFactory): Future[string] {.async.} =
  ## Answers a NoiseHFS initiator's first handshake message with whatever
  ## `makeMessageB` builds from it, and returns how the initiator's handshake
  ## ended: `Completed`, the message of the error it raised, or the type name
  ## when the handshake cipher rejects the message.
  let
    clientNoise = NoiseHFS.new(rng(), PrivateKey.random())
    transport1: TcpTransport = TcpTransport.new(upgrade = Upgrade())
    transport2: TcpTransport = TcpTransport.new(upgrade = Upgrade())
  await transport1.start(@[TcpWildcardAddress])

  proc acceptHandler() {.async.} =
    let conn = await transport1.accept()
    try:
      let messageA = await conn.readHsFrame()
      await conn.write(hsFrame(makeMessageB(messageA)))
      # An initiator that accepted message B answers with message C: take it
      # off the wire so that its write completes. One that refused hangs up.
      discard await conn.readHsFrame()
    except LPStreamError:
      discard
    finally:
      await conn.close()

  let
    acceptFut = acceptHandler()
    conn = await transport2.dial(transport1.addrs[0])
    outcome = await clientNoise.handshakeOutcome(conn)

  await acceptFut
  await transport1.stop()
  await transport2.stop()
  return outcome

proc initiatorError(messageB: seq[byte]): Future[string] =
  initiatorError(
    proc(messageA: seq[byte]): seq[byte] =
      messageB
  )

proc sealField(
    ss: var SymmetricState, data: openArray[byte], flipTag: bool
): seq[byte] =
  ## `EncryptAndHash`. With `flipTag`, what a sender would produce whose tag
  ## is one bit off but who carries on regardless: the bad bytes go on the
  ## wire and into `h`, so every later field is still consistent with the
  ## transcript the receiver sees. Only the tag check on this very field can
  ## catch it. (The cipher nonce is left as it was, which is fine here: a
  ## `mixKey` follows each field this is used on and resets it.)
  try:
    if not flipTag:
      return ss.encryptAndHash(data)
    var
      probe = ss
      sealed = probe.encryptAndHash(data)
    sealed[^1] = sealed[^1] xor 1
    ss.mixHash(sealed)
    return sealed
  except NoiseNonceMaxError as e:
    raiseAssert e.msg

proc responderMessageB(messageA: seq[byte], fault: ResponderFault): seq[byte] =
  ## The second XXhfs message, written out token by token from
  ## NOISE_HFS_SPEC.md rather than produced by `noisehfs.nim`, so that it can
  ## also be built wrongly on purpose. `honest` is the control: the real
  ## initiator must complete its handshake against it.
  check messageA.len == DhLen + MLKEM768PublicKeyLen
  let
    identity = PrivateKey.random()
    identityBytes = identity.getPublicKey().get().getBytes().get()
    s = genKeyPair(rng())
    e = genKeyPair(rng())
    re = intoCurve25519Key(messageA.toOpenArray(0, DhLen - 1))
    re1 = messageA[DhLen .. ^1]

  var ss = SymmetricState.init(ProtocolXXHFSName)
  ss.mixHash(default(seq[byte])) # empty prologue
  ss.mixHash(re) # <- e
  ss.mixHash(re1) # <- e1
  ss.mixHash(default(seq[byte])) # <- empty payload

  var messageB = e.publicKey.getBytes # -> e
  ss.mixHash(e.publicKey)
  ss.mixKeyDh(e.privateKey, re) # ee

  var
    kemCiphertext: MLKEM768CiphertextBytes
    kemSecret: MLKEM768SharedSecret
  check mlkem768.encapsulate(re1, kemCiphertext, kemSecret).isOk
  if fault == kemMixedBeforeEncrypt:
    ss.mixKey(kemSecret.bytes)
  messageB.add(ss.sealField(kemCiphertext, fault == ekem1TagFlipped)) # -> ekem1
  if fault != kemMixedBeforeEncrypt:
    ss.mixKey(kemSecret.bytes)

  messageB.add(ss.sealField(s.publicKey, fault == staticTagFlipped)) # -> s
  ss.mixKeyDh(s.privateKey, re) # es

  try:
    let payload = encodeHandshakePayload(identity, identityBytes, s.publicKey, @[])
    messageB.add(ss.sealField(payload, false))
  except NoiseHandshakeError as e:
    raiseAssert e.msg
  messageB

proc initiatorOutcome(fault: ResponderFault): Future[string] =
  initiatorError(
    proc(messageA: seq[byte]): seq[byte] =
      responderMessageB(messageA, fault)
  )

proc tamperedHandshake(
    target: Opt[HsMessage], offset = 0
): Future[tuple[initiator, responder: string]] {.async.} =
  ## Runs a handshake between two real NoiseHFS peers through a relay that
  ## flips one bit of byte `offset` of the `target` message, or of nothing
  ## for `Opt.none`. Returns how each side's handshake ended.
  let
    serverNoise = NoiseHFS.new(rng(), PrivateKey.random())
    clientNoise = NoiseHFS.new(rng(), PrivateKey.random())
    serverTransport: TcpTransport = TcpTransport.new(upgrade = Upgrade())
    relayTransport: TcpTransport = TcpTransport.new(upgrade = Upgrade())
    clientTransport: TcpTransport = TcpTransport.new(upgrade = Upgrade())
  await serverTransport.start(@[TcpWildcardAddress])
  await relayTransport.start(@[TcpWildcardAddress])

  proc serve(): Future[string] {.async.} =
    let conn = await serverTransport.accept()
    return await serverNoise.handshakeOutcome(conn)

  proc relay() {.async.} =
    let
      toClient = await relayTransport.accept()
      toServer = await clientTransport.dial(serverTransport.addrs[0])
    try:
      for message in HsMessage:
        let (source, sink) =
          if message == msgB:
            (toServer, toClient)
          else:
            (toClient, toServer)
        var body = await source.readHsFrame()
        if target == Opt.some(message):
          body[offset] = body[offset] xor 1
        await sink.write(hsFrame(body))
    except LPStreamError:
      discard # the side that refused a message has hung up
    finally:
      await toClient.close()
      await toServer.close()

  let
    serveFut = serve()
    relayFut = relay()
    conn = await clientTransport.dial(relayTransport.addrs[0])
    initiator = await clientNoise.handshakeOutcome(conn)

  await relayFut
  let responder = await serveFut
  await serverTransport.stop()
  await relayTransport.stop()
  await clientTransport.stop()
  return (initiator, responder)

suite "NoiseHFS":
  teardown:
    checkTrackers()

  let ma = TcpWildcardAddress

  test "protocol id matches the published XXhfs profile identifier":
    check $NoiseHFSCodec == "/noise-mlkem768-hfs/0.2.0"
    check ProtocolXXHFSName == "Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256"

  test "NoiseHFS is redacted via `$`, Chronicles and Json.encode":
    let noiseHFS = NoiseHFS.new(rng(), PrivateKey.random())
    check:
      $noiseHFS == Redacted
      Json.encode(noiseHFS) == jsonMarker
      chroniclesFormatItIMPL(noiseHFS) == Redacted

  asyncTest "e2e: both directions carry data over NoiseHFS":
    # A handshake that completes only proves both sides agree on the
    # handshake hash. Each side must also decrypt what the other encrypts:
    # that is what catches the two transport cipher states being swapped.
    let
      server = @[ma]
      serverPrivKey = PrivateKey.random()
      serverInfo = PeerInfo.newUnsignedPeerInfo(serverPrivKey).get()
      serverNoise = NoiseHFS.new(rng(), serverPrivKey)

    let transport1: TcpTransport = TcpTransport.new(upgrade = Upgrade())
    asyncSpawn transport1.start(server)

    proc acceptHandler(): Future[string] {.async.} =
      let conn = await transport1.accept()
      let sconn = await serverNoise.secure(conn, Opt.none(PeerId))
      try:
        await sconn.write("Hello!")
        var reply = newSeq[byte](8)
        await sconn.readExactly(addr reply[0], reply.len)
        return string.fromBytes(reply)
      finally:
        await sconn.close()
        await conn.close()

    let
      acceptFut = acceptHandler()
      transport2: TcpTransport = TcpTransport.new(upgrade = Upgrade())
      clientPrivKey = PrivateKey.random()
      clientNoise = NoiseHFS.new(rng(), clientPrivKey)
      conn = await transport2.dial(transport1.addrs[0])

    let sconn = await clientNoise.secure(conn, Opt.some(serverInfo.peerId))

    var msg = newSeq[byte](6)
    await sconn.readExactly(addr msg[0], msg.len)
    await sconn.write("Hi back!")
    let serverReceived = await acceptFut

    await sconn.close()
    await conn.close()
    await transport1.stop()
    await transport2.stop()

    check string.fromBytes(msg) == "Hello!"
    check serverReceived == "Hi back!"

  asyncTest "e2e: rejects a peer id mismatch before sending message C":
    let res = await rejectedIdentity(wrongPeerId = true)
    check:
      res.error.startsWith("Noise handshake, peer id don't match! ")
      not res.responderCompleted
      res.timeoutRestored

  asyncTest "e2e: rejects an invalid signature before sending message C":
    let res = await rejectedIdentity(invalidSignature = true)
    check:
      res.error == "Noise handshake signature verify failed."
      not res.responderCompleted
      res.timeoutRestored

  asyncTest "e2e: the responder rejects a malformed first message":
    var e = newSeq[byte](32)
    e[0] = 9 # the X25519 base point: a well-formed ephemeral key
    # Every 12-bit coefficient is 0xFFF, above the ML-KEM modulus 3329: the
    # right length for e1, but not a valid encapsulation key.
    var badE1 = newSeq[byte](MLKEM768PublicKeyLen)
    for b in badE1.mitems:
      b = 0xff
    # A valid e1, for the message that is well-formed up to its last byte.
    var goodE1: MLKEM768KeyPair
    mlkem768.generateKeyPair(goodE1)

    let
      shortE = await responderError(e[0 ..< 16])
      missingE1 = await responderError(e)
      shortE1 = await responderError(e & badE1[0 ..< 100])
      invalidE1 = await responderError(e & badE1)
      trailingByte = await responderError(e & @(goodE1.publicKey) & @[0'u8])

    check:
      shortE == "NoiseHFS e, expected more data"
      missingE1 == "NoiseHFS e1, expected more data"
      shortE1 == "NoiseHFS e1, expected more data"
      invalidE1 == "NoiseHFS ekem1, invalid remote e1"
      trailingByte == "NoiseHFS message A, unexpected payload"

  asyncTest "e2e: the initiator rejects a malformed second message":
    var e = newSeq[byte](32)
    e[0] = 9

    let
      shortE = await initiatorError(e[0 ..< 16])
      shortEkem1 = await initiatorError(e & newSeq[byte](Ekem1Len - 1))
      # The right length, but not encrypted under the handshake key: the
      # AEAD tag check fails before the ciphertext reaches decapsulation.
      forgedEkem1 = await initiatorError(e & newSeq[byte](Ekem1Len + 48))

    check:
      shortE == "NoiseHFS e, expected more data"
      shortEkem1 == "NoiseHFS ekem1, expected more data"
      forgedEkem1 == "NoiseDecryptTagError"

  asyncTest "e2e: the initiator needs ekem1 encrypted before the KEM secret is mixed in":
    # NOISE_HFS_SPEC.md, "ekem1 token ordering": the responder encrypts the
    # KEM ciphertext under the key left by `ee`, and only then mixes in the
    # KEM shared secret. The responder here is written from that section,
    # not taken from `noisehfs.nim`: the initiator must complete against it,
    # and must refuse the same responder with the two steps swapped.
    check:
      (await initiatorOutcome(honest)) == Completed
      (await initiatorOutcome(kemMixedBeforeEncrypt)) == "NoiseDecryptTagError"

  asyncTest "e2e: the initiator checks the tags of ekem1 and s on their own":
    # The responder here sends a wrong tag on one field and then carries on
    # with a transcript that includes it, so no later tag can catch it.
    check:
      (await initiatorOutcome(ekem1TagFlipped)) == "NoiseDecryptTagError"
      (await initiatorOutcome(staticTagFlipped)) == "NoiseDecryptTagError"

  asyncTest "e2e: a relay that changes nothing lets the handshake complete":
    let (initiator, responder) = await tamperedHandshake(Opt.none(HsMessage))
    check:
      initiator == Completed
      responder == Completed

  asyncTest "e2e: a byte flipped in any encrypted field of message B fails the initiator":
    for offset in [Ekem1Start, StaticStartB, PayloadStartB]:
      let (initiator, responder) = await tamperedHandshake(Opt.some(msgB), offset)
      check:
        initiator == "NoiseDecryptTagError"
        responder != Completed

  asyncTest "e2e: a byte flipped in message C fails the responder, not the initiator":
    # XX gives its last message no confirmation: the initiator has nothing
    # left to read, so its handshake reports success and it is the
    # responder that refuses the connection.
    for offset in [0, PayloadStartC]: # s, then the payload
      let (initiator, responder) = await tamperedHandshake(Opt.some(msgC), offset)
      check:
        initiator == Completed
        responder == "NoiseDecryptTagError"

  asyncTest "e2e: cancelling a handshake midway restores the connection timeout":
    let
      clientNoise = NoiseHFS.new(rng(), PrivateKey.random())
      transport1: TcpTransport = TcpTransport.new(upgrade = Upgrade())
      transport2: TcpTransport = TcpTransport.new(upgrade = Upgrade())
      gotMessageA = newFuture[void]()
      release = newFuture[void]()
    await transport1.start(@[ma])

    proc acceptHandler() {.async.} =
      # Takes the first message and then never answers.
      let conn = await transport1.accept()
      try:
        discard await conn.readHsFrame()
        gotMessageA.complete()
        await release
      finally:
        await conn.close()

    let
      acceptFut = acceptHandler()
      conn = await transport2.dial(transport1.addrs[0])
      timeoutBefore = conn.timeout
      secureFut = clientNoise.secure(conn, Opt.none(PeerId))

    await gotMessageA # the initiator is now waiting for the second message
    let timeoutDuring = conn.timeout
    await secureFut.cancelAndWait()

    check:
      secureFut.cancelled()
      timeoutBefore != HandshakeTimeout
      timeoutDuring == HandshakeTimeout
      conn.timeout == timeoutBefore

    release.complete()
    await acceptFut
    await conn.close()
    await transport1.stop()
    await transport2.stop()

  asyncTest "e2e: two hybrid switches negotiate NoiseHFS, whatever the builder order":
    for (dialerHfsFirst, listenerHfsFirst) in [
      (true, true), (false, false), (true, false), (false, true)
    ]:
      let
        listener = hybridSwitch(listenerHfsFirst)
        dialer = hybridSwitch(dialerHfsFirst)
      listener.mount(TestProto.new())
      await listener.start()
      await dialer.start()

      check (await dialer.securedWith(listener)) == NoiseHFSCodec

      await allFuturesRaising(listener.stop(), dialer.stop())

  asyncTest "e2e: a hybrid switch falls back to /noise with a classical-only peer":
    block: # hybrid dials classical
      let
        listener = makeStandardSwitch(TcpWildcardAddress)
        dialer = hybridSwitch()
      listener.mount(TestProto.new())
      await listener.start()
      await dialer.start()

      check (await dialer.securedWith(listener)) == NoiseCodec

      await allFuturesRaising(listener.stop(), dialer.stop())

    block: # classical dials hybrid
      let
        listener = hybridSwitch()
        dialer = makeStandardSwitch(TcpWildcardAddress)
      listener.mount(TestProto.new())
      await listener.start()
      await dialer.start()

      check (await dialer.securedWith(listener)) == NoiseCodec

      await allFuturesRaising(listener.stop(), dialer.stop())

  asyncTest "e2e: a NoiseHFS-only switch does not fall back to /noise":
    let
      listener = makeStandardSwitch(TcpWildcardAddress)
      dialer = SwitchBuilder
        .new()
        .withRng(rng())
        .withNoiseHFS()
        .withAddress(TcpWildcardAddress)
        .withTcpTransport()
        .withMplex()
        .build()
    listener.mount(TestProto.new())
    await listener.start()
    await dialer.start()

    expect DialFailedError:
      discard await dialer.dial(listener.peerId, listener.peerAddrs, TestCodec)

    await allFuturesRaising(listener.stop(), dialer.stop())

  asyncTest "e2e: early muxer negotiation works over NoiseHFS":
    let
      listener = hybridSwitch()
      dialer = hybridSwitch()
    listener.mount(TestProto.new())
    await listener.start()
    await dialer.start()

    check (await dialer.securedWith(listener)) == NoiseHFSCodec

    let
      initiatorMuxer = dialer.connManager.getConnections()[listener.peerId][0]
      responderMuxer = listener.connManager.getConnections()[dialer.peerId][0]
    check SecureConn(initiatorMuxer.connection).earlyMuxer == MplexCodec
    check SecureConn(responderMuxer.connection).earlyMuxer == MplexCodec

    await allFuturesRaising(listener.stop(), dialer.stop())
