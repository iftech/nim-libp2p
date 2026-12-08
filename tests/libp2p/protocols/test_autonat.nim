# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[importutils, sets]
import chronos
import
  ../../../libp2p/[
    transports/tcptransport,
    upgrademngrs/upgrade,
    builders,
    protocols/connectivity/autonat/client,
    protocols/connectivity/autonat/server,
    stream/bufferstream,
    vbuffer,
    nameresolving/nameresolver,
    nameresolving/mockresolver,
  ]
import ../../stubs/transportstub
import ../../tools/[unittest, crypto, bufferstream, switch_builder, multiaddress]

proc makeAutonatSwitch(nameResolver: NameResolver = nil): Switch =
  return makeStandardSwitchBuilder(TcpAutoAddress)
    .withAutonat()
    .withNameResolver(nameResolver)
    .build()

proc makeSwitch(): Switch =
  return makeStandardSwitch(TcpAutoAddress)

proc makeAutonatServicePrivate(): Switch =
  var autonatProtocol = new LPProtocol
  autonatProtocol.handler = proc(
      stream: Stream, proto: ProtoCodec
  ) {.async: (raises: [CancelledError]).} =
    try:
      discard await stream.readLp(1024)
      await stream.writeLp(
        AutonatMsg(
          msgType: Opt.some(MsgType.DialResponse),
          response: Opt.some(
            AutonatDialResponse(
              status: Opt.some(DialError),
              text: Opt.some("dial failed"),
              ma: Opt.none(MultiAddress),
            )
          ),
        ).encode()
      )
    except LPStreamError:
      raiseAssert "Unexpected LPStreamError in autonat private service handler"
    finally:
      await stream.close()
  autonatProtocol.codec = AutonatCodec
  let switch = makeSwitch()
  switch.mount(autonatProtocol)
  switch

proc dialRequest(peerId: PeerId, addrs: seq[MultiAddress]): seq[byte] =
  AutonatMsg(
    msgType: Opt.some(MsgType.Dial),
    dial: Opt.some(
      AutonatDial(
        peerInfo: Opt.some(AutonatPeerInfo(id: Opt.some(peerId), addrs: addrs))
      )
    ),
  ).encode()

type RelayCase = object
  name: string
  addrs: seq[MultiAddress]
  expected: seq[MultiAddress]

proc dialResponse(
    autonat: Autonat, peerId: PeerId, observed: MultiAddress, addrs: seq[MultiAddress]
): Future[AutonatDialResponse] {.async.} =
  let
    responses = BufferStream.new()
    stream = TestBufferStream.new(
      proc(data: sink(seq[byte])) {.async: (raises: [CancelledError, LPStreamError]).} =
        await responses.pushData(data)
    )
  stream.peerId = peerId
  stream.observedAddr = Opt.some(observed)

  var request = initVBuffer()
  request.writeSeq(dialRequest(peerId, addrs))
  request.finish()

  let handled = autonat.handler(stream, AutonatCodec)
  try:
    await stream.pushData(request.buffer)
    AutonatMsg.decode(await responses.readLp(1024)).get().response.get()
  finally:
    await noCancel(stream.close())
    await noCancel(handled)
    await noCancel(responses.close())

suite "Autonat":
  teardown:
    checkTrackers()

  asyncTest "dialMe returns public address":
    let
      src = makeSwitch()
      dst = makeAutonatSwitch()
    await src.start()
    await dst.start()

    await src.connect(dst)
    let maddr =
      await AutonatClient.new().dialMe(src, dst.peerInfo.peerId, dst.peerInfo.addrs)
    check maddr in src.peerInfo.addrs
    await allFutures(src.stop(), dst.stop())

  asyncTest "dialMe handles dial error msg":
    let
      src = makeSwitch()
      dst = makeAutonatServicePrivate()

    await src.start()
    await dst.start()

    await src.connect(dst)
    expect AutonatUnreachableError:
      discard
        await AutonatClient.new().dialMe(src, dst.peerInfo.peerId, dst.peerInfo.addrs)
    await allFutures(src.stop(), dst.stop())

  asyncTest "Timeout is triggered in autonat handle":
    let
      src = makeSwitch()
      dst = makeSwitch()
      autonat = Autonat.new(dst, dialTimeout = 1.seconds)
      doesNothingListener = TcpTransport.new(upgrade = Upgrade())

    dst.mount(autonat)
    await src.start()
    await dst.start()
    await doesNothingListener.start(@[TcpWildcardAddress])

    await src.connect(dst)
    let stream = await src.dial(dst.peerInfo.peerId, @[AutonatCodec])
    # we ask to be dialed in the does nothing listener instead
    await stream.writeLp(dialRequest(src.peerInfo.peerId, doesNothingListener.addrs))
    let response = AutonatMsg.decode(await stream.readLp(1024)).get().response.get()
    check:
      response.status == DialError
      response.text == "Dial timeout"
      response.ma.isNone()
    await allFutures(doesNothingListener.stop(), src.stop(), dst.stop())

  test "Default stream limits admit one stream per peer and eight in total":
    let
      autonat = Autonat.new(nil)
      peers = PeerId.random(DefaultMaxIncomingStreamsTotal)
      extraPeer = PeerId.random()

    for peer in peers:
      check autonat.reserveIncoming(peer)
    check:
      not autonat.reserveIncoming(peers[0]) # per peer limit
      not autonat.reserveIncoming(extraPeer) # total limit

    autonat.releaseIncoming(peers[0])
    check autonat.reserveIncoming(extraPeer)

  test "A semaphore above the default raises the total stream limit to match":
    const semSize = DefaultMaxIncomingStreamsTotal * 2
    let
      autonat = Autonat.new(nil, semSize = semSize)
      peers = PeerId.random(semSize)

    for peer in peers:
      check autonat.reserveIncoming(peer)
    check not autonat.reserveIncoming(PeerId.random()) # total limit

  asyncTest "Dial is refused when no dial permit is free":
    let autonat = Autonat.new(nil, semSize = 1)
    privateAccess(Autonat)
    check autonat.sem.tryAcquire()

    let response =
      await autonat.dialResponse(PeerId.random(), ma("/ip4/1.2.3.4/tcp/4040"), @[])
    check:
      response.status == DialRefused
      response.text == "Too many concurrent dials"
      response.ma.isNone()

  asyncTest "Dial skips relayed addresses and dials only the non-relayed ones":
    let
      observed = ma("/ip4/1.2.3.4/tcp/4040")
      relaySuffix = "/p2p/" & $PeerId.random() & "/p2p-circuit"
      relayedOtherIp = ma("/ip4/5.6.7.8/tcp/4041" & relaySuffix)
      relayedSameIp = ma("/ip4/1.2.3.4/tcp/4041" & relaySuffix)
      directOtherIp = ma("/ip4/5.6.7.8/tcp/4042")
      directSameIp = ma("/ip4/1.2.3.4/tcp/4043")
      rewrittenDirect = ma("/ip4/1.2.3.4/tcp/4042")

    for c in [
      RelayCase(
        name: "relayed address with another ip",
        addrs: @[relayedOtherIp],
        expected: @[observed],
      ),
      RelayCase(
        name: "relayed address with the observed ip",
        addrs: @[relayedSameIp],
        expected: @[observed],
      ),
      RelayCase(
        name: "relayed and direct address with another ip",
        addrs: @[relayedSameIp, directOtherIp],
        expected: @[observed, rewrittenDirect],
      ),
      RelayCase(
        name: "relayed and direct address with the observed ip",
        addrs: @[relayedOtherIp, directSameIp],
        expected: @[observed, directSameIp],
      ),
    ]:
      checkpoint c.name
      let
        transport = FailingDialTransport.new(Upgrade(), rng(), handlesAny = true)
        switch = SwitchBuilder
          .new()
          .withRng(rng())
          .withNoise()
          .withMplex()
          .withTransport(
            proc(config: TransportConfig): Transport =
              transport
          )
          .build()

      let response =
        await Autonat.new(switch).dialResponse(PeerId.random(), observed, c.addrs)
      check:
        response.status == DialError
        response.text == "All dial attempts failed"
        len(transport.dialedAddrs) == len(c.expected)
        toHashSet(transport.dialedAddrs) == toHashSet(c.expected)

  asyncTest "Message without type is handled as Dial":
    let
      src = makeSwitch()
      dst = makeSwitch()
      autonat = Autonat.new(dst, dialTimeout = 1.seconds)
      doesNothingListener = TcpTransport.new(upgrade = Upgrade())

    dst.mount(autonat)
    await src.start()
    await dst.start()
    await doesNothingListener.start(@[TcpWildcardAddress])

    await src.connect(dst)
    let stream = await src.dial(dst.peerInfo.peerId, @[AutonatCodec])
    let buffer = AutonatMsg(
      dial: Opt.some(
        AutonatDial(
          peerInfo: Opt.some(
            AutonatPeerInfo(
              id: Opt.some(src.peerInfo.peerId), addrs: doesNothingListener.addrs
            )
          )
        )
      )
    ).encode()
    await stream.writeLp(buffer)
    # the server replies instead of erroring out on the absent type
    let response = AutonatMsg.decode(await stream.readLp(1024)).get().response.get()
    check response.status == DialError
    await allFutures(doesNothingListener.stop(), src.stop(), dst.stop())

  asyncTest "dialMe dials dns and returns public address":
    let
      src = makeSwitch()
      dst = makeAutonatSwitch(nameResolver = MockResolver.default())

    await src.start()
    await dst.start()

    let testAddr = ma("/dns4/localhost/") & dst.peerInfo.addrs[0][1].tryGet()

    await src.connect(dst)
    let maddr = await AutonatClient.new().dialMe(src, dst.peerInfo.peerId, @[testAddr])

    check maddr in src.peerInfo.addrs
    await allFutures(src.stop(), dst.stop())
