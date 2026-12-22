# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import ../../protocodec
import algorithm, tables, sequtils, strformat, sugar, sets
import metrics except collect
import chronos, chronicles, stew/[byteutils, objects]
import
  ./protobuf,
  ../protocol,
  ../../switch,
  ../../dial,
  ../../routing_record,
  ../../crypto/rng,
  ../../utils/heartbeat,
  ../../utils/future,
  ../../stream/connection,
  ./registrations

export chronicles, registrations

logScope:
  topics = "libp2p rendezvous"

declareCounter(libp2p_rendezvous_register, "number of advertise requests")
declareCounter(libp2p_rendezvous_discover, "number of discovery requests")
declareGauge(libp2p_rendezvous_registered, "number of live rendezvous registrations")
declareGauge(libp2p_rendezvous_namespaces, "number of registered namespaces")

const
  RendezVousCodec* = ProtoCodec("/rendezvous/1.0.0") ## Protocol id of Rendezvous.
  # Default minimum TTL per libp2p spec
  MinimumDuration* = 2.hours
  # Lower validation limit to accommodate Waku requirements
  MinimumAcceptedDuration* = 1.minutes
  MaximumDuration* = 72.hours
  MaximumMessageLen = 1 shl 22 # 4MB
  MinimumNamespaceLen = 1
  MaximumNamespaceLen = 255
  RegistrationLimitPerPeer* = 100
    ## Well below `MaximumNamespaces`, so one peer cannot fill the namespace table.
  MaximumNamespaces* = 1000
  MaximumRegistrations* = 10_000
    ## Registrations kept across all namespaces; each holds up to 4 KiB.
  DiscoverLimit = 1000'u64
  SemaphoreDefaultSize* = 5
  RdvNamespaceTooShortCause = "namespace too short"
  RdvNamespaceTooLongCause = "namespace too long"
  RdvInvalidLimitCause = "Invalid limit"
  RdvEmptyPeerRecordCause* = "Empty peer record" ## Error cause of `checkPeerRecord`.
  RdvBadPeerIdCause* = "Bad Peer ID" ## Error cause of `checkPeerRecord`.
  RdvNamespaceLimitCause* = "Namespace limit reached" ## Error cause of `save`.
  RdvRegistrationLimitCause* = "Registration limit reached" ## Error cause of `save`.
  RdvDialFailedCause* = "Failed to dial" ## Error cause of `unsubscribe`.
  RdvCommunicateFailedCause = "Failed to communicate"
  RdvDecodeFailedCause = "Failed to decode Message"
  RdvUnexpectedRegisterResponseCause = "Unexpected register response"
  RdvEmptyRegisterResponseCause = "Register response is empty"
  RdvUndecodableCause = "Message undecodable"
  RdvUnexpectedDiscoverResponseCause = "Unexpected discover response"
  RdvEmptyDiscoverResponseCause = "Discover response is empty"
  RdvCannotDiscoverCause = "Cannot discover"
  RdvWriteFailedCause* = "Failed to write" ## Error cause of `unsubscribe`.

type PeerRecordValidator*[E] =
  proc(_: E, spr: seq[byte], peerId: PeerId): LPResult[void] {.gcsafe.}
  ## Accepts or rejects an encoded record that `peerId` registers.

type RendezVousConfig* = object
  minDuration*: Duration
  maxDuration*: Duration
  minTTL*: uint64
  maxTTL*: uint64
  maxNamespaces*: int
  maxRegistrations*: int
  maxRegistrationsPerPeer*: int

proc new*(
    T: typedesc[RendezVousConfig],
    minDuration: Duration = MinimumDuration,
    maxDuration: Duration = MaximumDuration,
    maxNamespaces: int = MaximumNamespaces,
    maxRegistrations: int = MaximumRegistrations,
    maxRegistrationsPerPeer: int = RegistrationLimitPerPeer,
): T =
  var minD = minDuration
  var maxD = maxDuration
  var maxNs = maxNamespaces
  var maxRegs = maxRegistrations
  var maxRegsPerPeer = maxRegistrationsPerPeer
  if minD < MinimumAcceptedDuration:
    warn "TTL too short: 1 minute minimum"
    minD = MinimumAcceptedDuration
  if maxD > MaximumDuration:
    warn "TTL too long: 72 hours maximum"
    maxD = MaximumDuration
  if minD >= maxD:
    warn "Minimum TTL longer than maximum"
    minD = MinimumAcceptedDuration
    maxD = MaximumDuration
  if maxNs <= 0:
    warn "Namespace limit must be positive"
    maxNs = MaximumNamespaces
  if maxRegs <= 0:
    warn "Registration limit must be positive"
    maxRegs = MaximumRegistrations
  if maxRegsPerPeer <= 0:
    warn "Per-peer registration limit must be positive"
    maxRegsPerPeer = RegistrationLimitPerPeer
  T(
    minDuration: minD,
    maxDuration: maxD,
    minTTL: minD.seconds.uint64,
    maxTTL: maxD.seconds.uint64,
    maxNamespaces: maxNs,
    maxRegistrations: maxRegs,
    maxRegistrationsPerPeer: maxRegsPerPeer,
  )

# A config built with an object literal leaves maxNamespaces at 0.
func namespaceLimit*(config: RendezVousConfig): int =
  if config.maxNamespaces <= 0: MaximumNamespaces else: config.maxNamespaces

func registrationLimit*(config: RendezVousConfig): int =
  if config.maxRegistrations <= 0: MaximumRegistrations else: config.maxRegistrations

func registrationLimitPerPeer*(config: RendezVousConfig): int =
  if config.maxRegistrationsPerPeer <= 0:
    RegistrationLimitPerPeer
  else:
    config.maxRegistrationsPerPeer

type
  RendezVousError* = object of LPError
  AdvertiseError* = object of RendezVousError

  # For any custom peer record type E, constructor has to be implemented
  GenericRendezVous*[E] = ref object of LPProtocol
    # The cookies need a stable, increasing id per registration.
    registered*: RegistrationStore
    # Salted namespace -> ascending ids of its entries in `registered`.
    namespaces*: Table[string, seq[RegistrationId]]
    # Number of entries of `registered` per peer.
    registeredCount*: Table[PeerId, int]
    nextExpiry: Opt[Moment] ## Conservative lower bound until the next cleanup.
    rng*: Rng
    config*: RendezVousConfig
    salt*: string
    expiredDT*: Moment
    registerDeletionLoop*: Future[void]
    sema*: AsyncSemaphore
    peers*: seq[PeerId]
    cookiesSaved*: Table[PeerId, Table[string, seq[byte]]]
    switch*: Switch
    peerRecordValidator*: PeerRecordValidator[E]

  RendezVous* = GenericRendezVous[PeerRecord]

func checkNamespace(ns: string): LPResult[void] =
  if ns.len < MinimumNamespaceLen:
    return err(fmt"{ns.len} < {MinimumNamespaceLen}", RdvNamespaceTooShortCause)
  if ns.len > MaximumNamespaceLen:
    return err(fmt"{ns.len} > {MaximumNamespaceLen}", RdvNamespaceTooLongCause)
  ok()

func checkRequest(ns: Opt[string], limit: int): LPResult[void] =
  if limit <= 0 or limit > DiscoverLimit.int:
    return err(RdvInvalidLimitCause)
  ns.ifValue(namespace):
    ?namespace.checkNamespace()
  ok()

proc checkPeerRecord*(_: PeerRecord, spr: seq[byte], peerId: PeerId): LPResult[void] =
  ## Rejects a record that does not decode or that `peerId` did not sign for itself.
  if spr.len == 0:
    return err(RdvEmptyPeerRecordCause)
  let signedEnv = SignedPeerRecord.decode(spr).valueOr:
    return err(error)
  if signedEnv.data.peerId != peerId:
    return err(RdvBadPeerIdCause)
  return ok()

proc sendRegisterResponse*(
    stream: Stream, ttl: uint64
) {.async: (raises: [CancelledError, LPStreamError]).} =
  let msg = encode(
    Message(
      msgType: MessageType.RegisterResponse,
      registerResponse: Opt.some(RegisterResponse(status: Ok, ttl: Opt.some(ttl))),
    )
  )
  await stream.writeLp(msg)

proc sendRegisterResponseError*(
    stream: Stream, status: ResponseStatus, text: string = ""
) {.async: (raises: [CancelledError, LPStreamError]).} =
  let msg = encode(
    Message(
      msgType: MessageType.RegisterResponse,
      registerResponse: Opt.some(RegisterResponse(status: status, text: Opt.some(text))),
    )
  )
  await stream.writeLp(msg)

proc sendDiscoverResponse*(
    stream: Stream, s: seq[Register], cookie: Cookie
) {.async: (raises: [CancelledError, LPStreamError]).} =
  let msg = encode(
    Message(
      msgType: MessageType.DiscoverResponse,
      discoverResponse: Opt.some(
        DiscoverResponse(status: Ok, registrations: s, cookie: Opt.some(encode(cookie)))
      ),
    )
  )
  await stream.writeLp(msg)

proc sendDiscoverResponseError*(
    stream: Stream, status: ResponseStatus, text: string = ""
) {.async: (raises: [CancelledError, LPStreamError]).} =
  let msg = encode(
    Message(
      msgType: MessageType.DiscoverResponse,
      discoverResponse: Opt.some(DiscoverResponse(status: status, text: Opt.some(text))),
    )
  )
  await stream.writeLp(msg)

func countRegister*[E](rdv: GenericRendezVous[E], peerId: PeerId): int =
  rdv.registeredCount.getOrDefault(peerId)

proc noteExpiry[E](rdv: GenericRendezVous[E], expiration: Moment) =
  if rdv.nextExpiry.isNone() or expiration < rdv.nextExpiry.get():
    rdv.nextExpiry = Opt.some(expiration)

proc recountRegistered[E](rdv: GenericRendezVous[E]) =
  rdv.registeredCount.clear()
  for entry in rdv.registered:
    rdv.registeredCount.mgetOrPut(entry.registration.peerId, 0).inc()

proc dropExpiredNamespaces[E](
    rdv: GenericRendezVous[E], dropped: HashSet[RegistrationId]
) =
  var emptied: seq[string] = @[]

  for ns, ids in rdv.namespaces.mpairs():
    ids.keepItIf(it notin dropped)
    if ids.len == 0:
      emptied.add(ns)

  for ns in emptied:
    rdv.namespaces.del(ns)

func liveRegistrations[E](rdv: GenericRendezVous[E]): int =
  var total = 0
  for indexes in rdv.namespaces.values():
    total += indexes.len
  total

proc dropExpired[E](rdv: GenericRendezVous[E]) =
  rdv.dropExpiredNamespaces(rdv.registered.dropExpired(Moment.now()))
  rdv.recountRegistered()
  rdv.nextExpiry = Opt.none(Moment)
  for entry in rdv.registered:
    rdv.noteExpiry(entry.registration.expiration)
  libp2p_rendezvous_registered.set(int64(rdv.liveRegistrations()))
  libp2p_rendezvous_namespaces.set(int64(rdv.namespaces.len))

proc dropExpiredIfDue[E](rdv: GenericRendezVous[E]) =
  if rdv.nextExpiry.isSome() and rdv.nextExpiry.get() < Moment.now():
    rdv.dropExpired()

proc indexOfPeer[E](
    rdv: GenericRendezVous[E], ids: openArray[RegistrationId], peerId: PeerId
): int =
  for i, id in ids:
    if rdv.registered[id].peerId == peerId:
      return i
  -1

proc isRegistered[E](rdv: GenericRendezVous[E], ns: string, peerId: PeerId): bool =
  rdv.indexOfPeer(rdv.namespaces.getOrDefault(ns & rdv.salt), peerId) >= 0

proc store[E](
    rdv: GenericRendezVous[E],
    ids: var seq[RegistrationId],
    reg: RegisteredData,
    update: bool,
) =
  let known = rdv.indexOfPeer(ids, reg.peerId)
  if known >= 0 and not update and reg.seqNo <= rdv.registered[ids[known]].seqNo:
    return

  # A refresh gets a new id, so a cookie past the old id still sees it.
  if known >= 0:
    rdv.registered.remove(ids[known])
    ids.delete(known)
  else:
    rdv.registeredCount.mgetOrPut(reg.peerId, 0).inc()

  ids.add(rdv.registered.add(reg))
  rdv.noteExpiry(reg.expiration)

proc save*[E](
    rdv: GenericRendezVous[E],
    ns: string,
    peerId: PeerId,
    r: Register,
    update: bool = true,
    isLocal: bool = false,
    seqNo: uint64 = 0,
): LPResult[void] =
  ## Without `update`, only a newer `seqNo` replaces an entry of the same peer.
  ## The table caps limit remote input only; `isLocal` exempts our own advertise.
  let nsSalted = ns & rdv.salt
  if not isLocal and not rdv.isRegistered(ns, peerId):
    if (
      not rdv.namespaces.hasKey(nsSalted) and
      rdv.namespaces.len >= rdv.config.namespaceLimit()
    ) or rdv.registered.len >= rdv.config.registrationLimit():
      rdv.dropExpiredIfDue()
    if not rdv.namespaces.hasKey(nsSalted) and
        rdv.namespaces.len >= rdv.config.namespaceLimit():
      return err(RdvNamespaceLimitCause)
    if rdv.registered.len >= rdv.config.registrationLimit():
      return err(RdvRegistrationLimitCause)

  let reg = RegisteredData(
    peerId: peerId,
    seqNo: seqNo,
    expiration: Moment.now() + r.ttl.get(rdv.config.minTTL).int64.seconds,
    data: r,
  )

  rdv.store(rdv.namespaces.mgetOrPut(nsSalted, @[]), reg, update)
  ok()

proc register*[E](
    rdv: GenericRendezVous[E], stream: Stream, r: Register, peerRecord: E
): Future[void] {.async: (raises: [CancelledError, LPStreamError], raw: true).} =
  trace "Register received", peerId = stream.peerId, namespace = r.ns
  libp2p_rendezvous_register.inc()
  if r.ns.len < MinimumNamespaceLen or r.ns.len > MaximumNamespaceLen:
    return stream.sendRegisterResponseError(InvalidNamespace)
  let ttl = r.ttl.get(rdv.config.minTTL)
  if ttl < rdv.config.minTTL or ttl > rdv.config.maxTTL:
    return stream.sendRegisterResponseError(InvalidTTL)
  rdv.peerRecordValidator(peerRecord, r.signedPeerRecord, stream.peerId).isOkOr:
    return stream.sendRegisterResponseError(InvalidSignedPeerRecord, $error)
  let spr = SignedPayload[E].decode(r.signedPeerRecord).valueOr:
    return stream.sendRegisterResponseError(InvalidSignedPeerRecord, $error)
  if rdv.countRegister(stream.peerId) >= rdv.config.registrationLimitPerPeer() and
      not rdv.isRegistered(r.ns, stream.peerId):
    rdv.dropExpiredIfDue()
    if rdv.countRegister(stream.peerId) >= rdv.config.registrationLimitPerPeer():
      return stream.sendRegisterResponseError(Unavailable, "Registration limit reached")

  rdv.save(r.ns, stream.peerId, r, seqNo = spr.data.seqNo).isOkOr:
    return stream.sendRegisterResponseError(Unavailable, $error)
  libp2p_rendezvous_registered.inc()
  libp2p_rendezvous_namespaces.set(int64(rdv.namespaces.len))
  stream.sendRegisterResponse(ttl)

proc unregister*[E](rdv: GenericRendezVous[E], stream: Stream, u: Unregister) =
  trace "Unregister received", peerId = stream.peerId, namespace = u.ns
  let nsSalted = u.ns & rdv.salt
  for index in rdv.namespaces.getOrDefault(nsSalted):
    if rdv.registered[index].peerId == stream.peerId:
      rdv.registered[index].expiration = rdv.expiredDT
      rdv.noteExpiry(rdv.expiredDT)
      libp2p_rendezvous_registered.dec()

iterator discoverIds[E](
    rdv: GenericRendezVous[E], nsIds: Opt[seq[RegistrationId]], first: RegistrationId
): RegistrationId =
  if nsIds.isSome():
    let ids = nsIds.get()
    for i in ids.lowerBound(first) ..< ids.len:
      yield ids[i]
  else:
    for entry in rdv.registered.entriesFrom(first):
      yield entry.id

proc discover*[E](
    rdv: GenericRendezVous[E], stream: Stream, d: Discover
) {.async: (raises: [CancelledError, LPStreamError]).} =
  trace "Discover received", peerId = stream.peerId, namespace = d.ns
  libp2p_rendezvous_discover.inc()
  if d.ns.isSome() and d.ns.get().len > MaximumNamespaceLen:
    await stream.sendDiscoverResponseError(InvalidNamespace)
    return
  var limit = min(DiscoverLimit, d.limit.get(DiscoverLimit))
  var cookie =
    if d.cookie.isSome():
      Cookie.decode(d.cookie.get()).valueOr:
        await stream.sendDiscoverResponseError(InvalidCookie)
        return
    else:
      # Start from the current lowest index (inclusive)
      Cookie(offset: rdv.registered.firstId())
  if d.ns.isSome() and cookie.ns.isSome() and cookie.ns.get() != d.ns.get():
    # Namespace changed: start from the beginning of that namespace
    cookie = Cookie(offset: rdv.registered.firstId())
  elif cookie.offset < rdv.registered.firstId():
    # Cookie behind available range: reset to current low
    cookie.offset = rdv.registered.firstId()
  elif cookie.offset > rdv.registered.nextId():
    # Cookie ahead of available range: reset to one past current high (empty page)
    cookie.offset = rdv.registered.nextId()
  let nsIds =
    if d.ns.isSome():
      let nsSalted = d.ns.get() & rdv.salt
      if nsSalted notin rdv.namespaces:
        await stream.sendDiscoverResponse(@[], Cookie())
        return
      Opt.some(rdv.namespaces.getOrDefault(nsSalted))
    else:
      Opt.none(seq[RegistrationId])
  let
    first = max(cookie.offset, rdv.registered.firstId())
    n = Moment.now()
  var
    nextOffset = cookie.offset
    s: seq[Register] = @[]
    # A known namespace keeps the cookie also when the page starts past its last id.
    hasCandidates = nsIds.isSome()
  for id in rdv.discoverIds(nsIds, first):
    hasCandidates = true
    if limit == 0:
      break
    let expiration = rdv.registered[id].expiration
    if expiration < n or id < cookie.offset:
      continue
    limit.dec()
    nextOffset = id + 1
    var data = rdv.registered[id].data
    data.ttl = Opt.some((expiration - n).seconds.uint64)
    s.add(data)

  if not hasCandidates:
    await stream.sendDiscoverResponse(@[], Cookie())
    return

  rdv.rng.shuffle(s)
  await stream.sendDiscoverResponse(s, Cookie(offset: nextOffset, ns: d.ns))

proc sendRegister[E](
    rdv: GenericRendezVous[E], peer: PeerId, msg: seq[byte]
): Future[LPResult[RegisterResponse]] {.async: (raises: [CancelledError]).} =
  let stream =
    try:
      await rdv.switch.dial(peer, rdv.codec)
    except DialFailedError as e:
      return err(e, RdvDialFailedCause)
  defer:
    await stream.close()

  let buf =
    try:
      await stream.writeLp(msg)
      await stream.readLp(4096)
    except LPStreamError as e:
      return err(e, RdvCommunicateFailedCause)

  let msgRecv = Message.decode(buf).valueOr:
    return err(error, RdvDecodeFailedCause)
  if msgRecv.msgType != MessageType.RegisterResponse:
    return err($msgRecv.msgType, RdvUnexpectedRegisterResponseCause)
  let response = msgRecv.registerResponse.valueOr:
    return err(RdvEmptyRegisterResponseCause)
  ok(response)

proc advertisePeer[E](
    rdv: GenericRendezVous[E], peer: PeerId, msg: seq[byte]
): Future[bool] {.async: (raises: [CancelledError]).} =
  await rdv.sema.acquire()
  defer:
    when compiles(rdv.sema.release2()):
      rdv.sema.release2()
    else:
      try:
        rdv.sema.release()
      except AsyncSemaphoreError:
        raiseAssert "semaphore released without acquire"

  let response = (await rdv.sendRegister(peer, msg)).valueOr:
    return false
  response.status == ResponseStatus.Ok

proc advertise*[E](
    rdv: GenericRendezVous[E],
    ns: string,
    customPeerRecord: E,
    ttl: Duration,
    peers: seq[PeerId],
) {.async: (raises: [CancelledError, AdvertiseError]).} =
  let signedPeerRecord = SignedPayload[E].init(
    rdv.switch.localPeerInfo.privateKey, customPeerRecord
  ).valueOr:
    raise newException(AdvertiseError, "Cannot sign peer record: " & $error)

  let pBuff = signedPeerRecord.encode()
  await rdv.advertise(ns, ttl, peers, pBuff)

proc advertise*[E](
    rdv: GenericRendezVous[E],
    ns: string,
    ttl: Duration,
    peers: seq[PeerId],
    sprBuff: seq[byte],
) {.async: (raises: [CancelledError, AdvertiseError]).} =
  ns.checkNamespace().onErrorRaise(AdvertiseError)
  let ttlSecs =
    clamp(ttl, rdv.config.minDuration, rdv.config.maxDuration).seconds.uint64

  let spr = SignedPayload[E].decode(sprBuff).valueOr:
    raise newException(AdvertiseError, "Cannot decode signed peer record: " & $error)
  let
    r = Register(ns: ns, signedPeerRecord: sprBuff, ttl: Opt.some(ttlSecs))
    msg = encode(Message(msgType: MessageType.Register, register: Opt.some(r)))

  rdv
    .save(ns, rdv.switch.peerInfo.peerId, r, isLocal = true, seqNo = spr.data.seqNo)
    .onErrorRaise(AdvertiseError)

  let futs = peers.mapIt(rdv.advertisePeer(it, msg))
  await allFutures(futs.mapIt(it.withTimeout(5.seconds)))

  let registeredCount = futs.countIt(it.completed() and it.value())
  debug "Advertise completed", namespace = ns, peersCount = peers.len, registeredCount

method advertise*(
    rdv: RendezVous, ns: string, ttl: Opt[Duration] = Opt.none(Duration)
) {.base, async: (raises: [CancelledError, AdvertiseError]).} =
  let lttl = ttl.get(rdv.config.minDuration)
  if rdv.switch.isNil:
    # I don't like this, but adding this as i don't understand why we have a constructor without switch as arg
    raise newException(AdvertiseError, "Rendezvous not setup with a switch")
  let sprBuff = rdv.switch.peerInfo.signedPeerRecord.encode()
  await rdv.advertise(ns, lttl, rdv.peers, sprBuff)

proc requestLocally*[E](rdv: GenericRendezVous[E], ns: string): seq[E] =
  let
    nsSalted = ns & rdv.salt
    n = Moment.now()
  collect(newSeq()):
    for index in rdv.namespaces.getOrDefault(nsSalted):
      if rdv.registered[index].expiration > n:
        let res = SignedPayload[E].decode(rdv.registered[index].data.signedPeerRecord).valueOr:
          continue
        res.data

proc requestPeer[E](
    rdv: GenericRendezVous[E], limit: uint64, ns: Opt[string], peer: PeerId
): Future[LPResult[seq[Register]]] {.async: (raises: [CancelledError]).} =
  let stream =
    try:
      await rdv.switch.dial(peer, rdv.codec)
    except DialFailedError as e:
      return err(e, RdvDialFailedCause)
  defer:
    await stream.close()

  var d = Discover(ns: ns, limit: Opt.some(limit))
  if ns.isSome():
    rdv.cookiesSaved.withValue(peer, cookies):
      cookies[].withValue(ns.get(), cookie):
        d.cookie = Opt.some(cookie[])
  let buf =
    try:
      await stream.writeLp(
        encode(Message(msgType: MessageType.Discover, discover: Opt.some(d)))
      )
      await stream.readLp(MaximumMessageLen)
    except LPStreamError as e:
      return err(e, RdvCommunicateFailedCause)

  let msgRcv = Message.decode(buf).valueOr:
    return err(error, RdvUndecodableCause)
  if msgRcv.msgType != MessageType.DiscoverResponse:
    return err($msgRcv.msgType, RdvUnexpectedDiscoverResponseCause)
  let resp = msgRcv.discoverResponse.valueOr:
    return err(RdvEmptyDiscoverResponseCause)
  if resp.status != ResponseStatus.Ok:
    let text = resp.text.get("")
    return err(fmt"{resp.status} {text}", RdvCannotDiscoverCause)
  resp.cookie.ifValue(cookie):
    if ns.isSome() and cookie.len() < 1000:
      rdv.cookiesSaved.mgetOrPut(peer, initTable[string, seq[byte]]())[ns.get()] =
        cookie
  return ok(resp.registrations)

proc request*[E](
    rdv: GenericRendezVous[E], ns: Opt[string], lt: Opt[int], peersOpt: Opt[seq[PeerId]]
): Future[seq[E]] {.async: (raises: [LPError, CancelledError]).} =
  var
    s: Table[PeerId, (E, Register)]
    limit: uint64
  let l = lt.get(DiscoverLimit.int)
  let peers = peersOpt.get(rdv.peers)
  checkRequest(ns, l).onErrorRaise(AdvertiseError)

  limit = l.uint64

  for peer in peers:
    if limit == 0:
      break
    if rdv.codec notin rdv.switch.peerStore[ProtoBook][peer]:
      continue
    let registrations = (await rdv.requestPeer(limit, ns, peer)).valueOr:
      trace "Failed to request peer", peer, namespace = ns, err = error
      continue
    for r in registrations:
      if limit == 0:
        break
      let ttl = r.ttl.get(rdv.config.maxTTL + 1)
      if ttl > rdv.config.maxTTL:
        continue
      let
        spr = SignedPayload[E].decode(r.signedPeerRecord).valueOr:
          continue
        pr = spr.data
      s.withValue(pr.peerId, saved):
        let (prSaved, rSaved) = saved[]
        if (prSaved.seqNo == pr.seqNo and rSaved.ttl.get(rdv.config.maxTTL) < ttl) or
            prSaved.seqNo < pr.seqNo:
          saved[] = (pr, r)
      do:
        s[pr.peerId] = (pr, r)
      limit.dec()

  if ns.isSome():
    for peerId, (pr, r) in s.pairs():
      rdv.save(ns.get(), peerId, r, update = false, seqNo = pr.seqNo).isOkOr:
        trace "Cannot save registration", namespace = ns, description = error

  return toSeq(s.values()).mapIt(it[0])

proc unsubscribeLocally*[E](rdv: GenericRendezVous[E], ns: string) =
  let nsSalted = ns & rdv.salt
  for index in rdv.namespaces.getOrDefault(nsSalted):
    if rdv.registered[index].peerId == rdv.switch.peerInfo.peerId:
      rdv.registered[index].expiration = rdv.expiredDT
      rdv.noteExpiry(rdv.expiredDT)

proc unsubscribe*[E](
    rdv: GenericRendezVous[E], ns: string, peerIds: seq[PeerId]
) {.async: (raises: [RendezVousError, CancelledError]).} =
  ns.checkNamespace().onErrorRaise(RendezVousError)

  let msg = encode(
    Message(msgType: MessageType.Unregister, unregister: Opt.some(Unregister(ns: ns)))
  )

  proc sendUnregister(
      peerId: PeerId
  ): Future[LPResult[void]] {.async: (raises: [CancelledError]).} =
    let stream =
      try:
        await rdv.switch.dial(peerId, RendezVousCodec)
      except DialFailedError as e:
        return err(e, RdvDialFailedCause)
    defer:
      await stream.close()

    try:
      await stream.writeLp(msg)
    except LPStreamError as e:
      return err(e, RdvWriteFailedCause)
    ok()

  proc unsubscribePeer(peerId: PeerId) {.async: (raises: [CancelledError]).} =
    (await sendUnregister(peerId)).isOkOr:
      trace "Failed to send unsubscribe message to peer", peerId, err = error

  let futs = collect(newSeq()):
    for peer in peerIds:
      unsubscribePeer(peer)

  await allFutures(futs)

proc unsubscribe*[E](
    rdv: GenericRendezVous[E], ns: string
) {.async: (raises: [RendezVousError, CancelledError]).} =
  rdv.unsubscribeLocally(ns)

  await rdv.unsubscribe(ns, rdv.peers)

proc setup*[E](rdv: GenericRendezVous[E], switch: Switch) =
  rdv.switch = switch
  proc handlePeer(
      peerId: PeerId, event: PeerEvent
  ) {.async: (raises: [CancelledError]).} =
    if event.kind == PeerEventKind.Joined:
      rdv.peers.add(peerId)
    elif event.kind == PeerEventKind.Left:
      rdv.peers.keepItIf(it != peerId)

  rdv.switch.addPeerEventHandler(handlePeer, Joined)
  rdv.switch.addPeerEventHandler(handlePeer, Left)

proc new*(
    T: typedesc[RendezVous], rng: Rng, config: RendezVousConfig = RendezVousConfig.new()
): T =
  let rdv = GenericRendezVous[PeerRecord](
    rng: rng,
    config: config,
    salt: string.fromBytes(generateBytes(rng, 8)),
    expiredDT: Moment.now() - 1.days,
    sema: newAsyncSemaphore(SemaphoreDefaultSize),
    peerRecordValidator: checkPeerRecord,
  )
  logScope:
    topics = "libp2p rendezvous"
  proc handleStream(
      stream: Stream, proto: ProtoCodec
  ) {.async: (raises: [CancelledError]).} =
    defer:
      await stream.close()

    try:
      let
        buf = await stream.readLp(4096)
        msg = Message.decode(buf).valueOr:
          trace "Failed to decode Message", err = error
          return
      case msg.msgType
      of MessageType.Register:
        let register = msg.register.valueOr:
          trace "Register message is empty", peerId = stream.peerId
          return
        await rdv.register(stream, register, rdv.switch.peerInfo.signedPeerRecord.data)
      of MessageType.RegisterResponse:
        trace "Got an unexpected Register Response", response = msg.registerResponse
      of MessageType.Unregister:
        let unregister = msg.unregister.valueOr:
          trace "Unregister message is empty", peerId = stream.peerId
          return
        rdv.unregister(stream, unregister)
      of MessageType.Discover:
        let discover = msg.discover.valueOr:
          trace "Discover message is empty", peerId = stream.peerId
          return
        await rdv.discover(stream, discover)
      of MessageType.DiscoverResponse:
        trace "Got an unexpected Discover Response",
          response = msg.discoverResponse.get(DiscoverResponse())
    except LPStreamError as e:
      trace "Stream error in rendezvous handler", peerId = stream.peerId, err = e.msg

  rdv.handler = handleStream
  rdv.codec = RendezVousCodec
  return rdv

proc new*(
    T: typedesc[RendezVous],
    switch: Switch,
    rng: Rng,
    config: RendezVousConfig = RendezVousConfig.new(),
): T =
  let rdv = T.new(rng, config)
  rdv.setup(switch)
  return rdv

proc deletesRegister*[E](
    rdv: GenericRendezVous[E], interval = 1.minutes
) {.async: (raises: [CancelledError]).} =
  # TODO:3581 Wake on registration changes and sleep until the next expiration.
  heartbeat "Register timeout", interval:
    rdv.dropExpired()

method start*[E](
    rdv: GenericRendezVous[E]
): Future[void] {.async: (raises: [CancelledError], raw: true).} =
  let fut = newFutureCompleted[void]()
  if not rdv.registerDeletionLoop.isNil:
    warn "Starting rendezvous twice"
    return fut
  rdv.registerDeletionLoop = rdv.deletesRegister()
  rdv.started = true
  info "Rendezvous service started"
  fut

method stop*[E](
    rdv: GenericRendezVous[E]
): Future[void] {.async: (raises: [], raw: true).} =
  if rdv.registerDeletionLoop.isNil:
    warn "Stopping rendezvous without starting it"
    return newFutureCompleted[void]()

  rdv.started = false
  rdv.registerDeletionLoop.cancelSoon()
  rdv.registerDeletionLoop = nil
  newFutureCompleted[void]()
