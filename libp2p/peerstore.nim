# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Stores generic informations about peers.
runnableExamples:
  # Will keep info of all connected peers +
  # last 50 disconnected peers.
  # Passing `nil` for `identify` is only safe for simple peer-book usage like
  # this example. APIs that rely on identify metadata require a real
  # `Identify` instance when constructing the `PeerStore`.
  import libp2p/[peerid, crypto/crypto]

  let ps = PeerStore.new(nil, capacity = 50)

  # Create a custom book type
  type MoodBook = ref object of PeerBook[string]

  let exampleRng = newRng()
  var somePeerId = PeerId.random(exampleRng).expect("get random key")

  ps[MoodBook][somePeerId] = "Happy"
  doAssert ps[MoodBook][somePeerId] == "Happy"

{.push raises: [].}

import
  std/[algorithm, lists, tables, sets, macros, net, sequtils],
  chronos,
  ./utils/heartbeat,
  ./crypto/crypto,
  ./protocols/identify,
  ./protocols/protocol,
  ./peerid,
  ./peeraddrpolicy,
  ./peerinfo,
  ./protocodec_converters,
  ./routing_record,
  ./multiaddress,
  ./stream/connection,
  ./multistream,
  ./muxers/muxer,
  ./wire,
  utils/opt

export protocodec_converters

when defined(libp2p_agents_metrics):
  import utils/agents

logScope:
  topics = "peerstore"

const IdentifyCloseTimeout* = 5.seconds
  ## Grace for the remote's EOF once identify is done.

type
  #################
  # Handler types #
  #################
  PeerBookChangeHandler* = proc(peerId: PeerId) {.gcsafe, raises: [].}

  #########
  # Books #
  #########

  # Each book contains a book (map) and event handler(s)
  BasePeerBook = ref object of RootObj
    changeHandlers: seq[PeerBookChangeHandler]
    deletor: PeerBookChangeHandler

  PeerBook*[T] = ref object of BasePeerBook
    book*: Table[PeerId, T]

  SeqPeerBook*[T] = ref object of PeerBook[seq[T]]

  AddressConfidence* = enum
    ## Received from a discovery mechanism (DHT, rendezvous, mDNS, etc.).
    ## Not yet verified by a direct connection. Short TTL: quickly discarded
    ## if the address is never used.
    Low
    ## Self-reported by the peer via identify/identify-push, or manually
    ## provided by the user. Not yet verified by a direct connection.
    ## Medium TTL: reasonably trusted but not confirmed reachable.
    Medium
    ## Verified: we successfully dialled this address at least once.
    ## Long TTL: high confidence that the address is reachable.
    High
    ## Never expires regardless of how long since the last update.
    Infinite

  PublicIpCache = object
    parsed: bool ## False until the first read.
    ip: Opt[IpAddress] ## None when the address has no public IP.

  AddressEntry* = object
    address*: MultiAddress
    confidence*: AddressConfidence
    lastUpdated*: Moment
    publicIpCache: PublicIpCache
      ## Lazy cache of the public IP of `address`, parsed on the first read,
      ## because parsing is costly with a lot of peers.

  TimestampPolicy = enum
    ReplaceTimestamp
    KeepLatestTimestamp

  AddressConfidenceTtls* = object
    low*: Duration = 15.minutes
    medium*: Duration = 1.hours
    high*: Duration = 24.hours

  InactivePeerEntry = object
    level: AddressConfidence
    updated: Moment
    pendingDialSlot: bool
    node: DoublyLinkedNode[PeerId]

  AddressBook* = ref object of PeerBook[seq[AddressEntry]]
    ttls*: AddressConfidenceTtls
    connectedPeers: HashSet[PeerId]
    maxInactivePeers: int = 1000
    inactive: Table[PeerId, InactivePeerEntry]
    oldestTimestamp: array[AddressConfidence, Moment]
    byConfidence: array[AddressConfidence, DoublyLinkedList[PeerId]]

  KeyBook* = ref object of PeerBook[PublicKey]

  ## Protocol ids each peer supports.
  ProtoBook* = ref object of SeqPeerBook[ProtoCodec]
  AgentBook* = ref object of PeerBook[string]
  LastSeenBook* = ref object of PeerBook[Opt[MultiAddress]]
  LastSeenOutboundBook* = ref object of PeerBook[Opt[MultiAddress]]
  ProtoVersionBook* = ref object of PeerBook[string]
  SPRBook* = ref object of PeerBook[Envelope]

  ####################
  # Peer store types #
  ####################
  PeerStore* = ref object
    books: Table[string, BasePeerBook]
    identify*: Identify
    capacity*: int
    toClean: seq[PeerId]
    addressPolicy*: PeerAddressPolicy
      ## Gate on an inbound peer address: storage, redistribution, hole punch, lookup.
    allowUndialableAddrs*: bool ## Local test setups store a wildcard host too.
    addressTtls*: AddressConfidenceTtls ## Per-confidence TTLs for address expiry.
    maxInactivePeers: int = 1000
    identifyCloseTimeout: Duration ## Grace for the remote's EOF after identify.
    pruneHandle: Future[void]

func new*(
    Self: type PeerStore,
    identify: Identify,
    capacity = 1000,
    addressTtls = AddressConfidenceTtls(),
    identifyCloseTimeout = IdentifyCloseTimeout,
    maxInactivePeers = 1000,
): PeerStore =
  ## maxInactivePeers bounds address retention for peers without active connections.
  ## Negative values disable this limit. Zero retains only actively connected peers,
  ## with one temporary slot for a verified dial awaiting connection registration.
  ## This is independent of capacity, which bounds the disconnect cleanup queue.
  # Self instead of T to avoid clashing with ifValue[T]'s type param under --lineDir:on
  Self(
    identify: identify,
    capacity: capacity,
    maxInactivePeers: maxInactivePeers,
    addressPolicy: defaultAddressPolicy,
    addressTtls: addressTtls,
    identifyCloseTimeout: identifyCloseTimeout,
  )

#########################
# Generic Peer Book API #
#########################

proc notifyChangeHandlers(peerBook: BasePeerBook, peerId: PeerId) =
  for handler in peerBook.changeHandlers:
    handler(peerId)

func `[]`*[T](peerBook: PeerBook[T], peerId: PeerId): T =
  ## Get all known metadata of a provided peer, or default(T) if missing
  peerBook.book.getOrDefault(peerId)

proc `[]=`*[T](peerBook: PeerBook[T], peerId: PeerId, entry: T) =
  ## Set metadata for a given peerId.

  peerBook.book[peerId] = entry

  peerBook.notifyChangeHandlers(peerId)

proc del*[T](peerBook: PeerBook[T], peerId: PeerId): bool =
  ## Delete the provided peer from the book. Returns whether the peer was in the book
  if peerId notin peerBook.book:
    return false

  peerBook.book.del(peerId)
  peerBook.notifyChangeHandlers(peerId)
  return true

proc untrack(book: AddressBook, id: PeerId) =
  var item: InactivePeerEntry
  if book.inactive.pop(id, item):
    book.byConfidence[item.level].remove(item.node)

proc del*(book: AddressBook, id: PeerId): bool =
  book.untrack(id)
  PeerBook[seq[AddressEntry]](book).del(id)

func contains*[T](peerBook: PeerBook[T], peerId: PeerId): bool =
  peerId in peerBook.book

proc addHandler*[T](peerBook: PeerBook[T], handler: PeerBookChangeHandler) =
  ## Adds a callback that will be called everytime the book changes
  peerBook.changeHandlers.add(handler)

func len*[T](peerBook: PeerBook[T]): int =
  peerBook.book.len

################################
# AddressBook per-address TTLs #
################################

func ttlFor(ttls: AddressConfidenceTtls, confidence: AddressConfidence): Duration =
  case confidence
  of AddressConfidence.Low: ttls.low
  of AddressConfidence.Medium: ttls.medium
  of AddressConfidence.High: ttls.high
  of AddressConfidence.Infinite: ZeroDuration

func init*(
    T: type AddressEntry,
    address: MultiAddress,
    confidence: AddressConfidence,
    lastUpdated: Moment,
): T =
  T(address: address, confidence: confidence, lastUpdated: lastUpdated)

func publicIp(entry: var AddressEntry): Opt[IpAddress] =
  if not entry.publicIpCache.parsed:
    entry.publicIpCache = PublicIpCache(parsed: true, ip: entry.address.publicIp())
  entry.publicIpCache.ip

proc isExpired*(entry: AddressEntry, ttls: AddressConfidenceTtls): bool =
  ## Returns true only when the TTL is positive and the elapsed time exceeds it.
  let ttl = ttls.ttlFor(entry.confidence)
  ttl > ZeroDuration and Moment.now() - entry.lastUpdated > ttl

proc mayHaveExpired(book: AddressBook): bool =
  let now = Moment.now()
  for level in AddressConfidence.Low .. AddressConfidence.High:
    let ttl = book.ttls.ttlFor(level)
    if ttl > ZeroDuration and now - book.oldestTimestamp[level] > ttl:
      return true
  false

func higherConfidence(
    prevConf: Table[MultiAddress, AddressConfidence],
    ma: MultiAddress,
    incoming: AddressConfidence,
): AddressConfidence =
  ## Returns the higher of the stored and incoming confidence for `ma`.
  ## A previously verified (High/Infinite) address is never downgraded.
  max(prevConf.getOrDefault(ma, incoming), incoming)

func findWithAddress(entries: openArray[AddressEntry], ma: MultiAddress): int =
  for i, e in entries:
    if e.address == ma:
      return i
  -1

const MaxAddressesPerPeer* = 64

func upsert(
    entries: var seq[AddressEntry],
    incoming: AddressEntry,
    timestampPolicy: TimestampPolicy,
    forceInsert = false,
) =
  let idx = entries.findWithAddress(incoming.address)
  if idx >= 0:
    entries[idx].confidence = max(entries[idx].confidence, incoming.confidence)
    case timestampPolicy
    of ReplaceTimestamp:
      entries[idx].lastUpdated = incoming.lastUpdated
    of KeepLatestTimestamp:
      entries[idx].lastUpdated = max(entries[idx].lastUpdated, incoming.lastUpdated)
  elif entries.len < MaxAddressesPerPeer:
    entries.add(incoming)
  elif incoming.confidence >= AddressConfidence.High:
    var replacement = -1
    for i, entry in entries:
      if not forceInsert and entry.confidence >= incoming.confidence:
        continue
      if replacement < 0 or entry.confidence < entries[replacement].confidence or (
        entry.confidence == entries[replacement].confidence and
        entry.lastUpdated < entries[replacement].lastUpdated
      ):
        replacement = i
    if replacement >= 0:
      entries[replacement] = incoming

proc isLive(addressBook: AddressBook, peerId: PeerId, entry: AddressEntry): bool =
  peerId in addressBook.connectedPeers or not entry.isExpired(addressBook.ttls)

proc addressesChanged(
    addressBook: AddressBook, peerId: PeerId, previous, current: openArray[AddressEntry]
): bool =
  ## Compare addresses, confidence and visibility, ignoring order and timestamps.
  ## Current entries must have unique addresses, as produced by set.
  if current.len != previous.len:
    return true

  var prevSet = initHashSet[(MultiAddress, AddressConfidence, bool)]()
  for entry in previous:
    prevSet.incl((entry.address, entry.confidence, addressBook.isLive(peerId, entry)))
  for entry in current:
    if (entry.address, entry.confidence, addressBook.isLive(peerId, entry)) notin prevSet:
      return true
  false

proc trackInactive(
    book: AddressBook, id: PeerId, entries: seq[AddressEntry], pruning: bool
): bool =
  ## Preserve recency during pruning, otherwise move to the newest position.
  var level = AddressConfidence.Low
  for entry in entries:
    book.oldestTimestamp[entry.confidence] =
      min(book.oldestTimestamp[entry.confidence], entry.lastUpdated)
    level = max(level, entry.confidence)
  var updated = Moment.now()
  let pendingDialSlot = book.inactive.getOrDefault(id).pendingDialSlot
  if pruning:
    book.inactive.withValue(id, previous):
      if previous.level == level:
        return false
      # Custom TTLs can expire a stronger address first. Preserve recency
      # even when moving the peer into a different confidence queue.
      updated = previous.updated

  book.untrack(id)
  let node = newDoublyLinkedNode(id)
  book.byConfidence[level].add(node)
  book.inactive[id] = InactivePeerEntry(
    level: level, updated: updated, pendingDialSlot: pendingDialSlot, node: node
  )
  true

proc reorderInactive(book: AddressBook) =
  ## Restore recency after a batch of confidence changes in O(n log n).
  var ordered: seq[InactivePeerEntry]
  for entry in book.inactive.values:
    ordered.add(entry)
  ordered.sort(
    proc(a, b: InactivePeerEntry): int =
      cmp(a.updated, b.updated)
  )
  for queue in book.byConfidence.mitems:
    queue = default(DoublyLinkedList[PeerId])
  for entry in ordered:
    entry.node.next = nil
    entry.node.prev = nil
  for entry in ordered:
    book.byConfidence[entry.level].add(entry.node)

proc evictionCandidate(book: AddressBook, id: PeerId, newDial: bool): Opt[PeerId] =
  ## Prefer ordinary peers, then the incoming dial, then an existing pending dial.
  var pending, incoming: Opt[PeerId]
  for queue in book.byConfidence:
    for victim in queue.items:
      if victim == id and newDial:
        incoming = Opt.some(victim)
      elif book.inactive.getOrDefault(victim).pendingDialSlot:
        if pending.isNone:
          pending = Opt.some(victim)
      else:
        return Opt.some(victim)
  if incoming.isSome: incoming else: pending

proc pruneExpired*(addressBook: AddressBook) {.gcsafe.}

proc storeEntries(
    book: AddressBook,
    id: PeerId,
    entries: seq[AddressEntry],
    verifiedDial = false,
    pruning = false,
) =
  ## Bound all inactive peers independently of PeerStore's disconnect queue.
  ## Refresh the queues under capacity pressure only when a TTL could have elapsed.
  let inactive = id notin book.connectedPeers
  template exceedsCapacity(): bool =
    book.maxInactivePeers >= 0 and
      book.inactive.len + ord(inactive and id notin book.inactive) >
      book.maxInactivePeers

  var overCapacity = exceedsCapacity()
  if not pruning and overCapacity and book.mayHaveExpired():
    book.pruneExpired()
    overCapacity = exceedsCapacity()
  var entries = entries
  if overCapacity and inactive and not pruning and entries.anyIt(
    it.isExpired(book.ttls)
  ):
    entries = entries.filterIt(not it.isExpired(book.ttls))
    if entries.len == 0:
      discard book.del(id)
      return
  var notifyStoredPeer =
    verifiedDial or pruning or
    book.addressesChanged(id, book.book.getOrDefault(id), entries)
  if id notin book.connectedPeers:
    discard book.trackInactive(id, entries, pruning)

  var newDial = false
  if verifiedDial:
    book.inactive.withValue(id, entry):
      newDial = not entry.pendingDialSlot
      entry.pendingDialSlot = true

  let existed = id in book.book
  book.book[id] = entries
  while book.maxInactivePeers >= 0 and book.inactive.len > book.maxInactivePeers:
    let victim = book.evictionCandidate(id, newDial).valueOr:
      error "AddressBook has inactive peers but no eviction candidate",
        inactivePeers = book.inactive.len, maxInactivePeers = book.maxInactivePeers
      break
    if book.inactive.len == 1 and book.inactive.getOrDefault(victim).pendingDialSlot:
      # Zero capacity still allows one dial to await registration.
      break
    if victim == id:
      # Evicting a newcomer leaves no observable change for this peer.
      notifyStoredPeer = false
      book.untrack(id)
      book.book.del(id)
      if existed:
        book.notifyChangeHandlers(id)
    else:
      discard book.del(victim)
  if notifyStoredPeer:
    book.notifyChangeHandlers(id)

proc releasePendingDial*(book: AddressBook, id: PeerId) =
  ## Reapply inactive retention when a dial no longer awaits registration.
  ## An independently registered connection keeps its address protection.
  var reapply = false
  book.inactive.withValue(id, entry):
    if entry.pendingDialSlot:
      entry.pendingDialSlot = false
      reapply = true
  if reapply:
    book.storeEntries(id, book.book.getOrDefault(id))

proc refreshExpired(addressBook: AddressBook, peerId: PeerId, now = Moment.now()) =
  var entries = addressBook.book.getOrDefault(peerId)
  if entries.len == 0:
    return

  var refreshed = false
  for entry in entries.mitems:
    if entry.isExpired(addressBook.ttls):
      entry.lastUpdated = now
      refreshed = true

  if refreshed:
    addressBook.book[peerId] = entries

func replacementEntries(
    previous: openArray[AddressEntry],
    addrs: openArray[MultiAddress],
    confidence: AddressConfidence,
    now: Moment,
): seq[AddressEntry] =
  ## Normalize and deduplicate incoming addresses, preserving verified entries.
  var prevConf: Table[MultiAddress, AddressConfidence]
  for entry in previous:
    let normalized = entry.address.stripPeerId()
    prevConf[normalized] =
      max(prevConf.getOrDefault(normalized, entry.confidence), entry.confidence)

  var preserved = initHashSet[MultiAddress]()
  for entry in previous:
    if entry.confidence >= AddressConfidence.High:
      preserved.incl(entry.address.stripPeerId())

  var newEntries = newSeqOfCap[AddressEntry](min(addrs.len, MaxAddressesPerPeer))
  for ma in addrs:
    let normalized = stripPeerId(ma)
    if normalized in preserved or newEntries.len + preserved.len < MaxAddressesPerPeer or
        newEntries.findWithAddress(normalized) >= 0:
      preserved.excl(normalized)
      newEntries.upsert(
        AddressEntry.init(
          normalized, higherConfidence(prevConf, normalized, confidence), now
        ),
        ReplaceTimestamp,
      )

  for entry in previous:
    let normalized = entry.address.stripPeerId()
    if entry.confidence >= AddressConfidence.High:
      newEntries.upsert(
        AddressEntry(
          address: normalized,
          confidence: entry.confidence,
          lastUpdated: entry.lastUpdated,
          publicIpCache: entry.publicIpCache,
        ),
        KeepLatestTimestamp,
      )
  return newEntries

proc set*(
    addressBook: AddressBook,
    peerId: PeerId,
    addrs: openArray[MultiAddress],
    confidence = AddressConfidence.Medium,
) =
  ## Replace the address list for `peerId`. For addresses that already exist
  ## the confidence is upgraded to `max(existing, confidence)` so that a
  ## high-confidence entry is never downgraded by a lower-confidence update.
  ## High/Infinite entries absent from the incoming list are preserved so that
  ## a verified dial address is never evicted by a later Identify update.
  ## Preserved verified addresses take priority within the 64-address limit.
  ## Stored incoming addresses refresh their timestamps, including duplicates.
  ## Duplicate addresses are merged using their highest confidence.
  ## Subscribers are notified when addresses, confidence or visibility change.
  if addrs.len == 0:
    discard addressBook.del(peerId)
    return

  let now = Moment.now()
  let previous = addressBook.book.getOrDefault(peerId)
  let newEntries = replacementEntries(previous, addrs, confidence, now)
  addressBook.storeEntries(peerId, newEntries)

proc `[]=`*(addressBook: AddressBook, peerId: PeerId, addrs: openArray[MultiAddress]) =
  addressBook.set(peerId, addrs)

proc `[]`*(addressBook: AddressBook, peerId: PeerId): seq[MultiAddress] =
  ## Return non-expired addresses for `peerId`.
  ## Connected peers keep their known addresses visible until disconnect.
  addressBook.book.getOrDefault(peerId).filterIt(addressBook.isLive(peerId, it)).mapIt(
    it.address
  )

proc publicIps*(addressBook: AddressBook, peerId: PeerId): seq[IpAddress] =
  ## Return the public IPs of the non-expired addresses for `peerId`.
  var ips: seq[IpAddress]
  # `withValue` exposes the entries as references, so we can update them directly.
  addressBook.book.withValue(peerId, entries):
    for entry in entries[].mitems:
      if not addressBook.isLive(peerId, entry):
        continue

      let ip = entry.publicIp().valueOr:
        continue

      if ip notin ips:
        ips.add(ip)

  return ips

func entries*(addressBook: AddressBook, peerId: PeerId): seq[AddressEntry] =
  ## Return the raw entry list for `peerId`, including expired entries.
  addressBook.book.getOrDefault(peerId)

proc contains*(addressBook: AddressBook, peerId: PeerId): bool =
  for entry in addressBook.book.getOrDefault(peerId):
    if addressBook.isLive(peerId, entry):
      return true
  return false

proc markConnected*(addressBook: AddressBook, peerId: PeerId, ma: MultiAddress) =
  ## Called after a successful outbound connection to `ma`.
  ## Upgrades the address to High confidence and refreshes its lastUpdated.
  ## If the address is not yet in the book it is added.
  ## At capacity, evicts the oldest entry of the lowest confidence, even Infinite.

  let now = Moment.now()
  var entries = addressBook.book.getOrDefault(peerId)
  entries.upsert(
    AddressEntry.init(ma.stripPeerId(), AddressConfidence.High, now),
    ReplaceTimestamp,
    forceInsert = true,
  )
  addressBook.storeEntries(peerId, entries, verifiedDial = true)

proc extend*(
    addressBook: AddressBook,
    key: PeerId,
    addrs: openArray[MultiAddress],
    confidence = AddressConfidence.Medium,
) =
  ## Add addresses for `key` without removing existing ones.
  ## For addresses already present the confidence is upgraded to
  ## `max(existing, confidence)` and lastUpdated is always refreshed.
  ## New addresses are added with `confidence`.
  ## Stores at most 64 addresses while refreshing matches throughout the input.
  ## Existing and incoming duplicates are merged using their highest confidence.
  ## Timestamp-only changes notify subscribers only when an address becomes visible.
  let now = Moment.now()
  let previous = addressBook.book.getOrDefault(key)
  var entries =
    newSeqOfCap[AddressEntry](min(previous.len + addrs.len, MaxAddressesPerPeer))
  for entry in previous:
    entries.upsert(
      AddressEntry(
        address: entry.address.stripPeerId(),
        confidence: entry.confidence,
        lastUpdated: entry.lastUpdated,
        publicIpCache: entry.publicIpCache,
      ),
      KeepLatestTimestamp,
    )
  for ma in addrs:
    let normalized = ma.stripPeerId()
    entries.upsert(AddressEntry.init(normalized, confidence, now), ReplaceTimestamp)
  if entries.len > 0: # empty only when previous and addrs are both empty
    addressBook.storeEntries(key, entries)

proc pruneExpired*(addressBook: AddressBook) =
  ## Remove all per-address entries whose TTL has elapsed.
  ## Connected peers keep their entries fresh while they remain connected.
  ## Peers whose last address expires are removed from the AddressBook only;
  ## other peer metadata (keys, protocols, agent version, etc.) is left intact.
  var pending: seq[(PeerId, seq[AddressEntry])]
  var refresh: seq[PeerId]
  # Rebuild the conservative timestamp bounds while visiting the inactive peers.
  for timestamp in addressBook.oldestTimestamp.mitems:
    timestamp = Moment.high
  for peerId, entries in addressBook.book:
    if peerId in addressBook.connectedPeers:
      if entries.anyIt(it.isExpired(addressBook.ttls)):
        refresh.add(peerId)
      continue

    let alive = entries.filterIt(not it.isExpired(addressBook.ttls))
    for entry in alive:
      addressBook.oldestTimestamp[entry.confidence] =
        min(addressBook.oldestTimestamp[entry.confidence], entry.lastUpdated)
    if alive.len < entries.len:
      pending.add((peerId, alive))

  let now = Moment.now()
  for peerId in refresh:
    addressBook.refreshExpired(peerId, now)

  # Reclassify the whole batch before notifying subscribers or evicting peers.
  # This avoids a linear ordered insertion for every confidence change.
  var reclassified = false
  for (peerId, alive) in pending:
    if alive.len > 0:
      if addressBook.trackInactive(peerId, alive, pruning = true):
        reclassified = true
  if reclassified:
    addressBook.reorderInactive()

  for (peerId, alive) in pending:
    if peerId notin addressBook.book:
      continue
    if alive.len > 0:
      addressBook.storeEntries(peerId, alive, pruning = true)
    else:
      discard addressBook.del(peerId)

proc shouldStoreSignedPeerRecord(
    sprBook: SPRBook, peerId: PeerId, incoming: Envelope
): bool =
  let incomingRecord = SignedPeerRecord.decode(incoming).valueOr:
    return false

  if incomingRecord.data.peerId != peerId:
    return false

  if peerId notin sprBook:
    return true

  let existingRecord = SignedPeerRecord.decode(sprBook[peerId]).valueOr:
    return true

  incomingRecord.data.seqNo > existingRecord.data.seqNo

##################
# Peer Store API #
##################
macro getTypeName(t: type): untyped =
  # Symbol signatures include module identity, including for generic arguments.
  func qualify(n: NimNode): NimNode =
    if n.kind == nnkSym:
      return ident(n.signatureHash())
    let res = copyNimNode(n)
    for child in n:
      res.add qualify(child)
    res

  newLit(repr(qualify(getTypeImpl(t)[1])))

proc getOrCreateBook[T](p: PeerStore, typ: type[T]): T =
  let name = getTypeName(T)
  p.books.withValue(name, bookPtr):
    return T(bookPtr[])

  let book = T.new()
  when T is AddressBook and AddressBook is T:
    book.ttls = p.addressTtls
    book.maxInactivePeers = p.maxInactivePeers
  book.deletor = proc(pid: PeerId) =
    # Manual method because generic method don't work
    discard T(p.books.getOrDefault(name)).del(pid)
  p.books[name] = book
  book

proc `[]`*(p: PeerStore, _: type[AddressBook]): AddressBook =
  ## Get the AddressBook, initialising it with the store's configured TTLs.
  p.getOrCreateBook(AddressBook)

proc `[]`*[T](p: PeerStore, typ: type[T]): T =
  ## Get a book from the PeerStore (ex: peerStore[AddressBook])
  p.getOrCreateBook(typ)

func firstSupportedProtocol*(
    p: PeerStore, peerId: PeerId, protocols: openArray[ProtoCodec]
): Opt[ProtoCodec] =
  ## Return the first requested protocol advertised by the peer without
  ## creating a protocol book or copying its entry.
  let name = getTypeName(ProtoBook)
  p.books.withValue(name, bookPtr):
    ProtoBook(bookPtr[]).book.withValue(peerId, supportedPtr):
      for protocol in protocols:
        if protocol in supportedPtr[]:
          return Opt.some(protocol)
  Opt.none(ProtoCodec)

func firstSupportedProtocol*(
    p: PeerStore, peerId: PeerId, protocols: openArray[string]
): Opt[string] {.deprecated: "use ProtoCodec for protocol IDs".} =
  let codecs = toProtoCodecSeq(protocols)
  let found = p.firstSupportedProtocol(peerId, codecs)
  if found.isSome:
    Opt.some($found.get())
  else:
    Opt.none(string)

proc removeFromCleanupQueue(peerStore: PeerStore, peerId: PeerId) =
  let cleanupPos = peerStore.toClean.find(peerId)
  if cleanupPos >= 0:
    peerStore.toClean.delete(cleanupPos)

proc del*(peerStore: PeerStore, peerId: PeerId) =
  ## Delete the provided peer from every book.
  peerStore.removeFromCleanupQueue(peerId)

  peerStore.books.withValue(getTypeName(AddressBook), bookPtr):
    AddressBook(bookPtr[]).connectedPeers.excl(peerId)

  for _, book in peerStore.books:
    book.deletor(peerId)

proc markPeerConnected*(peerStore: PeerStore, peerId: PeerId) =
  ## Mark `peerId` as actively connected so known addresses do not TTL-expire.
  let book = peerStore[AddressBook]
  book.untrack(peerId)
  book.connectedPeers.incl(peerId)
  peerStore.removeFromCleanupQueue(peerId)

proc markPeerDisconnected*(peerStore: PeerStore, peerId: PeerId) =
  ## Drop active connection state after refreshing known addresses for redial.
  let addressBook = peerStore[AddressBook]
  addressBook.refreshExpired(peerId)
  if addressBook.connectedPeers.missingOrExcl(peerId):
    addressBook.releasePendingDial(peerId)
    return
  let entries = addressBook.entries(peerId)
  if entries.len > 0:
    addressBook.storeEntries(peerId, entries)

proc addressPruneLoop(
    peerStore: PeerStore, interval: Duration
) {.async: (raises: [CancelledError]).} =
  heartbeat "AddressBook TTL pruning", interval, sleepFirst = true:
    peerStore[AddressBook].pruneExpired()

proc startAddressPruning*(peerStore: PeerStore) =
  ## Start the periodic per-address TTL pruning loop. No-op if already running.
  ## Uses the smallest positive TTL across all confidence levels as the interval.
  ## If all TTLs are zero (non-expiring), the loop is not started.
  if not peerStore.pruneHandle.isNil:
    return

  let ttls = peerStore.addressTtls
  let ttlsSeq = [ttls.low, ttls.medium, ttls.high].filterIt(it > ZeroDuration)
  if ttlsSeq.len == 0:
    return

  let interval = ttlsSeq.foldl(min(a, b))

  peerStore.pruneHandle = addressPruneLoop(peerStore, interval)

proc close*(peerStore: PeerStore) =
  ## Cancel the background TTL-pruning loop, if running.
  if not peerStore.pruneHandle.isNil:
    peerStore.pruneHandle.cancelSoon()
    peerStore.pruneHandle = nil

proc updateIdentifyAddresses(
    peerStore: PeerStore, peerId: PeerId, advertisedAddrs: openArray[MultiAddress]
) =
  if advertisedAddrs.len > 0:
    var addrs = peerStore.addressPolicy.dialableAddrs(
      advertisedAddrs, peerStore.allowUndialableAddrs
    )
    addrs.setLen(min(addrs.len, MaxIdentifyAddrs))
    if addrs.len > 0:
      peerStore[AddressBook].set(peerId, addrs, AddressConfidence.Medium)
    else:
      discard peerStore[AddressBook].del(peerId)

proc recordObservedAddress(
    peerStore: PeerStore,
    peerId: PeerId,
    observedAddr: Opt[MultiAddress],
    direction: Opt[Direction],
) =
  peerStore[LastSeenBook][peerId] = observedAddr

  # Update LastSeenOutboundBook only for outbound connections
  direction.ifValue(dir):
    if dir == Direction.Out:
      peerStore[LastSeenOutboundBook][peerId] = observedAddr

proc updatePeerInfo*(
    peerStore: PeerStore,
    info: IdentifyInfo,
    observedAddr: Opt[MultiAddress] = Opt.none(MultiAddress),
    direction: Opt[Direction] = Opt.none(Direction),
) =
  peerStore.updateIdentifyAddresses(info.peerId, info.addrs)
  peerStore.recordObservedAddress(info.peerId, observedAddr, direction)

  info.pubkey.ifValue(pubkey):
    peerStore[KeyBook][info.peerId] = pubkey

  info.agentVersion.ifValue(agentVersion):
    peerStore[AgentBook][info.peerId] = agentVersion

  info.protoVersion.ifValue(protoVersion):
    peerStore[ProtoVersionBook][info.peerId] = protoVersion

  if info.protos.len > 0:
    peerStore[ProtoBook][info.peerId] = info.protos

  info.signedPeerRecord.ifValue(signedPeerRecord):
    let sprBook = peerStore[SPRBook]
    if sprBook.shouldStoreSignedPeerRecord(info.peerId, signedPeerRecord):
      sprBook[info.peerId] = signedPeerRecord

  # Identify may complete after disconnect, so only connection lifecycle updates toClean.

proc cleanup*(peerStore: PeerStore, peerId: PeerId) =
  if peerStore.capacity == 0:
    peerStore.del(peerId)
    return
  elif peerStore.capacity < 0:
    #infinite capacity
    return
  peerStore.removeFromCleanupQueue(peerId)

  peerStore.toClean.add(peerId)
  while peerStore.toClean.len > peerStore.capacity:
    # `del` shifts `toClean` down, so own the id before it frees the slot.
    let oldest = move(peerStore.toClean[0])
    peerStore.toClean.delete(0)
    peerStore.del(oldest)

when defined(libp2p_agents_metrics):
  func classifyAgent(agentVersion: Opt[string]): string =
    let shortAgent = agentVersion.get("").split("/")[0].safeToLowerAscii().get("")
    if KnownLibP2PAgentsSeq.contains(shortAgent): shortAgent else: "unknown"

proc identify*(
    peerStore: PeerStore, muxer: Muxer, dir: Direction
) {.
    async: (
      raises: [
        CancelledError, IdentityNoMatchError, IdentityInvalidMsgError, MultiStreamError,
        LPStreamError, MuxerError,
      ]
    )
.} =
  # new stream for identify
  var stream = await muxer.newStream()
  if stream == nil:
    return

  var identifyCompleted = false
  try:
    if (await MultistreamSelect.select(stream, peerStore.identify.codec())):
      let info = await peerStore.identify.identify(stream, stream.peerId)

      when defined(libp2p_agents_metrics):
        muxer.setShortAgent(classifyAgent(info.agentVersion))

      peerStore.updatePeerInfo(info, stream.observedAddr, Opt.some(dir))
      # Full Identify is authoritative; only Identify Push may omit unchanged fields.
      if info.protos.len == 0:
        peerStore[ProtoBook][info.peerId] = @[]
      identifyCompleted = true
  except CancelledError as exc:
    raise exc
  finally:
    if identifyCompleted:
      await stream.retire(peerStore.identifyCloseTimeout)
    else:
      await noCancel(stream.reset())

func getMostObservedProtosAndPorts*(
    self: PeerStore
): seq[MultiAddress] {.deprecated: "use switch.addressManager".} =
  return self.identify.addressManager.mostObservedProtosAndPorts()

func guessDialableAddr*(
    self: PeerStore, ma: MultiAddress
): MultiAddress {.deprecated: "use switch.addressManager.externalAddrFor".} =
  return self.identify.addressManager.externalAddrFor(ma)

proc extend*[T](self: SeqPeerBook[T], key: PeerId, new: openArray[T]) =
  var extended: HashSet[T]

  for old in self[key]:
    extended.incl(old)

  for elem in new:
    extended.incl(elem)

  self[key] = extended.toSeq()
