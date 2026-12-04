{.used.}
## A Kademlia store on a sorted byte key/value backend. See `index.md` for the key layout.

import std/[algorithm, os, tables]
import stew/endians2
import ../libp2p/[peerid, results]
import ../libp2p/utils/opt
import ../libp2p/protocols/kademlia

type
  KvEntry* = object ## One key and its value.
    key*: seq[byte]
    value*: seq[byte]

  KvAdapter* = ref object of RootObj ## A byte key/value backend that sorts its keys.

  SnapshotKv* = ref object of KvAdapter ## Sorted entries in memory, saved to a file.
    entries: seq[KvEntry]

  KvKadStore* = ref object of KadStore ## A ``KadStore`` over a ``KvAdapter``.
    kv: KvAdapter
    limits: KadStoreLimits
    values: int
    providers: int
    providersPerPeer: CountTable[PeerId]
    provided: int
    nextStamp: uint64

const
  ValueKind = byte('v')
  ProviderKind = byte('p')
  ProvidedKind = byte('k')
  ValueExpiryKind = byte('e')
  ProviderExpiryKind = byte('x')
  ProvidedAgeKind = byte('s')
  ExpiryLen = 8
  StampLen = 8
  LenBytes = 2
  ScanPage = 256
  SignBit = 1'u64 shl 63

method get*(
    kv: KvAdapter, key: seq[byte]
): LPResult[Opt[seq[byte]]] {.base, gcsafe, raises: [].} =
  ## The value of ``key``, or ``none``.
  raiseAssert "[KvAdapter.get] abstract method not implemented!"

method put*(
    kv: KvAdapter, key, value: seq[byte]
): LPResult[void] {.base, gcsafe, raises: [].} =
  ## Inserts or replaces the value of ``key``.
  raiseAssert "[KvAdapter.put] abstract method not implemented!"

method del*(
    kv: KvAdapter, key: seq[byte]
): LPResult[void] {.base, gcsafe, raises: [].} =
  ## Deletes ``key``. An absent key is not an error.
  raiseAssert "[KvAdapter.del] abstract method not implemented!"

method scan*(
    kv: KvAdapter, prefix: seq[byte], after: Opt[seq[byte]], limit: int
): LPResult[seq[KvEntry]] {.base, gcsafe, raises: [].} =
  ## Up to ``limit`` entries whose key starts with ``prefix`` and sorts after ``after``, in key byte order.
  raiseAssert "[KvAdapter.scan] abstract method not implemented!"

func cmpBytes(a, b: openArray[byte]): int =
  for i in 0 ..< min(len(a), len(b)):
    if a[i] != b[i]:
      return cmp(a[i], b[i])
  cmp(len(a), len(b))

func hasPrefix(key, prefix: openArray[byte]): bool =
  len(key) >= len(prefix) and key.toOpenArray(0, len(prefix) - 1) == prefix

func seek(kv: SnapshotKv, key: openArray[byte]): int =
  kv.entries.lowerBound(
    @key,
    proc(e: KvEntry, k: seq[byte]): int =
      cmpBytes(e.key, k),
  )

func found(kv: SnapshotKv, pos: int, key: openArray[byte]): bool =
  pos < len(kv.entries) and kv.entries[pos].key == key

func new*(T: typedesc[SnapshotKv]): T =
  ## An empty backend.
  T()

method get(
    kv: SnapshotKv, key: seq[byte]
): LPResult[Opt[seq[byte]]] {.gcsafe, raises: [].} =
  let pos = kv.seek(key)
  if not kv.found(pos, key):
    return ok(Opt.none(seq[byte]))
  ok(Opt.some(kv.entries[pos].value))

method put(
    kv: SnapshotKv, key, value: seq[byte]
): LPResult[void] {.gcsafe, raises: [].} =
  let pos = kv.seek(key)
  if kv.found(pos, key):
    kv.entries[pos].value = value
  else:
    kv.entries.insert(KvEntry(key: key, value: value), pos)
  ok()

method del(kv: SnapshotKv, key: seq[byte]): LPResult[void] {.gcsafe, raises: [].} =
  let pos = kv.seek(key)
  if kv.found(pos, key):
    kv.entries.delete(pos)
  ok()

method scan(
    kv: SnapshotKv, prefix: seq[byte], after: Opt[seq[byte]], limit: int
): LPResult[seq[KvEntry]] {.gcsafe, raises: [].} =
  var pos = kv.seek(prefix)
  after.ifValue(a):
    pos = max(pos, kv.seek(a))
    if kv.found(pos, a):
      pos.inc()

  var page: seq[KvEntry]
  while pos < len(kv.entries) and len(page) < limit and
      kv.entries[pos].key.hasPrefix(prefix):
    page.add(kv.entries[pos])
    pos.inc()
  ok(page)

func putLen(buf: var seq[byte], n: int) =
  buf.add(@(uint32(n).toBytesBE()))

proc save*(kv: SnapshotKv, path: string): LPResult[void] {.raises: [].} =
  ## Writes every entry to ``path``.
  var buf: seq[byte]
  for e in kv.entries:
    buf.putLen(len(e.key))
    buf.add(e.key)
    buf.putLen(len(e.value))
    buf.add(e.value)

  try:
    writeFile(path, buf)
  except IOError as e:
    return err(path & ": " & e.msg, "cannot save the snapshot")
  ok()

func takeField(data: openArray[byte], pos: var int): Opt[seq[byte]] =
  if len(data) - pos < 4:
    return Opt.none(seq[byte])
  let n = int(uint32.fromBytesBE(data.toOpenArray(pos, pos + 3)))
  pos += 4
  if len(data) - pos < n:
    return Opt.none(seq[byte])
  pos += n
  Opt.some(@(data.toOpenArray(pos - n, pos - 1)))

func parse(T: typedesc[SnapshotKv], path: string, bytes: openArray[byte]): LPResult[T] =
  let kv = T.new()
  var pos = 0
  while pos < len(bytes):
    let key = takeField(bytes, pos).valueOr:
      return err(path & ": truncated key at byte " & $pos, "corrupt snapshot")
    let value = takeField(bytes, pos).valueOr:
      return err(path & ": truncated value at byte " & $pos, "corrupt snapshot")
    kv.entries.add(KvEntry(key: key, value: value))
  ok(kv)

proc load*(T: typedesc[SnapshotKv], path: string): LPResult[T] {.raises: [].} =
  ## Reads a file that ``save`` wrote. A missing file gives an empty backend.
  if not fileExists(path):
    return ok(T.new())

  let data =
    try:
      readFile(path)
    except IOError as e:
      return err(path & ": " & e.msg, "cannot read the snapshot")

  T.parse(path, data.toOpenArrayByte(0, len(data) - 1))

func expiryBytes(t: UnixTimestamp): seq[byte] =
  @((cast[uint64](t) xor SignBit).toBytesBE())

func readExpiry(b: openArray[byte], pos = 0): UnixTimestamp =
  cast[int64](uint64.fromBytesBE(b.toOpenArray(pos, pos + ExpiryLen - 1)) xor SignBit)

func withKind(kind: byte, parts: varargs[seq[byte]]): seq[byte] =
  var key = @[kind]
  for part in parts:
    key.add(part)
  key

func providerPrefix(key: Key): LPResult[seq[byte]] =
  if len(key) > int(high(uint16)):
    return err($len(key) & " > " & $high(uint16), "provider key too long")
  ok(withKind(ProviderKind, @(uint16(len(key)).toBytesBE()), key.toBytes()))

func providerSuffix(key: seq[byte]): seq[byte] =
  key[1 ..^ 1]

func peerOfSuffix(suffix: openArray[byte]): LPResult[PeerId] =
  if len(suffix) < LenBytes:
    return err($len(suffix) & " bytes", "corrupt provider key")
  let keyLen = int(uint16.fromBytesBE(suffix.toOpenArray(0, LenBytes - 1)))
  if len(suffix) < LenBytes + keyLen:
    return
      err($len(suffix) & " bytes < " & $(LenBytes + keyLen), "corrupt provider key")
  let peerId = PeerId.init(suffix.toOpenArray(LenBytes + keyLen, len(suffix) - 1)).valueOr:
    return err($error, "invalid peer id in a provider key")
  ok(peerId)

proc scanAll(kv: KvAdapter, prefix: seq[byte]): LPResult[seq[KvEntry]] =
  var all: seq[KvEntry]
  var after = Opt.none(seq[byte])
  while true:
    let page = ?kv.scan(prefix, after, ScanPage)
    all.add(page)
    if len(page) < ScanPage:
      return ok(all)
    after = Opt.some(page[^1].key)

proc countProviders(store: KvKadStore): LPResult[void] =
  for e in ?store.kv.scanAll(@[ProviderKind]):
    let peerId = ?peerOfSuffix(providerSuffix(e.key))
    store.providers.inc()
    store.providersPerPeer.inc(peerId)
  ok()

proc open*(
    T: typedesc[KvKadStore], kv: KvAdapter, limits = KadStoreLimits.new()
): LPResult[T] =
  ## Counts the entries of ``kv``, so the caps hold across a restart.
  let store = T(kv: kv, limits: limits)
  store.values = len(?kv.scanAll(@[ValueKind]))
  ?store.countProviders()
  let ages = ?kv.scanAll(@[ProvidedAgeKind])
  store.provided = len(ages)
  if len(ages) > 0:
    store.nextStamp = uint64.fromBytesBE(ages[^1].key.toOpenArray(1, StampLen)) + 1
  ok(store)

func expiryOf(stored: seq[byte]): LPResult[seq[byte]] =
  if len(stored) < ExpiryLen:
    return err($len(stored) & " bytes", "corrupt record")
  ok(stored[0 ..< ExpiryLen])

func atCap(count: int, cap: Opt[int]): bool =
  cap.isSome() and count >= cap.get()

proc dropValue(store: KvKadStore, recordKey: seq[byte]): LPResult[void] =
  let stored = (?store.kv.get(withKind(ValueKind, recordKey))).valueOr:
    return ok()
  ?store.kv.del(withKind(ValueExpiryKind, ?expiryOf(stored), recordKey))
  ?store.kv.del(withKind(ValueKind, recordKey))
  store.values.dec()
  ok()

proc first(kv: KvAdapter, prefix: seq[byte]): LPResult[Opt[KvEntry]] =
  let page = ?kv.scan(prefix, Opt.none(seq[byte]), 1)
  if len(page) == 0:
    return ok(Opt.none(KvEntry))
  ok(Opt.some(page[0]))

func expiryTarget(indexKey: seq[byte]): seq[byte] =
  indexKey[1 + ExpiryLen ..^ 1]

proc pruneValues(store: KvKadStore, now: UnixTimestamp): LPResult[void] =
  while true:
    let soonest = (?store.kv.first(@[ValueExpiryKind])).valueOr:
      return ok()
    if soonest.key.readExpiry(1) > now:
      return ok()
    ?store.dropValue(soonest.key.expiryTarget())

func encodeValue(value: StoredValue): LPResult[seq[byte]] =
  if len(value.record.time) > int(high(uint16)):
    return err($len(value.record.time) & " > " & $high(uint16), "record time too long")

  var buf = expiryBytes(value.expiresAt)
  buf.add(@(uint16(len(value.record.time)).toBytesBE()))
  buf.add(value.record.time.toOpenArrayByte(0, len(value.record.time) - 1))
  buf.add(value.record.value.toBytes())
  ok(buf)

func decodeValue(recordKey: seq[byte], data: seq[byte]): LPResult[StoredValue] =
  if len(data) < ExpiryLen + LenBytes:
    return err($len(data) & " bytes", "corrupt value record")
  let timeLen = int(uint16.fromBytesBE(data.toOpenArray(ExpiryLen, ExpiryLen + 1)))
  let timeEnd = ExpiryLen + LenBytes + timeLen
  if len(data) < timeEnd:
    return err($len(data) & " bytes < " & $timeEnd, "corrupt value record")

  var time = newString(timeLen)
  for i in 0 ..< timeLen:
    time[i] = char(data[ExpiryLen + LenBytes + i])
  ok(
    StoredValue(
      key: ?RecordKey.fromBytes(recordKey),
      record: EntryRecord(value: Value.fromBytes(data[timeEnd ..^ 1]), time: time),
      expiresAt: data.readExpiry(),
    )
  )

method getValue(
    store: KvKadStore, key: RecordKey, now: UnixTimestamp
): LPResult[Opt[StoredValue]] {.gcsafe, raises: [].} =
  ?store.pruneValues(now)

  let data = (?store.kv.get(withKind(ValueKind, key.toBytes()))).valueOr:
    return ok(Opt.none(StoredValue))
  ok(Opt.some(?decodeValue(key.toBytes(), data)))

method putValue(
    store: KvKadStore, value: StoredValue, now: UnixTimestamp
): LPResult[bool] {.gcsafe, raises: [].} =
  ?store.pruneValues(now)

  let recordKey = value.key.toBytes()
  let previous = ?store.kv.get(withKind(ValueKind, recordKey))
  if previous.isNone() and store.values.atCap(store.limits.maxValues):
    return ok(false)

  let encoded = ?encodeValue(value)
  previous.ifValue(old):
    ?store.kv.del(withKind(ValueExpiryKind, ?expiryOf(old), recordKey))
  ?store.kv.put(withKind(ValueKind, recordKey), encoded)
  ?store.kv.put(withKind(ValueExpiryKind, expiryBytes(value.expiresAt), recordKey), @[])
  if previous.isNone():
    store.values.inc()
  ok(true)

method delValue(
    store: KvKadStore, key: RecordKey
): LPResult[void] {.gcsafe, raises: [].} =
  store.dropValue(key.toBytes())

method listValues(
    store: KvKadStore, after: Opt[RecordKey], now: UnixTimestamp, limit: int
): LPResult[seq[StoredValue]] {.gcsafe, raises: [].} =
  ?store.pruneValues(now)

  let start = after.map(
    proc(k: RecordKey): seq[byte] =
      withKind(ValueKind, k.toBytes())
  )
  var values: seq[StoredValue]
  for e in ?store.kv.scan(@[ValueKind], start, limit):
    values.add(?decodeValue(e.key[1 ..^ 1], e.value))
  ok(values)

proc dropProvider(store: KvKadStore, suffix: seq[byte]): LPResult[void] =
  let stored = (?store.kv.get(withKind(ProviderKind, suffix))).valueOr:
    return ok()
  let peerId = ?peerOfSuffix(suffix)
  ?store.kv.del(withKind(ProviderExpiryKind, ?expiryOf(stored), suffix))
  ?store.kv.del(withKind(ProviderKind, suffix))
  store.providers.dec()
  store.providersPerPeer.inc(peerId, -1)
  if store.providersPerPeer.getOrDefault(peerId) <= 0:
    store.providersPerPeer.del(peerId)
  ok()

proc pruneProviders(store: KvKadStore, now: UnixTimestamp): LPResult[void] =
  while true:
    let soonest = (?store.kv.first(@[ProviderExpiryKind])).valueOr:
      return ok()
    if soonest.key.readExpiry(1) > now:
      return ok()
    ?store.dropProvider(soonest.key.expiryTarget())

proc makeRoom(store: KvKadStore, p: StoredProvider): LPResult[bool] =
  if not store.providers.atCap(store.limits.maxProviders):
    return ok(true)

  let victim = (?store.kv.first(@[ProviderExpiryKind])).valueOr:
    return ok(false)
  if victim.key.readExpiry(1) >= p.expiresAt:
    return ok(false)
  ?store.dropProvider(victim.key.expiryTarget())
  ok(true)

proc writeProvider(
    store: KvKadStore, suffix: seq[byte], p: StoredProvider
): LPResult[void] =
  var data = expiryBytes(p.expiresAt)
  data.add(expiryBytes(p.addrsExpireAt))
  data.add(p.provider.encode())
  ?store.kv.put(withKind(ProviderKind, suffix), data)
  store.kv.put(withKind(ProviderExpiryKind, expiryBytes(p.expiresAt), suffix), @[])

method addProvider(
    store: KvKadStore, key: Key, p: StoredProvider, now: UnixTimestamp, maxPerKey: int
): LPResult[AddProviderOutcome] {.gcsafe, raises: [].} =
  let id = p.provider.id.valueOr:
    return err("provider of key " & $key & " has no id", "provider without id")
  let peerId = PeerId.init(id).valueOr:
    return err("provider of key " & $key & ": " & $error, "invalid provider id")

  ?store.pruneProviders(now)

  let prefix = ?providerPrefix(key)
  let suffix = providerSuffix(prefix) & peerId.getBytes()
  (?store.kv.get(withKind(ProviderKind, suffix))).ifValue(stored):
    ?store.kv.del(withKind(ProviderExpiryKind, ?expiryOf(stored), suffix))
    ?store.writeProvider(suffix, p)
    return ok(AddProviderOutcome.refreshed)

  if len(?store.kv.scan(prefix, Opt.none(seq[byte]), maxPerKey)) >= maxPerKey:
    return ok(AddProviderOutcome.keyFull)
  if store.providersPerPeer.getOrDefault(peerId).atCap(
    store.limits.maxProviderRecordsPerPeer
  ):
    return ok(AddProviderOutcome.peerFull)
  if not ?store.makeRoom(p):
    return ok(AddProviderOutcome.storeFull)

  ?store.writeProvider(suffix, p)
  store.providers.inc()
  store.providersPerPeer.inc(peerId)
  ok(AddProviderOutcome.added)

method getProviders(
    store: KvKadStore, key: Key, now: UnixTimestamp, limit: int
): LPResult[seq[StoredProvider]] {.gcsafe, raises: [].} =
  ?store.pruneProviders(now)

  var providers: seq[StoredProvider]
  for e in ?store.kv.scan(?providerPrefix(key), Opt.none(seq[byte]), limit):
    if len(e.value) < 2 * ExpiryLen:
      return err($len(e.value) & " bytes", "corrupt provider record")
    let peer = Peer.decode(e.value[2 * ExpiryLen ..^ 1]).valueOr:
      return err(error, "corrupt provider record")
    providers.add(
      StoredProvider(
        provider: peer,
        expiresAt: e.value.readExpiry(),
        addrsExpireAt: e.value.readExpiry(ExpiryLen),
      )
    )
  ok(providers)

method removeProvider(
    store: KvKadStore, key: Key, peerId: PeerId
): LPResult[void] {.gcsafe, raises: [].} =
  store.dropProvider(providerSuffix(?providerPrefix(key)) & peerId.getBytes())

proc dropProvided(store: KvKadStore, key: seq[byte]): LPResult[void] =
  let stamp = (?store.kv.get(withKind(ProvidedKind, key))).valueOr:
    return ok()
  ?store.kv.del(withKind(ProvidedAgeKind, stamp, key))
  ?store.kv.del(withKind(ProvidedKind, key))
  store.provided.dec()
  ok()

proc dropOldestProvided(store: KvKadStore): LPResult[bool] =
  let oldest = (?store.kv.first(@[ProvidedAgeKind])).valueOr:
    return ok(false)
  ?store.dropProvided(oldest.key[1 + StampLen ..^ 1])
  ok(true)

method addProvided(
    store: KvKadStore, key: ProvidedKey
): LPResult[bool] {.gcsafe, raises: [].} =
  let bytes = key.toBytes()
  let previous = ?store.kv.get(withKind(ProvidedKind, bytes))
  if previous.isNone() and store.provided.atCap(store.limits.maxProvided):
    if not ?store.dropOldestProvided():
      return ok(false)

  previous.ifValue(oldStamp):
    ?store.kv.del(withKind(ProvidedAgeKind, oldStamp, bytes))
  let stamp = @(store.nextStamp.toBytesBE())
  store.nextStamp.inc()
  ?store.kv.put(withKind(ProvidedKind, bytes), stamp)
  ?store.kv.put(withKind(ProvidedAgeKind, stamp, bytes), @[])
  if previous.isNone():
    store.provided.inc()
  ok(true)

method delProvided(
    store: KvKadStore, key: ProvidedKey
): LPResult[void] {.gcsafe, raises: [].} =
  store.dropProvided(key.toBytes())

method hasProvided(
    store: KvKadStore, key: ProvidedKey
): LPResult[bool] {.gcsafe, raises: [].} =
  ok((?store.kv.get(withKind(ProvidedKind, key.toBytes()))).isSome())

method listProvided(
    store: KvKadStore, after: Opt[ProvidedKey], limit: int
): LPResult[seq[ProvidedKey]] {.gcsafe, raises: [].} =
  let start = after.map(
    proc(k: ProvidedKey): seq[byte] =
      withKind(ProvidedKind, k.toBytes())
  )
  var keys: seq[ProvidedKey]
  for e in ?store.kv.scan(@[ProvidedKind], start, limit):
    keys.add(?ProvidedKey.fromBytes(e.key[1 ..^ 1]))
  ok(keys)

method stats(
    store: KvKadStore, now: UnixTimestamp
): LPResult[KadStoreStats] {.gcsafe, raises: [].} =
  ?store.pruneValues(now)
  ?store.pruneProviders(now)
  ok(
    KadStoreStats(
      valueRecords: store.values,
      providerRecords: store.providers,
      providedKeys: store.provided,
    )
  )
