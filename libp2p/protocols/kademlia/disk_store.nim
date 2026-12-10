# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## A ``KadStore`` that keeps its entries across restarts. It serves each method from a ``MemoryKadStore``. After a change, one ``BlockingPool``
## worker writes a snapshot to a temporary file and renames it over the file.
## A crash loses the changes after the last finished write.

{.push raises: [].}

import std/[os, syncio]
import chronos, chronicles
import protobuf_serialization
import protobuf_serialization/pkg/results
import ../../[peerid, results]
import ../../utils/[blockingpool, protobuf as pbutils]
import ./[key_value, memory_store, protobuf, store, types]

export store

const
  DiskKadStoreWriteFailed* = "disk store write failed"
    ## Error cause of ``close`` after a failed write.
  DiskKadStoreClosed* = "disk store closed" ## Error cause of a write after ``close``.
  DiskKadStoreCorrupt* = "corrupt disk store snapshot"
    ## Error cause of ``open`` on a bad file.

type
  SnapshotValue {.proto2.} = object
    key {.fieldNumber: 1.}: Opt[seq[byte]]
    value {.fieldNumber: 2.}: Opt[seq[byte]]
    time {.fieldNumber: 3.}: Opt[string]
    expiresAt {.fieldNumber: 4, pint.}: Opt[int64]

  SnapshotProvider {.proto2.} = object
    key {.fieldNumber: 1.}: Opt[seq[byte]]
    provider {.fieldNumber: 2.}: Opt[seq[byte]]
    expiresAt {.fieldNumber: 3, pint.}: Opt[int64]
    addrsExpireAt {.fieldNumber: 4, pint.}: Opt[int64]

  Snapshot {.proto2.} = object
    values {.fieldNumber: 1.}: seq[SnapshotValue]
    providers {.fieldNumber: 2.}: seq[SnapshotProvider]
    provided {.fieldNumber: 3.}: seq[seq[byte]] ## the least recently provided first

  WriteJob = object
    path, tmpPath: cstring
    data: SharedBuf
    failed: bool
    code: OSErrorCode

  DiskKadStore* = ref object of KadStore ## A ``KadStore`` backed by a snapshot file.
    mem: MemoryKadStore
    pool: BlockingPool[WriteJob]
    path, tmpPath: cstring
    dirty: bool
    writer: Future[void].Raising([])
    failure: Opt[string]
    closeFut: Future[LPResult[void]].Raising([])

Protobuf.serializerFor([Snapshot])

proc writeSnapshot(job: var WriteJob): bool {.nimcall, gcsafe, raises: [].} =
  try:
    # syncio.writeFile reads content[0], so an empty snapshot takes the string overload.
    if len(job.data) == 0:
      writeFile($job.tmpPath, "")
    else:
      writeFile($job.tmpPath, job.data.data.toOpenArray(0, len(job.data) - 1))
    moveFile($job.tmpPath, $job.path)
  except Exception:
    job.failed = true
    job.code = osLastError()
  true

proc sharedCString(s: string): cstring =
  let copy = cast[cstring](allocShared0(len(s) + 1))
  if len(s) > 0:
    copyMem(copy, unsafeAddr(s[0]), len(s))
  copy

proc snapshot(mem: MemoryKadStore): LPResult[Snapshot] =
  ## Keeps expired entries; ``open`` drops them.
  var snap: Snapshot
  for v in ?mem.listValues(Opt.none(RecordKey), 0, high(int)):
    snap.values.add(
      SnapshotValue(
        key: Opt.some(v.key.toBytes()),
        value: Opt.some(v.record.value.toBytes()),
        time: Opt.some(v.record.time),
        expiresAt: Opt.some(v.expiresAt),
      )
    )
  for record in mem.providerRecords():
    let p = record.stored
    snap.providers.add(
      SnapshotProvider(
        key: Opt.some(record.key.toBytes()),
        provider: Opt.some(p.provider.encode(hideConnectionStatus = false)),
        expiresAt: Opt.some(p.expiresAt),
        addrsExpireAt: Opt.some(p.addrsExpireAt),
      )
    )
  for key in mem.providedByAge():
    snap.provided.add(key.toBytes())
  ok(snap)

template field(entry: untyped, name: untyped): untyped =
  entry.name.valueOr:
    return err("snapshot entry has no " & astToStr(name), DiskKadStoreCorrupt)

proc load(mem: MemoryKadStore, snap: Snapshot, now: UnixTimestamp): LPResult[void] =
  for v in snap.values:
    let value = StoredValue(
      key: ?RecordKey.fromBytes(v.field(key)),
      record: EntryRecord(value: Value.fromBytes(v.field(value)), time: v.field(time)),
      expiresAt: v.field(expiresAt),
    )
    discard ?mem.putValue(value, now)
  for p in snap.providers:
    let provider = Peer.decode(p.field(provider)).valueOr:
      return err(error, DiskKadStoreCorrupt)
    let stored = StoredProvider(
      provider: provider,
      expiresAt: p.field(expiresAt),
      addrsExpireAt: p.field(addrsExpireAt),
    )
    discard ?mem.addProvider(Key.init(p.field(key)), stored, now, high(int))
  for key in snap.provided:
    discard ?mem.addProvided(?ProvidedKey.fromBytes(key))
  ok()

proc fail(store: DiskKadStore, detail: string) =
  if store.failure.isNone():
    error "Disk store write failed", err = detail
    store.failure = Opt.some(detail)

proc writeOnce(store: DiskKadStore) {.async: (raises: []).} =
  let snap = store.mem.snapshot().valueOr:
    store.fail($error)
    return
  let bytes = snap.encode()
  var data = SharedBuf.alloc(len(bytes))
  data.copyFrom(bytes)
  defer:
    data.free()

  let job = WriteJob(path: store.path, tmpPath: store.tmpPath, data: data)
  let done = (await noCancel(store.pool.submit(job))).valueOr:
    store.fail($error)
    return
  if done.failed:
    store.fail($store.tmpPath & ": " & osErrorMsg(done.code))

proc writeLoop(store: DiskKadStore) {.async: (raises: []).} =
  while store.dirty:
    store.dirty = false
    await store.writeOnce()

proc changed(store: DiskKadStore) =
  store.dirty = true
  if store.writer.isNil() or store.writer.finished():
    store.writer = store.writeLoop()

proc readSnapshot(path: string): LPResult[Snapshot] =
  if not fileExists(path):
    return ok(Snapshot())
  let bytes =
    try:
      readFile(path)
    except IOError as e:
      return err(e, "cannot read disk store " & path)
  let snap = Snapshot.decode(@(bytes.toOpenArrayByte(0, bytes.high))).valueOr:
    return err(error, DiskKadStoreCorrupt)
  ok(snap)

proc open*(
    T: typedesc[DiskKadStore],
    path: string,
    limits = KadStoreLimits.new(),
    now = UnixTimestamp.now(),
): LPResult[DiskKadStore] =
  ## Loads the snapshot at ``path`` with a blocking read. Open before the node serves peers, and await ``close`` at the end.
  let store = DiskKadStore(mem: MemoryKadStore.new(limits))
  ?store.mem.load(?readSnapshot(path), now)
  store.pool = BlockingPool[WriteJob].new(writeSnapshot, workers = 1)
  store.path = sharedCString(path)
  store.tmpPath = sharedCString(path & ".tmp")
  ok(store)

proc closeStore(store: DiskKadStore): Future[LPResult[void]] {.async: (raises: []).} =
  if not store.writer.isNil():
    await store.writer
  await store.pool.stop()
  deallocShared(store.path)
  deallocShared(store.tmpPath)

  let failure = store.failure.valueOr:
    return ok()
  err(failure, DiskKadStoreWriteFailed)

proc close*(store: DiskKadStore): Future[LPResult[void]] {.async: (raises: []).} =
  ## Finishes the pending write, then stops the worker. ``err`` is the first failed write.
  if store.closeFut.isNil():
    store.closeFut = store.closeStore()
  await noCancel(store.closeFut)

func changes(res: LPResult[void]): bool =
  res.isOk()

func changes(res: LPResult[bool]): bool =
  res.isOk() and res.get()

func changes(res: LPResult[AddProviderOutcome]): bool =
  res.isOk() and res.get() in {AddProviderOutcome.added, AddProviderOutcome.refreshed}

template persist(store: DiskKadStore, call: untyped): untyped =
  if not store.closeFut.isNil():
    return err("write after close", DiskKadStoreClosed)
  let res = call
  if changes(res):
    store.changed()
  res

method getValue*(
    store: DiskKadStore, key: RecordKey, now: UnixTimestamp
): LPResult[Opt[StoredValue]] {.gcsafe, raises: [].} =
  ## Reads from memory.
  store.mem.getValue(key, now)

method putValue*(
    store: DiskKadStore, value: StoredValue, now: UnixTimestamp
): LPResult[bool] {.gcsafe, raises: [].} =
  ## Stores in memory, then queues a write.
  store.persist(store.mem.putValue(value, now))

method delValue*(
    store: DiskKadStore, key: RecordKey
): LPResult[void] {.gcsafe, raises: [].} =
  ## Deletes in memory, then queues a write.
  store.persist(store.mem.delValue(key))

method listValues*(
    store: DiskKadStore, after: Opt[RecordKey], now: UnixTimestamp, limit: int
): LPResult[seq[StoredValue]] {.gcsafe, raises: [].} =
  ## Reads from memory.
  store.mem.listValues(after, now, limit)

method addProvider*(
    store: DiskKadStore, key: Key, p: StoredProvider, now: UnixTimestamp, maxPerKey: int
): LPResult[AddProviderOutcome] {.gcsafe, raises: [].} =
  ## Stores in memory, then queues a write.
  store.persist(store.mem.addProvider(key, p, now, maxPerKey))

method getProviders*(
    store: DiskKadStore, key: Key, now: UnixTimestamp, limit: int
): LPResult[seq[StoredProvider]] {.gcsafe, raises: [].} =
  ## Reads from memory.
  store.mem.getProviders(key, now, limit)

method removeProvider*(
    store: DiskKadStore, key: Key, peerId: PeerId
): LPResult[void] {.gcsafe, raises: [].} =
  ## Deletes in memory, then queues a write.
  store.persist(store.mem.removeProvider(key, peerId))

method addProvided*(
    store: DiskKadStore, key: ProvidedKey
): LPResult[bool] {.gcsafe, raises: [].} =
  ## Stores in memory, then queues a write.
  store.persist(store.mem.addProvided(key))

method delProvided*(
    store: DiskKadStore, key: ProvidedKey
): LPResult[void] {.gcsafe, raises: [].} =
  ## Deletes in memory, then queues a write.
  store.persist(store.mem.delProvided(key))

method hasProvided*(
    store: DiskKadStore, key: ProvidedKey
): LPResult[bool] {.gcsafe, raises: [].} =
  ## Reads from memory.
  store.mem.hasProvided(key)

method listProvided*(
    store: DiskKadStore, after: Opt[ProvidedKey], limit: int
): LPResult[seq[ProvidedKey]] {.gcsafe, raises: [].} =
  ## Reads from memory.
  store.mem.listProvided(after, limit)

method stats*(
    store: DiskKadStore, now: UnixTimestamp
): LPResult[KadStoreStats] {.gcsafe, raises: [].} =
  ## Reads from memory.
  store.mem.stats(now)
