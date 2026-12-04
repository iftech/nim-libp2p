# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[algorithm, os, strutils]
import ../../../examples/kad_custom_store
import ../../tools/lifecycle
import ./[kad_store_suite, utils]

proc newKvStore(limits: KadStoreLimits): KadStore =
  KvKadStore.open(SnapshotKv.new(), limits).tryGet()

kadStoreTestSuite("KvKadStore", newKvStore)

proc setupStoreKad(store: KadStore): KadDHT =
  var config = testKadConfig()
  config.store = Opt.some(store)
  setupKad(config)

proc reopen(path: string): KvKadStore =
  KvKadStore.open(SnapshotKv.load(path).tryGet()).tryGet()

suite "KvKadStore - restart":
  teardown:
    checkTrackers()

  asyncTest "a node rebuilt on the saved store serves its live records only":
    const Past: UnixTimestamp = 1_000
    let path = getTempDir() / "kad_kv_store_" & $getCurrentProcessId() & ".snapshot"
    defer:
      removeFile(path)

    let
      kv = SnapshotKv.new()
      store = KvKadStore.open(kv).tryGet()
      kads = @[setupStoreKad(store), setupKad()]
      provided = makeProvidedCid(1)
      advertised = makeProvidedCid(2)
      expiredCid = makeProvidedCid(3)
      valueKey = RecordKey.init(kads[0].rtable.selfId).get()
      expiredKey = RecordKey.init(kads[1].rtable.selfId).get()
      value = @[1.byte, 2, 3]
      oldProvider = kads[1].switch.peerInfo.toPeer()

    block firstRun:
      startAndDeferStop(kads)
      await connect(kads[0], kads[1])

      await kads[0].startProviding(provided)
      await kads[1].addProvider(advertised)
      check (await kads[1].putValue(valueKey, value)) == LPResult[int].ok(1)

    # Stored while live at Past, so the rebuilt node reads them past their wall-clock expiry.
    let expired = StoredValue(
      key: expiredKey,
      record: EntryRecord(value: Value.init(value), time: Timestamp.now()),
      expiresAt: Past + 1,
    )
    check:
      store.putValue(expired, Past).get()
      store.addProvider(
        expiredCid.toKey(),
        StoredProvider(provider: oldProvider, expiresAt: Past + 1),
        Past,
        high(int),
      ) == LPResult[AddProviderOutcome].ok(AddProviderOutcome.added)
      kv.save(path).isOk()

    let rebuilt = @[setupStoreKad(reopen(path)), setupKad()]
    startAndDeferStop(rebuilt)
    await connect(rebuilt[0], rebuilt[1])

    let found = (await rebuilt[1].getValue(valueKey, quorumOverride = Opt.some(1))).valueOr:
      raiseAssert "live value not found: " & $error
    let advertisedProviders = await rebuilt[1].getProviders(advertised.toKey())
    check:
      found.value == value
      oldProvider in advertisedProviders
      (await rebuilt[1].getValue(expiredKey, quorumOverride = Opt.some(1))).isOfError(
        NoValidRecords
      )
      len(await rebuilt[1].getProviders(expiredCid.toKey())) == 0

    checkUntilTimeout:
      rebuilt[1].hasProvider(provided.toKey(), rebuilt[0].switch.peerInfo.peerId)

const
  LaterExpiry: UnixTimestamp = Later + 1
  ValuePrefix = byte('v')
  ProviderPrefix = byte('p')
  ExpiryLen = 8
  LenPrefixBytes = 4
  MaxTimeLen = int(high(uint16))
  BigValueLen = MaxTimeLen + 1

type
  ScanCase = object
    prefix: seq[byte]
    after: Opt[seq[byte]]
    limit: int
    want: seq[seq[byte]]

  TimeLenCase = object
    timeLen: int
    accepted: bool

  CorruptCase = object
    data: seq[byte]
    cause: string

  CorruptKeyCase = object
    key: seq[byte]
    cause: string

proc snapshotPath(name: string): string =
  getTempDir() / "kad_kv_store_" & name & "_" & $getCurrentProcessId() & ".snapshot"

template noAfter(): Opt[seq[byte]] =
  Opt.none(seq[byte])

proc allEntries(kv: KvAdapter): seq[KvEntry] =
  kv.scan(newSeq[byte](), noAfter(), Unlimited).tryGet()

proc keysOf(entries: seq[KvEntry]): seq[seq[byte]] =
  entries.mapIt(it.key)

proc firstKeyOf(kv: KvAdapter, prefix: byte): seq[byte] =
  kv.scan(@[prefix], noAfter(), 1).tryGet()[0].key

proc restarted(kv: SnapshotKv, limits: KadStoreLimits): KvKadStore =
  let path = snapshotPath("restart")
  defer:
    removeFile(path)
  doAssert kv.save(path).isOk()
  # orc frees the Result temporary before it copies a final expression out of a defer.
  let store = KvKadStore.open(SnapshotKv.load(path).tryGet(), limits).tryGet()
  store

proc addTo(
    store: KadStore, key: Key, peerId: PeerId, expiresAt = Later
): LPResult[AddProviderOutcome] =
  store.addProvider(key, storedProvider(peerId, expiresAt), Now, Unlimited)

suite "SnapshotKv - snapshot file":
  test "load gives an empty backend for a missing or an empty file":
    let path = snapshotPath("empty")
    defer:
      removeFile(path)

    for written in [false, true]:
      checkpoint "empty file written: " & $written
      if written:
        writeFile(path, "")
      check len(SnapshotKv.load(path).tryGet().allEntries()) == 0

  test "save then load restores every entry":
    let path = snapshotPath("roundtrip")
    defer:
      removeFile(path)

    let entries = @[
      KvEntry(key: @[], value: @[1'u8]),
      KvEntry(key: @[0'u8, 255], value: newSeq[byte](BigValueLen)),
      KvEntry(key: @[1'u8], value: @[]),
    ]
    let kv = SnapshotKv.new()
    for e in entries:
      check kv.put(e.key, e.value).isOk()

    check kv.save(path).isOk()

    check SnapshotKv.load(path).tryGet().allEntries() == entries

  test "save to a directory gives cannot save the snapshot":
    check SnapshotKv.new().save(getTempDir()).isOfError("cannot save the snapshot")

  test "load of a truncated file or a file with a partial tail gives corrupt snapshot":
    let path = snapshotPath("truncated")
    defer:
      removeFile(path)

    let kv = SnapshotKv.new()
    let key = @[1'u8, 2]
    let value = @[3'u8]
    check:
      kv.put(key, value).isOk()
      kv.save(path).isOk()

    let full = readFile(path)
    check len(full) == 2 * LenPrefixBytes + len(key) + len(value)

    var contents = @[full & "ab"]
    for cut in 1 ..< len(full):
      contents.add(full[0 ..< cut])
    for content in contents:
      checkpoint "file of " & $len(content) & " bytes"
      writeFile(path, content)
      check SnapshotKv.load(path).isOfError("corrupt snapshot")

  test "scan applies prefix, after and limit":
    let kv = SnapshotKv.new()
    for key in [@[0'u8, 9], @[1'u8, 1], @[1'u8, 2], @[1'u8, 3], @[2'u8, 1]]:
      check kv.put(key, @[]).isOk()

    let cases = [
      ScanCase(
        prefix: @[1'u8],
        after: noAfter(),
        limit: Unlimited,
        want: @[@[1'u8, 1], @[1'u8, 2], @[1'u8, 3]],
      ),
      ScanCase(
        prefix: @[1'u8], after: noAfter(), limit: 2, want: @[@[1'u8, 1], @[1'u8, 2]]
      ),
      ScanCase(prefix: @[1'u8], after: noAfter(), limit: 0, want: @[]),
      ScanCase(prefix: @[1'u8], after: noAfter(), limit: -1, want: @[]),
      ScanCase(
        prefix: @[1'u8], after: Opt.some(@[1'u8, 1]), limit: 1, want: @[@[1'u8, 2]]
      ),
      ScanCase(
        prefix: @[1'u8],
        after: Opt.some(@[1'u8, 2, 5]),
        limit: Unlimited,
        want: @[@[1'u8, 3]],
      ),
      ScanCase(
        prefix: @[1'u8],
        after: Opt.some(@[0'u8, 9]),
        limit: Unlimited,
        want: @[@[1'u8, 1], @[1'u8, 2], @[1'u8, 3]],
      ),
      ScanCase(
        prefix: @[1'u8], after: Opt.some(@[2'u8, 1]), limit: Unlimited, want: @[]
      ),
      ScanCase(prefix: @[3'u8], after: noAfter(), limit: Unlimited, want: @[]),
      ScanCase(
        prefix: @[1'u8, 2], after: noAfter(), limit: Unlimited, want: @[@[1'u8, 2]]
      ),
      ScanCase(
        prefix: @[],
        after: noAfter(),
        limit: Unlimited,
        want: @[@[0'u8, 9], @[1'u8, 1], @[1'u8, 2], @[1'u8, 3], @[2'u8, 1]],
      ),
    ]
    for i, c in cases:
      checkpoint "case " & $i
      check kv.scan(c.prefix, c.after, c.limit).tryGet().keysOf() == c.want

suite "KvKadStore - reopen":
  let
    pk1 = providedKey(1)
    pk2 = providedKey(2)
    pk3 = providedKey(3)
    pk4 = providedKey(4)
    providerKey = Key.init([7'u8])
    otherKey = Key.init([8'u8])

  test "a reopened full provided-key store evicts the oldest key":
    let limits = KadStoreLimits(maxProvided: 2)
    let kv = SnapshotKv.new()
    let first = KvKadStore.open(kv, limits).tryGet()
    check:
      first.addProvided(pk1).get()
      first.addProvided(pk2).get()

    let store = kv.restarted(limits)

    check store.addProvided(pk3).get()
    check store.listProvided(Opt.none(ProvidedKey), Unlimited) == @[pk2, pk3].sorted()

    check store.addProvided(pk4).get()
    check store.listProvided(Opt.none(ProvidedKey), Unlimited) == @[pk3, pk4].sorted()

  test "a reopened full value store refuses a new key and accepts a known key":
    let limits = KadStoreLimits(maxValues: 1)
    let kv = SnapshotKv.new()
    check KvKadStore.open(kv, limits).tryGet().putValue(storedValue(1), Now).get()

    let store = kv.restarted(limits)

    check:
      store.putValue(storedValue(2), Now) == LPResult[bool].ok(false)
      store.getValue(recordKey(2), Now).get().isNone()
      store.putValue(storedValue(1, expiresAt = LaterExpiry), Now) ==
        LPResult[bool].ok(true)

  test "a reopened store gives peerFull at the cap per peer":
    let limits = KadStoreLimits(maxProviderRecordsPerPeer: 1)
    let peers = PeerId.random(2)
    let kv = SnapshotKv.new()
    check KvKadStore.open(kv, limits).tryGet().addTo(providerKey, peers[0]) ==
      LPResult[AddProviderOutcome].ok(AddProviderOutcome.added)

    let store = kv.restarted(limits)

    check:
      store.addTo(otherKey, peers[0]) ==
        LPResult[AddProviderOutcome].ok(AddProviderOutcome.peerFull)
      store.addTo(providerKey, peers[0], LaterExpiry) ==
        LPResult[AddProviderOutcome].ok(AddProviderOutcome.refreshed)
      store.addTo(otherKey, peers[1]) ==
        LPResult[AddProviderOutcome].ok(AddProviderOutcome.added)

  test "a reopened store evicts the provider that expires first at the total cap":
    let limits = KadStoreLimits(maxProviders: 1)
    let peers = PeerId.random(2)
    let kv = SnapshotKv.new()
    check KvKadStore.open(kv, limits).tryGet().addTo(providerKey, peers[0]) ==
      LPResult[AddProviderOutcome].ok(AddProviderOutcome.added)

    let store = kv.restarted(limits)

    check:
      store.addTo(providerKey, peers[1], LaterExpiry) ==
        LPResult[AddProviderOutcome].ok(AddProviderOutcome.added)
      store.getProviders(providerKey, Now, Unlimited) ==
        @[storedProvider(peers[1], LaterExpiry)]

  test "a reopened store counts its values, providers and provided keys":
    let limits = KadStoreLimits()
    let kv = SnapshotKv.new()
    let first = KvKadStore.open(kv, limits).tryGet()
    check:
      first.putValue(storedValue(1), Now).get()
      first.putValue(storedValue(2), Now).get()
      first.addTo(providerKey, PeerId.random()).isOk()
      first.addProvided(pk1).get()

    check kv.restarted(limits).stats(Now).get() ==
      KadStoreStats(valueRecords: 2, providerRecords: 1, providedKeys: 1)

  test "open gives an error for a corrupt provider key":
    let cases = [
      CorruptKeyCase(key: @[ProviderPrefix], cause: "corrupt provider key"),
      CorruptKeyCase(key: @[ProviderPrefix, 255'u8], cause: "corrupt provider key"),
      CorruptKeyCase(key: @[ProviderPrefix, 0'u8, 5, 1], cause: "corrupt provider key"),
      CorruptKeyCase(
        key: @[ProviderPrefix, 0'u8, 1, 9, 1],
        cause: "invalid peer id in a provider key",
      ),
    ]
    for c in cases:
      checkpoint "key of " & $len(c.key) & " bytes"
      let kv = SnapshotKv.new()
      check:
        kv.put(c.key, @[]).isOk()
        KvKadStore.open(kv).isOfError(c.cause)

suite "KvKadStore - rejected and corrupt records":
  test "putValue accepts a record time of 65535 bytes and refuses a longer one":
    let cases = [
      TimeLenCase(timeLen: MaxTimeLen, accepted: true),
      TimeLenCase(timeLen: MaxTimeLen + 1, accepted: false),
    ]
    for c in cases:
      checkpoint "time of " & $c.timeLen & " bytes"
      let store = KvKadStore.open(SnapshotKv.new()).tryGet()
      let value = storedValue(1, time = repeat('t', c.timeLen))
      let res = store.putValue(value, Now)
      if c.accepted:
        check:
          res == LPResult[bool].ok(true)
          store.getValue(value.key, Now).get() == value
      else:
        check:
          res.isOfError("record time too long")
          store.getValue(value.key, Now).get().isNone()
          store.stats(Now).get() == KadStoreStats()

  test "a refused putValue keeps the value stored under the key":
    let store = KvKadStore.open(SnapshotKv.new()).tryGet()
    let stored = storedValue(1)
    check store.putValue(stored, Now).get()

    check store
      .putValue(storedValue(1, time = repeat('t', MaxTimeLen + 1)), Now)
      .isOfError("record time too long")

    check:
      store.getValue(stored.key, Now).get() == stored
      store.stats(Now).get() == KadStoreStats(valueRecords: 1)

  test "getProviders gives an error for a corrupt provider record":
    let cases = [
      CorruptCase(data: @[], cause: "corrupt provider record"),
      CorruptCase(data: @[1'u8, 2, 3], cause: "corrupt provider record"),
      CorruptCase(data: newSeq[byte](ExpiryLen - 1), cause: "corrupt provider record"),
      CorruptCase(
        data: newSeq[byte](ExpiryLen) & @[0x0A'u8, 0x05],
        cause: "corrupt provider record",
      ),
    ]
    let key = Key.init([7'u8])
    for c in cases:
      checkpoint "record of " & $len(c.data) & " bytes"
      let kv = SnapshotKv.new()
      let store = KvKadStore.open(kv).tryGet()
      check:
        store.addTo(key, PeerId.random()) ==
          LPResult[AddProviderOutcome].ok(AddProviderOutcome.added)
        kv.put(kv.firstKeyOf(ProviderPrefix), c.data).isOk()
        store.getProviders(key, Now, Unlimited).isOfError(c.cause)

  test "getValue gives an error for a corrupt value record":
    let cases = [
      CorruptCase(data: @[], cause: "corrupt value record"),
      CorruptCase(data: newSeq[byte](ExpiryLen + 1), cause: "corrupt value record"),
      CorruptCase(
        data: newSeq[byte](ExpiryLen) & @[0'u8, 5, 1], cause: "corrupt value record"
      ),
    ]
    for c in cases:
      checkpoint "record of " & $len(c.data) & " bytes"
      let kv = SnapshotKv.new()
      let store = KvKadStore.open(kv).tryGet()
      let value = storedValue(1)
      check:
        store.putValue(value, Now).get()
        kv.put(kv.firstKeyOf(ValuePrefix), c.data).isOk()
        store.getValue(value.key, Now).isOfError(c.cause)
