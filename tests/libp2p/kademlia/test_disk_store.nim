# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[os, tempfiles]
import ../../../libp2p/protocols/kademlia/disk_store
import ./kad_store_suite

const
  Ttl: UnixTimestamp = 60
  BurstWrites = 20

var
  contractDir {.threadvar.}: string
  contractStores {.threadvar.}: seq[DiskKadStore]

contractDir = createTempDir("disk_store_contract", "")

proc newDiskKadStore(limits: KadStoreLimits): KadStore =
  let store = DiskKadStore.open(contractDir / $len(contractStores), limits).tryGet()
  contractStores.add(store)
  store

kadStoreTestSuite("DiskKadStore", newDiskKadStore)

suite "DiskKadStore contract stores":
  asyncTest "every store of the contract suite closes without a write failure":
    for store in contractStores:
      check (await store.close()) == LPResult[void].ok()
    removeDir(contractDir)

suite "DiskKadStore persistence":
  var dir: string
  var now: UnixTimestamp

  setup:
    dir = createTempDir("disk_store", "")
    now = UnixTimestamp.now()

  teardown:
    removeDir(dir)

  asyncTest "a reopen restores values, providers and the provided order":
    let
      path = dir / "store"
      limits = KadStoreLimits(maxProvided: Opt.some(2))
      value = storedValue(1, now + Ttl)
      key = Key.init([7'u8])
      provider = storedProvider(PeerId.random(), now + Ttl)
    var store = DiskKadStore.open(path, limits, now).tryGet()
    check:
      store.putValue(value, now) == true
      store.addProvider(key, provider, now, high(int)) == AddProviderOutcome.added
      store.addProvided(providedKey(1)) == true
      store.addProvided(providedKey(2)) == true
      store.addProvided(providedKey(1)) == true
      (await store.close()) == LPResult[void].ok()

    store = DiskKadStore.open(path, limits, now).tryGet()
    check:
      store.getValue(value.key, now) == Opt.some(value)
      store.getProviders(key, now, high(int)) == @[provider]
      # pk2 is the least recently provided key, so pk3 evicts it.
      store.addProvided(providedKey(3)) == true
      store.hasProvided(providedKey(2)) == false
      store.hasProvided(providedKey(1)) == true
      (await store.close()) == LPResult[void].ok()

  asyncTest "deletes survive a reopen":
    let
      path = dir / "store"
      key = Key.init([7'u8])
      removed = PeerId.random()
      kept = storedProvider(PeerId.random(), now + Ttl)
    var store = DiskKadStore.open(path, KadStoreLimits(), now).tryGet()
    check:
      store.putValue(storedValue(1, now + Ttl), now) == true
      store.putValue(storedValue(2, now + Ttl), now) == true
      store.delValue(recordKey(1)).isOk()
      store.addProvider(key, storedProvider(removed, now + Ttl), now, high(int)) ==
        AddProviderOutcome.added
      store.addProvider(key, kept, now, high(int)) == AddProviderOutcome.added
      store.removeProvider(key, removed).isOk()
      store.addProvided(providedKey(1)) == true
      store.addProvided(providedKey(2)) == true
      store.delProvided(providedKey(2)).isOk()
      (await store.close()) == LPResult[void].ok()

    store = DiskKadStore.open(path, KadStoreLimits(), now).tryGet()
    check:
      store.getValue(recordKey(1), now) == Opt.none(StoredValue)
      store.getValue(recordKey(2), now).get().isSome()
      store.getProviders(key, now, high(int)) == @[kept]
      store.hasProvided(providedKey(1)) == true
      store.hasProvided(providedKey(2)) == false
      (await store.close()) == LPResult[void].ok()

  asyncTest "a store emptied by a delete closes ok and reopens empty":
    let path = dir / "store"
    var store = DiskKadStore.open(path, KadStoreLimits(), now).tryGet()
    check:
      store.putValue(storedValue(1, now + Ttl), now) == true
      (await store.close()) == LPResult[void].ok()

    store = DiskKadStore.open(path, KadStoreLimits(), now).tryGet()
    check:
      store.delValue(recordKey(1)).isOk()
      (await store.close()) == LPResult[void].ok()

    store = DiskKadStore.open(path, KadStoreLimits(), now).tryGet()
    check:
      store.getValue(recordKey(1), now) == Opt.none(StoredValue)
      (await store.close()) == LPResult[void].ok()

  asyncTest "the last value of a burst of writes survives a reopen":
    let path = dir / "store"
    var store = DiskKadStore.open(path, KadStoreLimits(), now).tryGet()
    for i in 1 .. BurstWrites:
      check store.putValue(storedValue(1, now + Ttl + i), now) == true
    check (await store.close()) == LPResult[void].ok()

    store = DiskKadStore.open(path, KadStoreLimits(), now).tryGet()
    check:
      store.getValue(recordKey(1), now) ==
        Opt.some(storedValue(1, now + Ttl + BurstWrites))
      (await store.close()) == LPResult[void].ok()

  test "open of a corrupt file is err":
    let path = dir / "store"
    writeFile(path, "\xFF\xFF")

    check DiskKadStore.open(path).isOfError(DiskKadStoreCorrupt)

  asyncTest "a write after close is err and a second close is ok":
    let store = DiskKadStore.open(dir / "store", KadStoreLimits(), now).tryGet()
    check (await store.close()) == LPResult[void].ok()

    check:
      store.putValue(storedValue(1, now + Ttl), now).isOfError(DiskKadStoreClosed)
      store.addProvided(providedKey(1)).isOfError(DiskKadStoreClosed)
      (await store.close()) == LPResult[void].ok()

  test "open of a snapshot entry without a key is err":
    let path = dir / "store"
    # One empty values entry.
    writeFile(path, "\x0A\x00")

    check DiskKadStore.open(path).isOfError(DiskKadStoreCorrupt)

  asyncTest "close after a write into a removed directory is err":
    let
      subDir = dir / "sub"
      store = DiskKadStore.open(subDir / "store", KadStoreLimits(), now).tryGet()
    check store.putValue(storedValue(1, now + Ttl), now) == true

    check (await store.close()).isOfError(DiskKadStoreWriteFailed)

  asyncTest "a reopen at a later now drops expired values and providers":
    let
      path = dir / "store"
      key = Key.init([7'u8])
      later = now + Ttl + 1
    var store = DiskKadStore.open(path, KadStoreLimits(), now).tryGet()
    check:
      store.putValue(storedValue(1, now + Ttl), now) == true
      store.addProvider(key, storedProvider(PeerId.random(), now + Ttl), now, high(int)) ==
        AddProviderOutcome.added
      (await store.close()) == LPResult[void].ok()

    store = DiskKadStore.open(path, KadStoreLimits(), later).tryGet()
    check:
      store.getValue(recordKey(1), later) == Opt.none(StoredValue)
      store.getProviders(key, later, high(int)) == newSeq[StoredProvider]()
      (await store.close()) == LPResult[void].ok()
