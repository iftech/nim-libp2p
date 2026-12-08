# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[importutils, os, osproc, sets, tables]
import ../tools/unittest

include ../../libp2p/peerid

privateAccess(Table)
privateAccess(HashSet)

const secp256k1Prefix = [0x00'u8, 0x25, 0x08, 0x02, 0x12, 0x21, 0x02]
  # identity multihash of a protobuf secp256k1 public key, compressed point

func secp256k1Shaped(i: uint64): seq[byte] =
  ## 39 bytes shaped like a secp256k1 PeerId; `i` sits in bytes 7 ..< 15
  var data = @secp256k1Prefix
  data.setLen(39)
  for j in 0 ..< 8:
    data[7 + j] = byte((i shr (8 * j)) and 0xFF)
  for j in 15 ..< 39:
    data[j] = byte(0xA5 xor j)
  data

proc groundPeerIds(n: int): seq[PeerId] =
  ## PeerIds whose unkeyed std hash `hash(pid.data)` puts them into one
  ## 1024-bucket window of every table with 2^11 .. 2^20 buckets, as a remote
  ## peer can grind its keys offline: bits 10 ..< 20 of that hash are zero
  var
    ids: seq[PeerId]
    i = 0'u64
  while ids.len < n:
    let data = secp256k1Shaped(i)
    inc i
    if ((hash(data) shr 10) and 0x3FF) == 0:
      ids.add PeerId(data: data)
  ids

func probeDistances(data: auto): tuple[longest, total: int] =
  ## Distance of every stored entry from its home bucket `hcode and mask`
  let mask = data.high
  var longest, total = 0
  for i, entry in data:
    if entry.hcode != 0:
      let distance = (i - (entry.hcode and mask)) and mask
      longest = max(longest, distance)
      total += distance
  (longest, total)

const hashProbeArg = "libp2p-peer-id-hash-probe"

# The marker also filters out unrelated tests in the aggregate test runner.
if paramCount() == 1 and paramStr(1) == hashProbeArg:
  for i in 0 ..< 4:
    let id = PeerId(data: secp256k1Shaped(uint64(i)))
    doAssert hash(id) == hash(id)
    echo "peer-id-hash:", hash(id) #nolint
  quit(QuitSuccess)

suite "PeerId hash":
  test "Missing secure randomness fails closed":
    expect AssertionDefect:
      discard initPeerIdHashKey(nil)

  test "Hash keys differ across fresh processes":
    var outputs: seq[string]
    for i in 0 ..< 2:
      let child = execCmdEx(quoteShell(getAppFilename()) & " " & hashProbeArg)
      check child.exitCode == 0
      var hashes: seq[string]
      for line in child.output.splitLines():
        if line.startsWith("peer-id-hash:"):
          hashes.add(line)
      require hashes.len == 4
      outputs.add(hashes.join("\n"))
    check outputs[0] != outputs[1]

  test "Every byte of the PeerId affects the hash":
    let
      a = PeerId(data: secp256k1Shaped(1))
      sameAsA = PeerId(data: secp256k1Shaped(1))
    check hash(a) == hash(sameAsA)
    var unchanged = 0
    for i in 0 ..< a.data.len:
      var b = a
      b.data[i] = b.data[i] xor 0x01
      if hash(b) == hash(a):
        inc unchanged
    check unchanged == 0
    var longer = a
    longer.data.add 0
    check:
      hash(longer) != hash(a)
      hash(PeerId()) == hash(PeerId())

  test "PeerIds ground against an unkeyed hash do not cluster in tables":
    const n = 4096
    let ids = groundPeerIds(n)
    var
      t: Table[PeerId, int]
      s: HashSet[PeerId]
    for i, id in ids:
      t[id] = i
      s.incl id
    var found = 0
    for i, id in ids:
      if t.getOrDefault(id, -1) == i and id in s:
        inc found
    let
      tableProbes = probeDistances(t.data)
      setProbes = probeDistances(s.data)
    checkpoint "Table " & $tableProbes & ", HashSet " & $setProbes
    check:
      found == n
      # n ids in one 1024-bucket window make one cluster: the longest
      # distance is about n - 1024 and the total about n * n / 2. A uniform
      # hash at this load gives a total of about n / 2 and a longest
      # distance of a few dozen
      tableProbes.longest < 256
      tableProbes.total < 8 * n
      setProbes.longest < 256
      setProbes.total < 8 * n
