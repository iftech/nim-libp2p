# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## SSZ containers that EIP-8529 (WOOF) carries in Waggle messages.
##
## `AggregateID` fills the Waggle `objectID`, `ProofChunkMetadata` the
## `piecesMetadata`, and one compressed `AggregatePiece` the `pieces`. The
## `SignedAggregateHeader` inside a piece stays opaque: the consensus
## application decodes and verifies it.

{.push raises: [], gcsafe.}

import std/[bitops, hashes]
import results, stew/endians2
import ./merkle

export results, merkle

const
  MaxSignedAggregateHeaderSize* = 6683 ## `MAX_SIGNED_AGGREGATE_HEADER_SIZE`
  AggregateIdSize* = 48
  ProofChunkMetadataSize* = 16
  ProofChunkFixedSize = 1 + 4 + 32 * ProofChunkInclusionProofDepth # 197
  ProofChunkMaxSize* = ProofChunkFixedSize + MaxProofChunkSize
  MaxPieceLength* = 4 + 4 + 4 + MaxSignedAggregateHeaderSize + ProofChunkMaxSize
    ## Length of the largest valid `AggregatePiece`: two container offsets, the
    ## offset of the one header in its list, the header and a full chunk.

static:
  doAssert MaxPieceLength == 23276

func maxCompressedLen*(length: int): int =
  ## Worst-case Snappy block compression output, as gossipsub bounds it.
  32 + length + length div 6

const MaxWoofMessageSize* = maxCompressedLen(MaxPieceLength) + 1024
  ## Bound on an encoded Waggle message of the topic, including framing.

type
  Slot* = uint64
  ValidatorIndex* = uint64

  ChunkSet* = distinct uint64 ## `Bitvector[TOTAL_PROOF_CHUNKS]`, bit `i` for chunk `i`

  AggregateId* = object
    slot*: Slot
    aggregatorIndex*: ValidatorIndex
    headerRoot*: Root

  ProofChunkMetadata* = object
    have*: ChunkSet ## chunks the sender holds and validated
    request*: ChunkSet ## chunks the sender asks the receiver for

  ProofChunk* = object
    index*: uint8
    chunk*: seq[byte]
    inclusionProof*: InclusionProof

  AggregatePiece* = object
    signedHeader*: Opt[seq[byte]] ## SSZ `SignedAggregateHeader`, when sent along
    chunk*: ProofChunk

const
  EmptyChunks* = ChunkSet(0)
  AllChunks* = ChunkSet(high(uint64))

static:
  doAssert TotalProofChunks == 64, "ChunkSet is a 64-bit set"

# ChunkSet

func `==`*(a, b: ChunkSet): bool {.borrow.}

func contains*(s: ChunkSet, index: int): bool =
  index >= 0 and index < TotalProofChunks and ((uint64(s) shr index) and 1) == 1

func incl*(s: var ChunkSet, index: int) =
  doAssert index >= 0 and index < TotalProofChunks
  s = ChunkSet(uint64(s) or (1'u64 shl index))

func excl*(s: var ChunkSet, index: int) =
  doAssert index >= 0 and index < TotalProofChunks
  s = ChunkSet(uint64(s) and not (1'u64 shl index))

func `+`*(a, b: ChunkSet): ChunkSet =
  ChunkSet(uint64(a) or uint64(b))

func `*`*(a, b: ChunkSet): ChunkSet =
  ChunkSet(uint64(a) and uint64(b))

func `-`*(a, b: ChunkSet): ChunkSet =
  ChunkSet(uint64(a) and not uint64(b))

func `<=`*(a, b: ChunkSet): bool =
  ## Whether `a` is a subset of `b`.
  (uint64(a) and not uint64(b)) == 0

func isEmpty*(s: ChunkSet): bool =
  uint64(s) == 0

func card*(s: ChunkSet): int =
  countSetBits(uint64(s))

iterator items*(s: ChunkSet): int =
  var bits = uint64(s)
  while bits != 0:
    let index = countTrailingZeroBits(bits)
    yield index
    bits = bits and not (1'u64 shl index)

func chunkSet*(indices: openArray[int]): ChunkSet =
  var chunks: ChunkSet
  for index in indices:
    chunks.incl(index)
  chunks

func `$`*(s: ChunkSet): string =
  var text = "{"
  var first = true
  for index in s:
    if not first:
      text.add(", ")
    first = false
    text.addInt(index)
  text.add("}")
  text

# AggregateId

func hash*(id: AggregateId): Hash =
  var h: Hash = 0
  h = h !& hash(id.slot)
  h = h !& hash(id.aggregatorIndex)
  h = h !& hash(id.headerRoot)
  !$h

func encode*(id: AggregateId): seq[byte] =
  var data = newSeqOfCap[byte](AggregateIdSize)
  data.add(id.slot.toBytesLE())
  data.add(id.aggregatorIndex.toBytesLE())
  data.add(id.headerRoot)
  data

func decode*(T: type AggregateId, data: openArray[byte]): Result[AggregateId, string] =
  if data.len != AggregateIdSize:
    return err("AggregateID must be 48 bytes")
  var id = AggregateId(
    slot: uint64.fromBytesLE(data.toOpenArray(0, 7)),
    aggregatorIndex: uint64.fromBytesLE(data.toOpenArray(8, 15)),
  )
  copyMem(addr id.headerRoot[0], unsafeAddr data[16], 32)
  ok(id)

# ProofChunkMetadata

func encode*(metadata: ProofChunkMetadata): seq[byte] =
  var data = newSeqOfCap[byte](ProofChunkMetadataSize)
  data.add(uint64(metadata.have).toBytesLE())
  data.add(uint64(metadata.request).toBytesLE())
  data

func decode*(
    T: type ProofChunkMetadata, data: openArray[byte]
): Result[ProofChunkMetadata, string] =
  if data.len != ProofChunkMetadataSize:
    return err("ProofChunkMetadata must be 16 bytes")
  ok(
    ProofChunkMetadata(
      have: ChunkSet(uint64.fromBytesLE(data.toOpenArray(0, 7))),
      request: ChunkSet(uint64.fromBytesLE(data.toOpenArray(8, 15))),
    )
  )

# ProofChunk

func encode*(chunk: ProofChunk): seq[byte] =
  var data = newSeqOfCap[byte](ProofChunkFixedSize + chunk.chunk.len)
  data.add(chunk.index)
  data.add(uint32(ProofChunkFixedSize).toBytesLE())
  for node in chunk.inclusionProof:
    data.add(node)
  data.add(chunk.chunk)
  data

func decode*(T: type ProofChunk, data: openArray[byte]): Result[ProofChunk, string] =
  if data.len < ProofChunkFixedSize:
    return err("ProofChunk is truncated")
  if uint32.fromBytesLE(data.toOpenArray(1, 4)) != uint32(ProofChunkFixedSize):
    return err("ProofChunk has an invalid chunk offset")
  if data.len - ProofChunkFixedSize > MaxProofChunkSize:
    return err("chunk exceeds MAX_PROOF_CHUNK_SIZE")
  var chunk = ProofChunk(index: data[0])
  for level in 0 ..< ProofChunkInclusionProofDepth:
    copyMem(addr chunk.inclusionProof[level][0], unsafeAddr data[5 + 32 * level], 32)
  chunk.chunk = @(data.toOpenArray(ProofChunkFixedSize, data.high))
  ok(chunk)

# AggregatePiece

func encode*(piece: AggregatePiece): seq[byte] =
  const fixed = 8
  let headerList =
    if piece.signedHeader.isSome:
      @(4'u32.toBytesLE()) & piece.signedHeader.get()
    else:
      newSeq[byte]()
  var data = newSeqOfCap[byte](
    fixed + headerList.len + ProofChunkFixedSize + piece.chunk.chunk.len
  )
  data.add(uint32(fixed).toBytesLE())
  data.add(uint32(fixed + headerList.len).toBytesLE())
  data.add(headerList)
  data.add(piece.chunk.encode())
  data

func decode*(
    T: type AggregatePiece, data: openArray[byte]
): Result[AggregatePiece, string] =
  const fixed = 8
  if data.len > MaxPieceLength:
    return err("AggregatePiece exceeds its maximum length")
  if data.len < fixed:
    return err("AggregatePiece is truncated")
  if uint32.fromBytesLE(data.toOpenArray(0, 3)) != uint32(fixed):
    return err("AggregatePiece has an invalid header offset")
  let chunkOffset = int(uint32.fromBytesLE(data.toOpenArray(4, 7)))
  if chunkOffset < fixed or chunkOffset > data.len:
    return err("AggregatePiece has an invalid chunk offset")
  var piece: AggregatePiece
  let headerListLen = chunkOffset - fixed
  if headerListLen > 0:
    if headerListLen < 4:
      return err("signed_header list is truncated")
    if uint32.fromBytesLE(data.toOpenArray(fixed, fixed + 3)) != 4'u32:
      return err("signed_header list has an invalid element offset")
    let headerLen = headerListLen - 4
    if headerLen == 0 or headerLen > MaxSignedAggregateHeaderSize:
      return err("signed_header has an invalid length")
    piece.signedHeader = Opt.some(@(data.toOpenArray(fixed + 4, chunkOffset - 1)))
  piece.chunk = ?ProofChunk.decode(data.toOpenArray(chunkOffset, data.high))
  ok(piece)

func encodedSize*(piece: AggregatePiece): int =
  8 + (if piece.signedHeader.isSome: 4 + piece.signedHeader.get().len
  else: 0) + ProofChunkFixedSize + piece.chunk.chunk.len
