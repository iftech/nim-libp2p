# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Proof chunking and the Merkle commitment of EIP-8529 (WOOF).
##
## A proof is split into `TotalProofChunks` contiguous slices. SHA-256 hashes of
## the slices are the leaves of a binary Merkle tree, whose root the aggregator
## signs. Each chunk travels with its Merkle branch, so receivers verify it
## against the signed root before they hold the whole proof.

{.push raises: [], gcsafe.}

import nimcrypto/[sha2, hash]
import results

export results

const
  TotalProofChunks* = 64 ## `TOTAL_PROOF_CHUNKS`
  ProofChunkInclusionProofDepth* = 6 ## `PROOF_CHUNK_INCLUSION_PROOF_DEPTH`
  MaxStarkProofSize* = 1 shl 20 ## `MAX_STARK_PROOF_SIZE`, in bytes
  MaxProofChunkSize* = MaxStarkProofSize div TotalProofChunks
    ## `MAX_PROOF_CHUNK_SIZE`, in bytes

static:
  doAssert 1 shl ProofChunkInclusionProofDepth == TotalProofChunks

type
  Root* = array[32, byte]
  InclusionProof* = array[ProofChunkInclusionProofDepth, Root]
    ## Merkle branch of a chunk, from the leaf's sibling up to the root's child.
  ProofChunks* = array[TotalProofChunks, seq[byte]]

  ChunkTree* = object
    ## Every node of the tree. Level 0 holds the leaves, the last level the root.
    levels: array[ProofChunkInclusionProofDepth + 1, seq[Root]]

proc leafHash*(chunk: openArray[byte]): Root =
  sha256.digest(chunk).data

proc hashPair(left, right: Root): Root =
  var ctx: sha256
  ctx.init()
  ctx.update(left)
  ctx.update(right)
  let digest = ctx.finish().data
  ctx.clear()
  digest

func chunkLength*(proofLength: int): int =
  ## Length of every chunk but the last non-empty one, as `compute_proof_chunks`.
  (proofLength + TotalProofChunks - 1) div TotalProofChunks

func chunkBounds*(proofLength, index: int): Slice[int] =
  ## Byte range `start ..< stop` of chunk `index` in a proof of `proofLength`
  ## bytes. Trailing chunks are empty.
  let length = chunkLength(proofLength)
  let start = min(index * length, proofLength)
  let stop = min(start + length, proofLength)
  start ..< stop

proc proofChunks*(proof: openArray[byte]): Result[ProofChunks, string] =
  ## Split a serialized proof as `compute_proof_chunks`. No padding is added.
  if proof.len > MaxStarkProofSize:
    return err("proof exceeds MAX_STARK_PROOF_SIZE")
  var chunks: ProofChunks
  for index in 0 ..< TotalProofChunks:
    let bounds = chunkBounds(proof.len, index)
    chunks[index] = @(proof.toOpenArray(bounds.a, bounds.b))
  ok(chunks)

proc chunkTree*(chunks: ProofChunks): ChunkTree =
  ## Build the Merkle tree whose leaves are the chunk hashes.
  var tree: ChunkTree
  tree.levels[0] = newSeq[Root](TotalProofChunks)
  for index, chunk in chunks:
    tree.levels[0][index] = leafHash(chunk)
  for level in 1 .. ProofChunkInclusionProofDepth:
    let below = tree.levels[level - 1]
    tree.levels[level] = newSeq[Root](below.len div 2)
    for index in 0 ..< tree.levels[level].len:
      tree.levels[level][index] = hashPair(below[2 * index], below[2 * index + 1])
  tree

func root*(tree: ChunkTree): Root =
  tree.levels[ProofChunkInclusionProofDepth][0]

func branch*(tree: ChunkTree, index: int): InclusionProof =
  ## The Merkle branch of chunk `index`; `index` must be a valid chunk index.
  doAssert index >= 0 and index < TotalProofChunks
  var proof: InclusionProof
  var node = index
  for level in 0 ..< ProofChunkInclusionProofDepth:
    proof[level] = tree.levels[level][node xor 1]
    node = node shr 1
  proof

proc proofChunksRoot*(proof: openArray[byte]): Result[Root, string] =
  ## `compute_proof_chunks_root`: what the aggregator commits to in its header.
  ok(chunkTree(?proofChunks(proof)).root())

func isValidMerkleBranch*(
    leaf: Root, branch: InclusionProof, index: int, root: Root
): bool =
  ## `is_valid_merkle_branch` with the depth of a chunk inclusion proof. Only the
  ## low `ProofChunkInclusionProofDepth` bits of `index` are read, so callers
  ## must bound the index first.
  var value = leaf
  for level in 0 ..< ProofChunkInclusionProofDepth:
    if ((index shr level) and 1) == 1:
      value = hashPair(branch[level], value)
    else:
      value = hashPair(value, branch[level])
  value == root

func verifyChunk*(
    chunk: openArray[byte], branch: InclusionProof, index: int, root: Root
): bool =
  ## `verify_proof_chunk_inclusion_proof` for a chunk at a bounded `index`.
  isValidMerkleBranch(leafHash(chunk), branch, index, root)
