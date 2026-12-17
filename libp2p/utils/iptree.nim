# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/net

type
  IpTreeNode* = ref object
    counter*: int
    left*, right*: IpTreeNode

  IpTree* = ref object
    root: IpTreeNode ## IPv4 tree root: a 32-level binary tree.
    root6: IpTreeNode ## IPv6 tree root: a 64-level binary tree keyed by /64 prefix.

proc new*(T: typedesc[IpTree]): T =
  T(root: IpTreeNode(counter: 0), root6: IpTreeNode(counter: 0))

proc ipBytes(ip: IpAddress): seq[uint8] {.raises: [].} =
  case ip.family
  of IpAddressFamily.IPv4:
    @(ip.address_v4)
  of IpAddressFamily.IPv6:
    @(ip.address_v6[0 .. 7])

func canonicalIp*(ip: IpAddress): IpAddress {.raises: [].} =
  ## Maps an IPv4-mapped IPv6 address to IPv4 and masks IPv6 to its /64 prefix.
  if ip.family != IpAddressFamily.IPv6:
    return ip
  var isMapped = true
  for i in 0 .. 9:
    if ip.address_v6[i] != 0'u8:
      isMapped = false
      break
  if isMapped and ip.address_v6[10] == 0xff'u8 and ip.address_v6[11] == 0xff'u8:
    return IpAddress(
      family: IpAddressFamily.IPv4,
      address_v4:
        [ip.address_v6[12], ip.address_v6[13], ip.address_v6[14], ip.address_v6[15]],
    )
  var masked = ip.address_v6
  for i in 8 .. 15:
    masked[i] = 0'u8
  IpAddress(family: IpAddressFamily.IPv6, address_v6: masked)

proc treeRoot(ipTree: IpTree, ip: IpAddress): IpTreeNode =
  case ip.family
  of IpAddressFamily.IPv4: ipTree.root
  of IpAddressFamily.IPv6: ipTree.root6

proc step(v: IpTreeNode, goRight: bool, create: bool): IpTreeNode =
  ## Returns the child of `v` in the direction given by `goRight`. With
  ## `create`, a missing child is allocated and linked in, so the result is
  ## never nil; otherwise a missing child yields nil.
  var nxt = if goRight: v.right else: v.left
  if nxt.isNil and create:
    nxt = IpTreeNode(counter: 0)
    if goRight:
      v.right = nxt
    else:
      v.left = nxt
  nxt

proc insertIp*(ipTree: IpTree, ip: IpAddress) {.raises: [].} =
  ## Inserts an IP address into the IP tree, following its binary
  ## representation and incrementing counters at each visited node.
  ## IPv4 addresses walk the 32-level tree,
  ## IPv6 addresses walk the 64-level tree keyed by their /64 prefix.
  var v = ipTree.treeRoot(ip)
  v.counter += 1

  let bytes = ip.ipBytes()

  for b in bytes:
    for bit in countdown(7, 0):
      let goRight = (b and (1'u8 shl bit)) != 0
      v = step(v, goRight, create = true)
      v.counter += 1

proc insertIps*(ipTree: IpTree, ips: seq[IpAddress]) {.raises: [].} =
  for ip in ips:
    ipTree.insertIp(ip)

proc removeIp*(ipTree: IpTree, ip: IpAddress) {.raises: [].} =
  ## Removes an IP address from the IP tree by decrementing counters along
  ## its binary-representation path, from the root through the leaf.
  ## Counters never go below zero. Any trailing run of nodes left at counter
  ## 0 with no children is unlinked, so a fully-removed address doesn't leave
  ## dead nodes behind.
  let root = ipTree.treeRoot(ip)
  if root.counter == 0:
    return

  let bytes = ip.ipBytes()

  # path[0] is the root; path[i] for i > 0 is the node reached after the
  # i-th bit. Sized for the deepest case (IPv6: root + 64 levels).
  var path: array[65, IpTreeNode]
  path[0] = root
  var pathLen = 1

  var v = root
  for b in bytes:
    for bit in countdown(7, 0):
      let goRight = (b and (1'u8 shl bit)) != 0
      v = step(v, goRight, create = false)
      if v.isNil or v.counter == 0:
        return

      path[pathLen] = v
      inc pathLen

  # Every node visited above has counter > 0 (checked as it was added to
  # path), so this can't underflow.
  for j in 0 ..< pathLen:
    dec path[j].counter

  # Prune the trailing run of now-empty leaves: walk from the leaf back
  # toward the root, unlinking any node left with counter == 0 and no
  # children, stopping at the first node that still has either.
  for i in countdown(pathLen - 1, 1):
    let n = path[i]
    if n.counter > 0 or not n.left.isNil or not n.right.isNil:
      break
    let parent = path[i - 1]
    if parent.left == n:
      parent.left = nil
    else:
      parent.right = nil

proc removeIps*(ipTree: IpTree, ips: seq[IpAddress]) {.raises: [].} =
  for ip in ips:
    ipTree.removeIp(ip)

proc ipsLen*(ipTree: IpTree): int {.raises: [].} =
  ## Total IP multi-set size (IPv4 + IPv6 root counters).
  ipTree.root.counter + ipTree.root6.counter

proc countIp*(ipTree: IpTree, ip: IpAddress): int {.raises: [].} =
  ## Number of cached entries at the leaf for `ip`'s path; 0 if the path is missing.
  var v = ipTree.treeRoot(ip)
  let bytes = ip.ipBytes()

  for b in bytes:
    for bit in countdown(7, 0):
      let goRight = (b and (1'u8 shl bit)) != 0
      v = step(v, goRight, create = false)
      if v.isNil:
        return 0

  v.counter

proc ipScore*(ipTree: IpTree, ip: IpAddress): float64 {.raises: [].} =
  ## Returns an IP similarity score in [0.0, 1.0] for the given IP address.
  ## Supports both IPv4 (32-level tree) and IPv6 (64-level tree keyed by /64).
  ##
  ## The score counts how many of the prefix nodes along the IP's path have
  ## a counter, minus the IP's own entries, exceeding the expected threshold
  ## ((root.counter - own) / 2^(depth+1)), where depth+1 is the tree level of
  ## the child node being evaluated.
  ## A high score means many existing IPs share the same subnet — a signal of
  ## Sybil-style clustering.
  let root = ipTree.treeRoot(ip)
  let own = ipTree.countIp(ip)
  let total = root.counter - own
  if total == 0:
    return 0.0

  var v = root
  var score = 0
  let bytes = ip.ipBytes()
  let nBits = bytes.len * 8

  var threshold = float64(total) * 0.5
  for b in bytes:
    for bit in countdown(7, 0):
      let goRight = (b and (1'u8 shl bit)) != 0
      v = step(v, goRight, create = false)

      if v.isNil or v.counter - own == 0:
        return (float64(score) / float64(nBits))

      if float64(v.counter - own) > threshold:
        score += 1

      threshold *= 0.5

  (float64(score) / float64(nBits))

proc ipsMaxScore*(ipTree: IpTree, ips: seq[IpAddress]): float64 {.raises: [].} =
  ## Max IP similarity score across the given addresses.
  if ips.len < 1:
    return 1.0

  var maxScore = 0.0
  for ip in ips:
    let score = ipTree.ipScore(ip)
    if score > maxScore:
      maxScore = score

  return maxScore
