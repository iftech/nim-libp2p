# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import tables
import ../../../[peerid]
import ../rpc/messages
import ./[extensions_types]

export PeerExtensions, PeerId, RPCMsg

type
  PingPongExtensionConfig* = object
    sendPong*: proc(peerID: PeerId, pong: seq[byte]) {.gcsafe, raises: [].}
    peerBudgetBytes*: int = 6400 # bytes per heartbeat per peer

  PingPongExtension* = ref object of Extension
    config: PingPongExtensionConfig
    usedBudget: Table[PeerId, int]

proc doAssert(config: PingPongExtensionConfig) =
  doAssert(config.sendPong != nil, "PingPongExtensionConfig.sendPong must be set")
  doAssert(
    config.peerBudgetBytes > 0,
    "PingPongExtensionConfig.peerBudgetBytes must be positive (> 0)",
  )

proc new*(
    T: typedesc[PingPongExtension], config: PingPongExtensionConfig
): PingPongExtension =
  config.doAssert()
  PingPongExtension(config: config)

method isSupported*(
    ext: PingPongExtension, pe: PeerExtensions
): bool {.gcsafe, raises: [].} =
  return pe.pingpongExtension

method onHeartbeat*(ext: PingPongExtension) {.gcsafe, raises: [].} =
  ext.usedBudget.clear()

method onNegotiated*(ext: PingPongExtension, peerId: PeerId) {.gcsafe, raises: [].} =
  discard # NOOP

method onRemovePeer*(ext: PingPongExtension, peerId: PeerId) {.gcsafe, raises: [].} =
  discard # NOOP

method onHandleRPC*(
    ext: PingPongExtension, peerId: PeerId, rpc: RPCMsg
) {.gcsafe, raises: [].} =
  rpc.pingpongExtension.ifValue(ppe):
    if ppe.ping.isNone:
      return
    let ping = ppe.ping.get(@[])
    if ext.usedBudget.getOrDefault(peerId) + ping.len <= ext.config.peerBudgetBytes:
      ext.usedBudget[peerId] = ext.usedBudget.getOrDefault(peerId) + ping.len
      ext.config.sendPong(peerId, ping)
