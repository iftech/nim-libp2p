# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/net
import chronos, chronicles, results
import ../../utils/future
import ../../[peerid, switch, multiaddress, extended_peer_record]
import ../../utils/moment
import ../kademlia
import ../kademlia/types
import
  ./[types, service_discovery_metrics, registrar, dial_backoff, routing_table_manager]

logScope:
  topics = "libp2p service-discovery"

proc observedIps*(stream: Stream): seq[IpAddress] {.raises: [].} =
  ## Remote endpoint IP(s) from the transport connection, if known.
  var ips: seq[IpAddress]
  stream.observedAddr.ifValue(ma):
    ma.getIp().ifValue(ip):
      ips.add(ip)
  ips

func isRemoteReset(e: ref CatchableError): bool =
  ## A reset during the negotiate arrives as the parent of `DialFailedError`.
  e of LPStreamResetError or (not e.parent.isNil() and e.parent of LPStreamResetError)

proc evictOnReset(disco: ServiceDiscovery, peerId: PeerId, e: ref CatchableError) =
  ## A peer that resets a fresh stream mounts the codec but does not serve it.
  if not e.isRemoteReset():
    return

  let tables = disco.removePeer(peerId, reason = "reset")
  if tables > 0:
    trace "Evicted peer that reset a discovery request", peerId, tables, err = e.msg

proc retireStream(stream: Stream) {.async: (raises: []), gcsafe.} =
  ## Mplex frees a half-closed channel only after it reads the remote's EOF.
  let finished = await noCancel stream.closeWithEOF().withTimeout(StreamRetireTimeout)
  if not finished or not stream.atEof():
    await stream.reset()

proc send*(
    disco: ServiceDiscovery, peerId: PeerId, msg: Message
): Future[LPResult[Message]] {.async: (raises: [CancelledError]), gcsafe.} =
  let addrs = disco.switch.peerStore[AddressBook][peerId]
  if addrs.len == 0:
    return err($peerId, "no address found for peer")

  if disco.dialBackedOff(peerId, addrs):
    return err(makeDialBackoffError(peerId))

  let stream =
    try:
      await disco.switch.dial(peerId, addrs, disco.codec)
    except DialFailedError as e:
      disco.recordDialFailure(peerId, addrs)
      disco.evictOnReset(peerId, e)
      return err(e, "dialing peer failed")

  var replyRead = false
  defer:
    # Closing only half-closes the channel: an abandoned RPC leaves its unread
    # reply in the read buffer, which blocks the muxer for every other channel
    # on that connection. Only a reset drops it.
    if replyRead:
      disco.cleanups.trackFut(retireStream(stream))
    else:
      await noCancel stream.reset()

  let encodedMsg = msg.encode()

  cd_messages_sent.inc(labelValues = [$msg.msgType])
  cd_message_bytes_sent.inc(encodedMsg.len.float64, labelValues = [$msg.msgType])

  let started = Moment.now()
  try:
    await stream.writeLp(encodedMsg)
  except LPStreamError as e:
    disco.recordDialFailure(peerId, addrs)
    disco.evictOnReset(peerId, e)
    return err(e, "connection writing failed")
  let replyBuf =
    try:
      await stream.readLp(ServiceDiscoveryMaxMsgSize)
    except MaxSizeError as e:
      return err(e, "reply exceeds the read limit")
    except LPStreamError as e:
      disco.recordDialFailure(peerId, addrs)
      disco.evictOnReset(peerId, e)
      return err(e, "connection reading failed")
  cd_message_duration_ms.observe(
    Moment.since(started).toMilliseconds(), labelValues = [$msg.msgType]
  )
  replyRead = true

  cd_messages_received.inc(labelValues = [$msg.msgType])
  cd_message_bytes_received.inc(replyBuf.len.float64, labelValues = [$msg.msgType])

  let reply = Message.decode(replyBuf).valueOr:
    disco.recordDialFailure(peerId, addrs)
    return err(error, "failed to decode message response")

  disco.clearDialFailures(peerId)
  return ok(reply)

proc encodeWithinReadLimit*(msg: var Message): seq[byte] {.raises: [].} =
  var bytes = msg.encode()
  while bytes.len > ServiceDiscoveryMaxMsgSize:
    if msg.closerPeers.len > 0:
      msg.closerPeers.setLen(msg.closerPeers.len - 1)
    elif msg.getAds.isSome() and msg.getAds.get().advertisements.len > 0:
      msg.getAds.get().advertisements.setLen(msg.getAds.get().advertisements.len - 1)
    else:
      break

    bytes = msg.encode()

  return bytes

proc handleMessage*(
    disco: ServiceDiscovery, stream: Stream, msg: Message
) {.async: (raises: [CancelledError]).} =
  cd_messages_received.inc(labelValues = [$msg.msgType])

  let peerId = stream.peerId

  var response =
    if msg.msgType.get() == MessageType.register:
      # Prefer the wire address of this stream for IP-tree scoring.
      disco.registration(peerId, msg, stream.observedIps())
    else:
      disco.getAdvertisements(peerId, msg)

  let bytes = response.encodeWithinReadLimit()

  cd_messages_sent.inc(labelValues = [$msg.msgType])
  cd_message_bytes_sent.inc(bytes.len.float64, labelValues = [$msg.msgType])

  let writeRes = catch:
    await stream.writeLp(bytes)
  if writeRes.isErr:
    trace "Failed to send message response", err = writeRes.error.msg
