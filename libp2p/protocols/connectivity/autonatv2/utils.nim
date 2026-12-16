# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import results
import chronos
import
  ../../protocol,
  ../../../switch,
  ../../../multiaddress,
  ../../../multicodec,
  ../../../peerid,
  ./types

export
  AutonatV2Response, DialResponse, MultiAddress, NetworkReachability, PeerId, Switch

proc hasEnoughIncomingSlots*(switch: Switch): bool =
  # a margin, because a peer can connect to us while we wait for the dial back
  switch.connManager.availableSlots(In) >= 2

proc hasIncomingConn*(switch: Switch, peerId: PeerId): bool =
  not switch.connManager.selectMuxer(peerId, In).isNil()

proc asNetworkReachability*(self: DialResponse): NetworkReachability =
  if self.status in [EInternalError, ERequestRejected, EDialRefused]:
    return Unknown

  # if got here it means a dial was attempted
  let dialStatus = self.dialStatus.valueOr:
    return Unknown
  if dialStatus == Unused:
    return Unknown
  if dialStatus == EDialError:
    return NotReachable
  if dialStatus == EDialBackError:
    return NotReachable
  return Reachable

proc asAutonatV2Response*(
    self: DialResponse, testAddrs: seq[MultiAddress]
): AutonatV2Response =
  var response =
    AutonatV2Response(reachability: self.asNetworkReachability(), dialResp: self)
  self.addrIdx.ifValue(addrIdx):
    if addrIdx.uint64 < testAddrs.len.uint64:
      response.addrs = Opt.some(testAddrs[addrIdx.int])
  return response
