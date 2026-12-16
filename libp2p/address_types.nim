# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import chronos
import ./multiaddress

export Future, MultiAddress

type
  AddressResolution* = object
    revision*: uint64 ## Input revision captured when resolve was called.
    addrs*: seq[MultiAddress] ## Publishable only when stale is false.
    stale*: bool ## Inputs or lifecycle changed before resolution finished.

  AddressMapper* = proc(listenAddrs: seq[MultiAddress]): Future[seq[MultiAddress]] {.
    gcsafe, async: (raises: [CancelledError])
  .}
