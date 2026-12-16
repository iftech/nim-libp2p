# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import chronos, chronicles

export chronicles

logScope:
  topics = "libp2p heartbeat"

proc logMissedHeartbeat(heartbeat: string, delay, hinterval: Duration) =
  if delay > hinterval:
    warn "Missed multiple heartbeats", heartbeat, delay, hinterval
  else:
    debug "Missed heartbeat", heartbeat, delay, hinterval

template heartbeat*(
    name: string, interval: Duration, sleepFirst: bool, body: untyped
): untyped =
  if sleepFirst:
    await sleepAsync(interval)

  var nextHeartbeat = Moment.now()
  while true:
    body

    nextHeartbeat += interval
    let now = Moment.now()
    if nextHeartbeat < now:
      let itv = interval
      logMissedHeartbeat(name, now - nextHeartbeat, itv)
      nextHeartbeat = now + itv
    await sleepAsync(nextHeartbeat - now)

template heartbeat*(name: string, interval: Duration, body: untyped): untyped =
  heartbeat(name, interval, sleepFirst = false):
    body
