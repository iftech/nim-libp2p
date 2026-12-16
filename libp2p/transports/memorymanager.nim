# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import locks
import tables
import pkg/chronos
import ./transport
import ../multiaddress
import ../stream/connection
import ../stream/bridgestream

export Future, RawConn

type
  MemoryTransportError* = object of transport.TransportError
  MemoryTransportAcceptStopped* = object of MemoryTransportError

type MemoryListener* = object
  address: string
  accept: Future[RawConn]
  onListenerEnd: proc(address: string) {.closure, gcsafe, raises: [].}

proc init(
    _: type[MemoryListener],
    address: string,
    onListenerEnd: proc(address: string) {.closure, gcsafe, raises: [].},
): MemoryListener =
  return MemoryListener(
    accept: newFuture[RawConn]("MemoryListener.accept"),
    address: address,
    onListenerEnd: onListenerEnd,
  )

proc close*(self: MemoryListener) =
  if not (self.accept.finished):
    self.accept.fail(newException(MemoryTransportAcceptStopped, "Listener closed"))
    self.onListenerEnd(self.address)

proc accept*(self: MemoryListener): Future[RawConn] {.gcsafe, raises: [].} =
  return self.accept

proc dial*(self: MemoryListener): Future[RawConn] {.gcsafe, raises: [].} =
  let (connA, connB) = bridgedConnections(
    dirA = Direction.In, dirB = Direction.Out, serializeWrites = true
  )

  self.onListenerEnd(self.address)
  self.accept.complete(connA)

  let dFut = newFuture[RawConn]("MemoryListener.dial")
  dFut.complete(connB)

  return dFut

type memoryConnManager = ref object
  listeners: Table[string, MemoryListener]
  lock: Lock

proc init(_: type[memoryConnManager]): memoryConnManager =
  var m = memoryConnManager()
  initLock(m.lock)
  return m

proc onListenerEnd(
    self: memoryConnManager
): proc(address: string) {.closure, gcsafe, raises: [].} =
  proc cb(address: string) {.closure, gcsafe, raises: [].} =
    acquire(self.lock)
    defer:
      release(self.lock)

    try:
      if address in self.listeners:
        self.listeners.del(address)
    except KeyError:
      raiseAssert "checked with if"

  return cb

proc accept*(
    self: memoryConnManager, address: string
): MemoryListener {.raises: [MemoryTransportError].} =
  acquire(self.lock)
  defer:
    release(self.lock)

  if address in self.listeners:
    raise newException(MemoryTransportError, "Memory address already in use")

  let listener = MemoryListener.init(address, self.onListenerEnd())
  self.listeners[address] = listener

  return listener

proc dial*(
    self: memoryConnManager, address: string
): MemoryListener {.raises: [MemoryTransportError].} =
  acquire(self.lock)
  defer:
    release(self.lock)

  if address notin self.listeners:
    raise newException(MemoryTransportError, "No memory listener found")

  try:
    return self.listeners[address]
  except KeyError:
    raiseAssert "checked with if"

let instance: memoryConnManager = memoryConnManager.init()

proc getInstance*(): memoryConnManager {.gcsafe.} =
  {.gcsafe.}:
    instance
