# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import chronos, protobuf_serialization, protobuf_serialization/extension

Protobuf.extensionDefaults(Duration, puint32, defaultSeq = true)

func toWireSeconds*(d: Duration): uint32 =
  ## Whole seconds of `d`, clamped to the uint32 range.
  d.seconds.clamp(0'i64, high(uint32).int64).uint32

func toDuration(wireSeconds: uint32): Duration =
  wireSeconds.int64.seconds

func computeFieldSize*(
    field: int, value: Duration, ProtoType: type ProtobufExt, skipDefault: static bool
): int =
  computeFieldSize(field, value.toWireSeconds(), puint32, skipDefault)

proc writeField*(
    stream: OutputStream,
    field: int,
    value: Duration,
    ProtoType: type ProtobufExt,
    skipDefault: static bool = false,
) {.raises: [IOError].} =
  writeField(stream, field, value.toWireSeconds(), puint32, skipDefault)

proc readFieldInto*(
    stream: InputStream,
    value: var Duration,
    header: FieldHeader,
    ProtoType: type ProtobufExt,
): bool {.raises: [SerializationError, IOError].} =
  if header.kind() == wireKind(puint32):
    value = stream.readValue(puint32).uint32.toDuration()
    return true
  else:
    false

func computeFieldSizePacked*(
    field: int, value: seq[Duration], ProtoType: type ProtobufExt
): int =
  computeFieldSizePackedIt(field, value, puint32, it.toWireSeconds())

proc writeFieldPacked*(
    stream: OutputStream, field: int, value: seq[Duration], ProtoType: type ProtobufExt
) {.raises: [IOError].} =
  writeFieldPackedIt(stream, field, value, puint32, it.toWireSeconds())

proc readFieldPackedInto*(
    stream: InputStream,
    value: var seq[Duration],
    header: FieldHeader,
    ProtoType: type ProtobufExt,
): bool {.raises: [SerializationError, IOError].} =
  readFieldPackedIntoIt(stream, header, puint32):
    value.add(it.toDuration())
