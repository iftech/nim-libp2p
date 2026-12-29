# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import std/[hashes, strutils]
import chronicles, protobuf_serialization
import ./utils/shortlog

## A multistream-select protocol id, such as `/ipfs/ping/1.0.0`.
type ProtoCodec* = distinct string

const UnsetProtoCodec* = ProtoCodec("") ## The empty protocol id.

## Compares two protocol ids byte by byte.
func `==`*(a, b: ProtoCodec): bool {.borrow.}
## Hashes the protocol id string.
func hash*(c: ProtoCodec): Hash {.borrow.}
## Returns the protocol id string.
func `$`*(c: ProtoCodec): string {.borrow.}
## Returns the length of the protocol id string.
func len*(c: ProtoCodec): int {.borrow.}
## Joins two protocol ids.
func `&`*(a, b: ProtoCodec): ProtoCodec {.borrow.}
## Appends a string to a protocol id.
func `&`*(a: ProtoCodec, b: string): ProtoCodec {.borrow.}
## Prepends a string to a protocol id.
func `&`*(a: string, b: ProtoCodec): ProtoCodec {.borrow.}

func isSet*(c: ProtoCodec): bool =
  ## True when the protocol id is not empty.
  len(c) > 0

func shortLog*(c: ProtoCodec): string =
  ## Returns the protocol id string for logs.
  $c

func shortLog*(codecs: openArray[ProtoCodec]): string =
  ## Returns the protocol ids for logs.
  shortLog[ProtoCodec](codecs)

chronicles.formatIt(ProtoCodec):
  shortLog(it)

chronicles.formatIt(seq[ProtoCodec]):
  shortLog(it)

Protobuf.extensionDefaults(ProtoCodec, pstring, defaultSeq = true)

func computeFieldSize*(
    field: int, value: ProtoCodec, ProtoType: type ProtobufExt, skipDefault: static bool
): int =
  ## Encoded size of the protocol id as a protobuf string field.
  computeFieldSize(field, string(value), pstring, skipDefault)

proc writeField*(
    stream: OutputStream,
    field: int,
    value: ProtoCodec,
    ProtoType: type ProtobufExt,
    skipDefault: static bool = false,
) {.raises: [IOError].} =
  ## Writes the protocol id as a protobuf string field.
  writeField(stream, field, string(value), pstring, skipDefault)

proc readFieldInto*(
    stream: InputStream,
    value: var ProtoCodec,
    header: FieldHeader,
    ProtoType: type ProtobufExt,
): bool {.raises: [SerializationError, IOError].} =
  ## Reads a protobuf string field into a protocol id.
  var data = default(string)
  if readFieldInto(stream, data, header, pstring):
    value = ProtoCodec(data)
    true
  else:
    false

func uniqueProtocols*(protocols: openArray[ProtoCodec]): seq[ProtoCodec] =
  ## Preserve the first occurrence of each protocol.
  var unique: seq[ProtoCodec]
  for codec in protocols:
    if codec notin unique:
      unique.add(codec)
  unique

func parseDelimitedProtoCodecs*(
    protosStr: string, delimiter: string = "\n"
): seq[ProtoCodec] =
  let protosSeq = protosStr.split(delimiter)
  var list = newSeqOfCap[ProtoCodec](protosSeq.len)
  for p in protosSeq:
    if p.len() > 0:
      list.add(ProtoCodec(p))
  list

func toProtoCodecSeq*(codecs: openArray[string]): seq[ProtoCodec] =
  ## Converts protocol ID strings to protocol codecs, preserving their order.
  var converted = newSeqOfCap[ProtoCodec](codecs.len)
  for codec in codecs:
    converted.add(ProtoCodec(codec))
  return converted
