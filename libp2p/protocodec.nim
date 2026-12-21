# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import std/hashes
import chronicles, protobuf_serialization
import ./utils/shortlog

## A multistream-select protocol id, such as `/ipfs/ping/1.0.0`.
type ProtoCodec* = distinct string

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

const UnsetProtoCodec* = ProtoCodec("") ## The empty protocol id.

converter toProtoCodec*(s: string): ProtoCodec {.deprecated: "use ProtoCodec(s)".} =
  ## Compatibility for downstream code that passes string literals as codecs.
  ProtoCodec(s)

converter toProtoCodecs*(
    s: seq[string]
): seq[ProtoCodec] {.deprecated: "use seq[ProtoCodec]".} =
  ## Compatibility for downstream code that builds codec lists from strings.
  var codecs = newSeqOfCap[ProtoCodec](len(s))
  for codec in s:
    codecs.add(ProtoCodec(codec))
  codecs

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
