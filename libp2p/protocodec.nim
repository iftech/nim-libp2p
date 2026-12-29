# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import std/[hashes, strutils]
import chronicles, protobuf_serialization
import stew/byteutils
import ./utils/shortlog

## A multistream-select protocol id, such as `/ipfs/ping/1.0.0`.
type ProtoCodec* = distinct string

const UnsetProtoCodec* = ProtoCodec("") ## The empty protocol id.

func `==`*(a, b: ProtoCodec): bool {.borrow.}
func `<`*(a, b: ProtoCodec): bool {.borrow.}
func `<=`*(a, b: ProtoCodec): bool {.borrow.}
func hash*(c: ProtoCodec): Hash {.borrow.}
func `$`*(c: ProtoCodec): string {.borrow.}
func len*(c: ProtoCodec): int {.borrow.}
func `&`*(a, b: ProtoCodec): ProtoCodec {.borrow.}
func `&`*(a: ProtoCodec, b: string): ProtoCodec {.borrow.}
func `&`*(a: string, b: ProtoCodec): ProtoCodec {.borrow.}
func `&`*(a: ProtoCodec, b: char): ProtoCodec {.borrow.}
func `&`*(a: char, b: ProtoCodec): ProtoCodec {.borrow.}

func `[]`*(c: ProtoCodec, i: int): char =
  string(c)[i]

func `[]`*(c: ProtoCodec, i: BackwardsIndex): char =
  string(c)[i]

func `[]`*[T, U: Ordinal](c: ProtoCodec, s: HSlice[T, U]): ProtoCodec =
  ProtoCodec(string(c)[s])

func `[]=`*(c: var ProtoCodec, i: int, value: char) =
  string(c)[i] = value

func `[]=`*(c: var ProtoCodec, i: BackwardsIndex, value: char) =
  string(c)[i] = value

func `[]=`*[T, U: Ordinal](c: var ProtoCodec, s: HSlice[T, U], value: string) =
  string(c)[s] = value

func `[]=`*[T, U: Ordinal](c: var ProtoCodec, s: HSlice[T, U], value: ProtoCodec) =
  string(c)[s] = string(value)

func contains*(c: ProtoCodec, value: char): bool =
  string(c).contains(value)

func contains*(c: ProtoCodec, value: string): bool =
  string(c).contains(value)

func contains*(c, value: ProtoCodec): bool =
  string(c).contains(string(value))

func `&=`*(c: var ProtoCodec, value: char) =
  string(c).add(value)

func `&=`*(c: var ProtoCodec, value: string) =
  string(c).add(value)

func `&=`*(c: var ProtoCodec, value: ProtoCodec) =
  string(c).add(string(value))

func toBytes*(c: ProtoCodec): seq[byte] =
  string(c).toBytes()

func fromBytes*(T: type ProtoCodec, bytes: openArray[byte]): ProtoCodec =
  ProtoCodec(string.fromBytes(bytes))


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
