# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import protocodec

## This file is added for backwards compatability. It should be removed sometimes in future.

converter toProtoCodec*(s: string): ProtoCodec {.deprecated: "use ProtoCodec(s)".} =
  ## Compatibility for downstream code that passes string literals as codecs.
  ProtoCodec(s)

converter toProtoCodecs*(
    s: seq[string]
): seq[ProtoCodec] {.deprecated: "use seq[ProtoCodec]".} =
  ## Compatibility for downstream code that builds codec lists from strings.
  toProtoCodecSeq(s)

converter toProtocolStrings*(
    codecs: seq[ProtoCodec]
): seq[string] {.deprecated: "use seq[ProtoCodec]".} =
  ## Compatibility for downstream code that expects protocol ID strings.
  var strings = newSeqOfCap[string](codecs.len)
  for codec in codecs:
    strings.add(string(codec))
  return strings
