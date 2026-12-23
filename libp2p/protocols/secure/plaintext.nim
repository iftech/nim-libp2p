# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import ../../protocodec
import chronos
import secure, ../../stream/connection

const PlainTextCodec* = ProtoCodec("/plaintext/1.0.0") ## Protocol id of plaintext.

type PlainText* = ref object of Secure

proc new*(T: typedesc[PlainText]): T =
  let p = T()
  proc handle(stream: Stream, proto: ProtoCodec) {.async: (raises: [CancelledError]).} =
    ## plain text doesn't do anything
    discard

  p.codec = PlainTextCodec
  p.handler = handle
  p
