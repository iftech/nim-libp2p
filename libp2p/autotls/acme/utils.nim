# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import base64, strformat, strutils, json
import chronos/apps/http/httpclient, json_serialization
import nimcrypto/sha2
import ../../transports/tls/certificate_ffi
import ../../crypto/rsa
import ../../results

const
  AcmeMissingHeaderCause = "key not present in headers"
  AcmeMissingStringFieldCause = "missing string field"
  AcmeReadBodyCause = "Failed to read response body"
  AcmeRsaKeyBytesCause = "Failed to get RSA private key bytes (DER)"
  AcmeCertKeyConvertCause = "Failed to convert key pair to cert_key_t"
  AcmeCsrCause = "Failed to create CSR"
  AcmeJsonDecodeCause = "failed to decode"
  AcmeInvalidEnumCause = "invalid enum value"

func header*(
    table: HttpTable, key: string
): Result[string, LPResultError] {.raises: [].} =
  if not table.contains(key):
    return err(key, AcmeMissingHeaderCause)
  ok(table.getString(key))

func tryGetStr*(node: JsonNode, key: string): Result[string, LPResultError] =
  let field = node{key}
  if field.isNil() or field.kind != JString:
    return err(key, AcmeMissingStringFieldCause)
  ok(field.getStr())

proc tryTo*[T](node: JsonNode, _: typedesc[T]): Result[T, LPResultError] =
  try:
    ok(node.to(T))
  except CatchableError as e:
    err(fmt"{$T}: {e.msg}", AcmeJsonDecodeCause)

func tryParseEnum*[T: enum](s: string): Result[T, LPResultError] =
  for v in T:
    if $v == s:
      return ok(v)
  err(fmt"{$T}: {s}", AcmeInvalidEnumCause)

proc base64UrlEncode*(data: seq[byte]): string =
  ## Encodes data using base64url (RFC 4648 §5) — no padding, URL-safe
  var encoded = base64.encode(data, safe = true)
  encoded.removeSuffix("=")
  encoded.removeSuffix("=")
  return encoded

proc thumbprint*(key: RsaPrivateKey): string =
  let pubkey = key.getPublicKey()
  let nArray = @(getArray(pubkey.buffer, pubkey.key.n, pubkey.key.nlen))
  let eArray = @(getArray(pubkey.buffer, pubkey.key.e, pubkey.key.elen))

  let n = base64UrlEncode(nArray)
  let e = base64UrlEncode(eArray)
  let keyJson = %*{"e": e, "kty": "RSA", "n": n}
  let digest = sha256.digest($keyJson)
  return base64UrlEncode(@(digest.data))

proc getResponseBody*(
    response: HttpClientResponseRef
): Future[Result[JsonNode, LPResultError]] {.async: (raises: [CancelledError]).} =
  try:
    let bodyBytes = await response.getBodyBytes()
    if bodyBytes.len == 0:
      return ok(%*{})
    ok(Json.decode(bodyBytes, JsonNode))
  except CancelledError as e:
    raise e
  except CatchableError as e:
    err(e, AcmeReadBodyCause)

proc createCSR*(
    domain: string, certKeyPair: RsaPrivateKey
): Result[string, LPResultError] =
  let rawSeckey = certKeyPair.getBytes().valueOr:
    return err(error, AcmeRsaKeyBytesCause)
  let certKey = cert_new_key_t(rawSeckey).valueOr:
    return err(error, AcmeCertKeyConvertCause)
  defer:
    cert_free_key(certKey)

  let derCSR = cert_signing_req(domain, certKey).valueOr:
    return err(error, AcmeCsrCause)

  ok(base64UrlEncode(derCSR))
