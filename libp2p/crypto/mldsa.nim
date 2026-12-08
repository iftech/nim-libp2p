# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## ML-DSA (FIPS 204) signature keys.
##
## Public keys are a DER SubjectPublicKeyInfo and private keys a DER
## OneAsymmetricKey holding the 32 byte seed, both as RFC 9881 defines them.
## All key handling, encoding and signing is done by BoringSSL, which
## nim-libp2p already depends on; nothing here implements ML-DSA or ASN.1.
##
## A peer id is the hash of the encoded public key, so one key must have
## exactly one encoding. Decoding re-encodes what BoringSSL parsed and
## rejects the input unless the bytes are identical.
##
## Experimental: the libp2p specification for these keys is not final.
##
## https://csrc.nist.gov/pubs/fips/204/final
## https://www.rfc-editor.org/rfc/rfc9881

{.push raises: [].}

import boringssl
import results
import nimcrypto/utils as ncrutils
import ./rng
import ../utils/redact
export results

const MlDsaSeedLen* = 32 ## Length of an ML-DSA private seed, in bytes.

type
  MlDsaVariant* = enum
    MlDsa44
    MlDsa65
    MlDsa87

  MlDsaError* = enum
    MlDsaKeyError
    MlDsaSigError

  MlDsaPublicKey* = object
    variant*: MlDsaVariant
    spki: seq[byte] ## canonical DER SubjectPublicKeyInfo

  MlDsaPrivateKey* = object
    variant*: MlDsaVariant
    seed: array[MlDsaSeedLen, byte]

const
  MlDsaDefaultVariant* = MlDsa65
  SignatureLengths: array[MlDsaVariant, int] = [2420, 3309, 4627]

redactType(MlDsaPrivateKey)

func signatureLen*(variant: MlDsaVariant): int =
  ## Length of an encoded signature of ``variant``, in bytes.
  SignatureLengths[variant]

proc algorithm(variant: MlDsaVariant): ptr EVP_PKEY_ALG =
  case variant
  of MlDsa44:
    EVP_pkey_ml_dsa_44_proc()
  of MlDsa65:
    EVP_pkey_ml_dsa_65_proc()
  of MlDsa87:
    EVP_pkey_ml_dsa_87_proc()

template bytePtr(data: openArray[byte]): ptr uint8 =
  if data.len == 0:
    nil
  else:
    cast[ptr uint8](unsafeAddr data[0])

proc encodeSpki(pkey: ptr EVP_PKEY): Result[seq[byte], MlDsaError] =
  let length = i2d_PUBKEY(pkey, nil)
  if length <= 0:
    return err(MlDsaKeyError)
  var
    encoded = newSeq[byte](length)
    cursor = cast[ptr uint8](addr encoded[0])
  if i2d_PUBKEY(pkey, addr cursor) != length:
    return err(MlDsaKeyError)
  ok(encoded)

proc encodePkcs8(pkey: ptr EVP_PKEY): Result[seq[byte], MlDsaError] =
  let info = EVP_PKEY2PKCS8(pkey)
  if info.isNil:
    return err(MlDsaKeyError)
  defer:
    PKCS8_PRIV_KEY_INFO_free(info)
  let length = i2d_PKCS8_PRIV_KEY_INFO(info, nil)
  if length <= 0:
    return err(MlDsaKeyError)
  var
    encoded = newSeq[byte](length)
    cursor = cast[ptr uint8](addr encoded[0])
  if i2d_PKCS8_PRIV_KEY_INFO(info, addr cursor) != length:
    ncrutils.burnMem(encoded)
    return err(MlDsaKeyError)
  ok(encoded)

proc load(key: MlDsaPrivateKey): ptr EVP_PKEY =
  EVP_PKEY_from_private_seed(
    algorithm(key.variant), cast[ptr uint8](unsafeAddr key.seed[0]), MlDsaSeedLen
  )

proc load(key: MlDsaPublicKey): ptr EVP_PKEY =
  if key.spki.len == 0:
    return nil
  var algs = [algorithm(key.variant)]
  EVP_PKEY_from_subject_public_key_info(
    bytePtr(key.spki), csize_t(key.spki.len), addr algs[0], 1
  )

proc fromSeed*(
    T: typedesc[MlDsaPrivateKey],
    seed: openArray[byte],
    variant: MlDsaVariant = MlDsaDefaultVariant,
): Result[MlDsaPrivateKey, MlDsaError] =
  ## Create a private key of ``variant`` from a 32 byte seed.
  if seed.len != MlDsaSeedLen:
    return err(MlDsaKeyError)
  var key = MlDsaPrivateKey(variant: variant)
  copyMem(addr key.seed[0], unsafeAddr seed[0], MlDsaSeedLen)
  # let BoringSSL confirm that the seed yields a key
  let pkey = key.load()
  if pkey.isNil:
    ERR_clear_error()
    ncrutils.burnMem(key.seed)
    return err(MlDsaKeyError)
  EVP_PKEY_free(pkey)
  ok(key)

proc random*(
    T: typedesc[MlDsaPrivateKey], rng: Rng, variant: MlDsaVariant = MlDsaDefaultVariant
): Result[MlDsaPrivateKey, MlDsaError] =
  ## Generate a new private key of ``variant``.
  var seed: array[MlDsaSeedLen, byte]
  defer:
    ncrutils.burnMem(seed)
  rng.generate(seed)
  MlDsaPrivateKey.fromSeed(seed, variant)

proc init*(
    T: typedesc[MlDsaPrivateKey], data: openArray[byte]
): Result[MlDsaPrivateKey, MlDsaError] =
  ## Decode a DER OneAsymmetricKey holding an ML-DSA private key. Only the
  ## seed-only form, which is also the form written, is accepted.
  if data.len == 0:
    return err(MlDsaKeyError)
  for variant in MlDsaVariant:
    var algs = [algorithm(variant)]
    let pkey =
      EVP_PKEY_from_private_key_info(bytePtr(data), csize_t(data.len), addr algs[0], 1)
    if pkey.isNil:
      ERR_clear_error()
      continue
    defer:
      EVP_PKEY_free(pkey)
    var
      key = MlDsaPrivateKey(variant: variant)
      seedLen = csize_t(MlDsaSeedLen)
    if EVP_PKEY_get_private_seed(pkey, cast[ptr uint8](addr key.seed[0]), addr seedLen) !=
        1 or seedLen != csize_t(MlDsaSeedLen):
      ERR_clear_error()
      ncrutils.burnMem(key.seed)
      return err(MlDsaKeyError)
    var canonical = encodePkcs8(pkey).valueOr:
      ncrutils.burnMem(key.seed)
      return err(MlDsaKeyError)
    defer:
      ncrutils.burnMem(canonical)
    if canonical != @data:
      ncrutils.burnMem(key.seed)
      return err(MlDsaKeyError)
    return ok(key)
  err(MlDsaKeyError)

proc init*(
    T: typedesc[MlDsaPublicKey], data: openArray[byte]
): Result[MlDsaPublicKey, MlDsaError] =
  ## Decode a DER SubjectPublicKeyInfo holding an ML-DSA public key. Anything
  ## but the canonical encoding of an ML-DSA key is rejected.
  if data.len == 0:
    return err(MlDsaKeyError)
  for variant in MlDsaVariant:
    var algs = [algorithm(variant)]
    let pkey = EVP_PKEY_from_subject_public_key_info(
      bytePtr(data), csize_t(data.len), addr algs[0], 1
    )
    if pkey.isNil:
      ERR_clear_error()
      continue
    defer:
      EVP_PKEY_free(pkey)
    let canonical = ?encodeSpki(pkey)
    if canonical != @data:
      return err(MlDsaKeyError)
    return ok(MlDsaPublicKey(variant: variant, spki: canonical))
  err(MlDsaKeyError)

proc init*(key: var MlDsaPrivateKey, data: openArray[byte]): Result[void, MlDsaError] =
  key = ?MlDsaPrivateKey.init(data)
  ok()

proc init*(key: var MlDsaPublicKey, data: openArray[byte]): Result[void, MlDsaError] =
  key = ?MlDsaPublicKey.init(data)
  ok()

proc getPublicKey*(key: MlDsaPrivateKey): Result[MlDsaPublicKey, MlDsaError] =
  ## Derive the public key of ``key``.
  let pkey = key.load()
  if pkey.isNil:
    ERR_clear_error()
    return err(MlDsaKeyError)
  defer:
    EVP_PKEY_free(pkey)
  ok(MlDsaPublicKey(variant: key.variant, spki: ?encodeSpki(pkey)))

proc getBytes*(key: MlDsaPublicKey): seq[byte] =
  ## The DER SubjectPublicKeyInfo of ``key``.
  key.spki

proc getBytes*(key: MlDsaPrivateKey): Result[seq[byte], MlDsaError] =
  ## The DER OneAsymmetricKey of ``key``, in the seed-only form.
  let pkey = key.load()
  if pkey.isNil:
    ERR_clear_error()
    return err(MlDsaKeyError)
  defer:
    EVP_PKEY_free(pkey)
  encodePkcs8(pkey)

proc sign*(
    key: MlDsaPrivateKey, message: openArray[byte]
): Result[seq[byte], MlDsaError] =
  ## Sign ``message`` itself (pure ML-DSA, randomized) with an empty context
  ## string.
  let pkey = key.load()
  if pkey.isNil:
    ERR_clear_error()
    return err(MlDsaSigError)
  defer:
    EVP_PKEY_free(pkey)
  let ctx = EVP_MD_CTX_new()
  if ctx.isNil:
    return err(MlDsaSigError)
  defer:
    EVP_MD_CTX_free(ctx)
  if EVP_DigestSignInit(ctx, nil, nil, nil, pkey) != 1:
    ERR_clear_error()
    return err(MlDsaSigError)
  var
    signature = newSeq[byte](key.variant.signatureLen)
    length = csize_t(signature.len)
  if EVP_DigestSign(
    ctx,
    cast[ptr uint8](addr signature[0]),
    addr length,
    bytePtr(message),
    csize_t(message.len),
  ) != 1 or length != csize_t(signature.len):
    ERR_clear_error()
    return err(MlDsaSigError)
  ok(signature)

proc verify*(
    key: MlDsaPublicKey, message: openArray[byte], signature: openArray[byte]
): bool =
  ## Return ``true`` if ``signature`` is a valid signature of ``message``
  ## under ``key``, with an empty context string.
  if signature.len != key.variant.signatureLen:
    return false
  let pkey = key.load()
  if pkey.isNil:
    ERR_clear_error()
    return false
  defer:
    EVP_PKEY_free(pkey)
  let ctx = EVP_MD_CTX_new()
  if ctx.isNil:
    return false
  defer:
    EVP_MD_CTX_free(ctx)
  if EVP_DigestVerifyInit(ctx, nil, nil, nil, pkey) != 1:
    ERR_clear_error()
    return false
  let valid =
    EVP_DigestVerify(
      ctx,
      bytePtr(signature),
      csize_t(signature.len),
      bytePtr(message),
      csize_t(message.len),
    ) == 1
  if not valid:
    ERR_clear_error()
  valid

proc `==`*(a, b: MlDsaPublicKey): bool =
  a.variant == b.variant and a.spki == b.spki

proc `==`*(a, b: MlDsaPrivateKey): bool =
  ## Compares the seeds without an early exit.
  var difference = 0'u8
  for i in 0 ..< MlDsaSeedLen:
    difference = difference or (a.seed[i] xor b.seed[i])
  a.variant == b.variant and difference == 0

proc `$`*(key: MlDsaPublicKey): string =
  ncrutils.toHex(key.spki)

proc clear*(key: var MlDsaPrivateKey) =
  ## Wipe the seed of ``key``.
  ncrutils.burnMem(key.seed)
