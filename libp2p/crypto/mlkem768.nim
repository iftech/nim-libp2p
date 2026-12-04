# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Raw ML-KEM-768 (FIPS 203) key encapsulation.
##
## This wraps the `MLKEM768_*` C API already vendored into nim-libp2p through
## its `boringssl` dependency (`crypto/mlkem/mlkem.cc`), rather than pulling in
## a separate, unaudited PQC library. BoringSSL's ML-KEM-768 implementation is
## the same one shipped in Chrome's TLS stack.
##
## https://csrc.nist.gov/pubs/fips/203/final

{.push raises: [].}

import boringssl
import results
import nimcrypto/utils
import ../utils/redact
import ./mlkem768layout
export results

const
  MLKEM768PublicKeyLen* = 1184
    ## Encoded ML-KEM-768 encapsulation (public) key size, in bytes.
  MLKEM768CiphertextLen* = 1088 ## ML-KEM-768 ciphertext size, in bytes.
  MLKEM768SharedSecretLen* = 32 ## ML-KEM-768 shared secret size, in bytes.

type
  MLKEM768PublicKeyBytes* = array[MLKEM768PublicKeyLen, byte]
  MLKEM768CiphertextBytes* = array[MLKEM768CiphertextLen, byte]

  # An object and not an alias of `array[32, byte]`: an alias is the same
  # type as every other 32-byte array, so it could not be redacted without
  # redacting hashes and public keys as well.
  MLKEM768SharedSecret* = object
    bytes*: array[MLKEM768SharedSecretLen, byte]

  # Opaque storage for BoringSSL's parsed key structs. Those hold `uint16_t`
  # coefficients, so the storage needs 2-byte alignment wherever it lands: a
  # bare byte array may sit at an odd offset inside an enclosing object. The
  # `alignment` member is never read; it mirrors the union BoringSSL declares
  # for the same reason. `mlkem768layout` checks size and alignment against
  # the real structs at build time.
  MLKEM768ParsedPublicKey {.union, bycopy.} = object
    bytes: array[mlkem768PublicKeyOpaqueLen, byte]
    alignment: uint16

  MLKEM768PrivateKeyImpl {.union, bycopy.} = object
    bytes: array[mlkem768PrivateKeyOpaqueLen, byte]
    alignment: uint16

  MLKEM768KeyPair* = object
    publicKey*: MLKEM768PublicKeyBytes ## wire-ready encoded public key
    privateKey: MLKEM768PrivateKeyImpl

  MLKEM768Error* = enum
    MLKEM768InvalidPublicKey
    MLKEM768InvalidCiphertextLength

  # Mirrors BoringSSL's `struct cbs_st` (a {data, len} byte-string view) from
  # `include/openssl/bytestring.h`, so a view can be built without calling
  # the header-only inline `CBS_init`.
  CbsView {.pure, bycopy.} = object
    data: ptr byte
    len: csize_t

redactType(MLKEM768PrivateKeyImpl, exported = false)
redactType(MLKEM768KeyPair)
redactType(MLKEM768SharedSecret)

{.push cdecl.}
proc mlkem768GenerateKeyC(
  outEncodedPublicKey: ptr byte, outSeed: pointer, outPrivateKey: ptr byte
) {.importc: "MLKEM768_generate_key".}

proc mlkem768ParsePublicKeyC(
  outPublicKey: ptr byte, inCbs: ptr CbsView
): cint {.importc: "MLKEM768_parse_public_key".}

proc mlkem768EncapC(
  outCiphertext: ptr byte, outSharedSecret: ptr byte, publicKey: ptr byte
) {.importc: "MLKEM768_encap".}

proc mlkem768DecapC(
  outSharedSecret: ptr byte,
  ciphertext: ptr byte,
  ciphertextLen: csize_t,
  privateKey: ptr byte,
): cint {.importc: "MLKEM768_decap".}

{.pop.} # cdecl

proc generateKeyPair*(keyPair: var MLKEM768KeyPair) =
  ## Generates a fresh ML-KEM-768 keypair into `keyPair`. Its `publicKey` is
  ## the wire-format encapsulation key ready to be sent to a peer.
  ##
  ## The secret outputs of this module are written into storage the caller
  ## passes in, never returned by value: a returned object, or a `Result`
  ## unpacked with `valueOr`, leaves a second copy in a compiler temporary
  ## that the caller cannot name and so cannot wipe.
  mlkem768GenerateKeyC(addr keyPair.publicKey[0], nil, addr keyPair.privateKey.bytes[0])

proc encapsulate*(
    remotePublicKey: openArray[byte],
    ciphertext: var MLKEM768CiphertextBytes,
    sharedSecret: var MLKEM768SharedSecret,
): Result[void, MLKEM768Error] =
  ## Encapsulates a fresh shared secret for `remotePublicKey`, which must be
  ## the `MLKEM768PublicKeyLen`-byte encoded public key received from a peer.
  ## On success `ciphertext` is what to send back and `sharedSecret` is the
  ## caller's only copy of the secret, to wipe after use. On error neither
  ## is written.
  if remotePublicKey.len != MLKEM768PublicKeyLen:
    return err(MLKEM768InvalidPublicKey)

  var cbs =
    CbsView(data: unsafeAddr remotePublicKey[0], len: remotePublicKey.len.csize_t)
  var parsed: MLKEM768ParsedPublicKey
  if mlkem768ParsePublicKeyC(addr parsed.bytes[0], addr cbs) != 1:
    return err(MLKEM768InvalidPublicKey)

  mlkem768EncapC(addr ciphertext[0], addr sharedSecret.bytes[0], addr parsed.bytes[0])
  ok()

proc decapsulate*(
    ciphertext: openArray[byte],
    keyPair: MLKEM768KeyPair,
    sharedSecret: var MLKEM768SharedSecret,
): Result[void, MLKEM768Error] =
  ## Recovers the shared secret from `ciphertext` into `sharedSecret`, using
  ## `keyPair`'s private key. Per FIPS 203 6.4 implicit rejection, a
  ## `ciphertext` of the correct length that was not produced for this key
  ## does not fail here - it silently yields a pseudorandom shared secret, so
  ## the handshake's AEAD authentication (not this call) is what detects
  ## tampering or a mismatched key. Only a wrong-length ciphertext is
  ## rejected outright, and `sharedSecret` is then left unwritten.
  if ciphertext.len != MLKEM768CiphertextLen:
    return err(MLKEM768InvalidCiphertextLength)

  if mlkem768DecapC(
    addr sharedSecret.bytes[0],
    unsafeAddr ciphertext[0],
    ciphertext.len.csize_t,
    unsafeAddr keyPair.privateKey.bytes[0],
  ) != 1:
    burnMem(sharedSecret)
    return err(MLKEM768InvalidCiphertextLength)
  ok()
