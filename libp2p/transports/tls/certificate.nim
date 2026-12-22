# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import strutils
import ../../results
import times
import stew/byteutils
import chronicles
import ../../crypto/crypto
import ../../errors
import ./certificate_ffi
import ../../../libp2p/peerid

logScope:
  topics = "libp2p tls"

# Exception types for TLS certificate errors
type
  TLSCertificateError* = object of LPError
  KeyGenerationError* = object of TLSCertificateError
  CertificateCreationError* = object of TLSCertificateError
  CertificatePubKeySerializationError* = object of TLSCertificateError
  IdentityPubKeySerializationError* = object of TLSCertificateError
  IdentitySigningError* = object of TLSCertificateError

# Define the P2pExtension and P2pCertificate types
type
  P2pExtension* = object
    publicKey*: seq[byte]
    signature*: seq[byte]

  P2pCertificate* = object
    extension*: P2pExtension
    pubKeyDer: seq[byte]
    validFrom: Time
    validTo: Time

  CertificateX509* = object
    certificate*: seq[byte]
      # Complete ASN.1 DER content (certificate, signature algorithm and signature).
    privateKey*: seq[byte] # Private key used to sign certificate

type EncodingFormat* = enum
  DER
  PEM

proc cert_format_t(self: EncodingFormat): cert_format_t =
  if self == EncodingFormat.DER: CERT_FORMAT_DER else: CERT_FORMAT_PEM

func publicKey*(cert: P2pCertificate): PublicKey =
  return PublicKey.init(cert.extension.publicKey).get()

func peerId*(cert: P2pCertificate): PeerId =
  return PeerId.init(cert.publicKey()).tryGet()

func makeSignatureMessage(pubKey: seq[byte]): seq[byte] =
  ## Creates message used for certificate signature.
  ##
  let P2P_SIGNING_PREFIX = "libp2p-tls-handshake:".toBytes()
  let prefixLen = P2P_SIGNING_PREFIX.len.int
  let msg = newSeqUninit[byte](prefixLen + pubKey.len)
  copyMem(msg[0].addr, P2P_SIGNING_PREFIX[0].addr, prefixLen)
  copyMem(msg[prefixLen].addr, pubKey[0].addr, pubKey.len.int)

  return msg

func makeIssuerDN(identityKeyPair: KeyPair): string =
  let issuerDN =
    try:
      $(PeerId.init(identityKeyPair.pubkey).tryGet())
    except LPError:
      raiseAssert "pubkey must be set"
  return issuerDN

proc makeASN1Time(time: Time): string =
  let str =
    try:
      let f = initTimeFormat("yyyyMMddHHmmss")
      format(time.utc(), f)
    except TimeFormatParseError as e:
      raiseAssert "time format is const and checked with test: " & e.msg

  return str & "Z"

proc makeExtValues(
    identityKeypair: KeyPair, certKey: CertificateKey
): tuple[signature: seq[byte], pubkey: seq[byte]] {.
    raises: [
      CertificatePubKeySerializationError, IdentitySigningError,
      IdentityPubKeySerializationError,
    ]
.} =
  ## Creates the buffers to be used for writing the libp2p extension
  ##
  ## Parameters:
  ## - `identityKeypair`: The peer's identity key pair.
  ## - `certificateKey`: The key used for the certificate.
  ##
  ## Returns:
  ## A sequence of bytes representing the libp2p extension.
  ##
  ## Raises:
  ## - `IdentitySigningError` if signing the message fails.
  ## - `CertificatePubKeySerializationError` if serialization of certificate public key fails
  ## - `IdentityPubKeySerializationError` if serialization of identity public key fails.

  let certificatePubKeyDer = cert_serialize_pubk(certKey, DER.cert_format_t()).valueOr:
    raise error.toException(
      CertificatePubKeySerializationError, "Failed to serialize the certificate pubkey"
    )

  let msg = makeSignatureMessage(certificatePubKeyDer)

  # Sign the message with the Identity Key
  let signature = identityKeypair.seckey.sign(msg).valueOr:
    raise error.toException(
      IdentitySigningError, "Failed to sign the message with the identity key"
    )

  # Get the public key bytes
  let pubKeyBytes = identityKeypair.pubkey.getBytes().valueOr:
    raise error.toException(
      IdentityPubKeySerializationError, "Failed to get identity public key bytes"
    )

  return (signature.data, pubKeyBytes)

proc generateX509*(
    identityKeyPair: KeyPair,
    validFrom: Time = fromUnix(157813200),
    validTo: Time = fromUnix(67090165200),
    encodingFormat: EncodingFormat = EncodingFormat.DER,
): CertificateX509 {.
    raises: [
      KeyGenerationError, IdentitySigningError, IdentityPubKeySerializationError,
      CertificateCreationError, CertificatePubKeySerializationError,
    ]
.} =
  ## Generates a self-signed X.509 certificate with the libp2p extension.
  ##
  ## Parameters:
  ## - `identityKeyPair`: The peer's identity key pair.
  ## - `encodingFormat`: The encoding format of generated certificate.
  ##
  ## Returns:
  ## A tuple containing:
  ## - `raw` - The certificate content (encoded using encodingFormat).
  ## - `privateKey` - The private key.
  ##
  ## Raises:
  ## - `KeyGenerationError` if key generation fails.
  ## - `CertificateCreationError` if certificate creation fails.

  var certKey = cert_generate_key().valueOr:
    raise error.toException(KeyGenerationError, "Failed to generate certificate key")
  defer:
    cert_free_key(certKey)

  let issuerDN = makeIssuerDN(identityKeyPair)
  let libp2pExtension = makeExtValues(identityKeyPair, certKey)
  let validFromAsn1 = makeASN1Time(validFrom)
  let validToAsn1 = makeASN1Time(validTo)

  let certificate = cert_generate(
    certKey, libp2pExtension.signature, libp2pExtension.pubkey, issuerDN,
    validFromAsn1.cstring, validToAsn1.cstring, encodingFormat.cert_format_t,
  ).valueOr:
    raise error.toException(CertificateCreationError, "Failed to generate certificate")

  let privKDer = cert_serialize_privk(certKey, encodingFormat.cert_format_t).valueOr:
    raise error.toException(KeyGenerationError, "Failed to serialize privK")

  return CertificateX509(certificate: certificate, privateKey: privKDer)

const
  InvalidCertTimeCause* = "invalid certificate time"
  CertParseCause* = "failed to parse certificate"
  CertValidFromCause = "failed to parse certificate validFrom"
  CertValidToCause = "failed to parse certificate validTo"

proc parseCertTime(certTime: string): LPResult[DateTime] =
  if certTime.len <= 4 or not certTime.endsWith(" GMT"):
    return err(certTime, InvalidCertTimeCause)

  var timeNoZone = certTime[0 ..^ 5] # removes GMT part
  # days with 1 digit have additional space -> strip it
  timeNoZone = timeNoZone.replace("  ", " ")

  const certTimeFormat = "MMM d HH:mm:ss yyyy"
  const f = initTimeFormat(certTimeFormat)
  try:
    return ok(parse(timeNoZone, f, utc()))
  except TimeParseError as e:
    return err(certTime & ": " & e.msg, InvalidCertTimeCause)

proc matchesPrivateKey*(cert, key: openArray[byte]): bool =
  ## Check a PEM private key against the leaf certificate of a PEM chain.
  cert_matches_private_key(cert, key)

proc validTo*(cert: openArray[byte], format: EncodingFormat): Result[Time, CertError] =
  ## Returns a certificate's notAfter value.
  ##
  ## Unlike `parse`, this accepts certificates without a libp2p-specific
  ## extension, such as certificates issued by external CAs.
  let certTime = cert_valid_to(@cert, format.cert_format_t()).valueOr:
    return err(error)
  let time = parseCertTime(string(certTime)).valueOr:
    return err(CERT_ERROR_VALIDITY_PERIOD)
  ok(time.toTime())

func `$`*(cert: P2pCertificate): string {.raises: [].} =
  # `$Time` reads the local timezone, so the generic object `$` has side effects
  "P2pCertificate(validFrom: " & $cert.validFrom.toUnix() & ", validTo: " &
    $cert.validTo.toUnix() & ")"

proc parse*(certificateDer: seq[byte]): LPResult[P2pCertificate] {.raises: [].} =
  ## Parses a DER-encoded certificate and extracts the P2pCertificate.
  let certParsed = cert_parse(certificateDer, DER.cert_format_t()).valueOr:
    return err(error, CertParseCause)
  let validFrom = parseCertTime($certParsed.validFrom).valueOr:
    return err(error, CertValidFromCause)
  let validTo = parseCertTime($certParsed.validTo).valueOr:
    return err(error, CertValidToCause)

  ok(
    P2pCertificate(
      extension:
        P2pExtension(signature: certParsed.signature, publicKey: certParsed.identPubk),
      pubKeyDer: certParsed.certPubk,
      validFrom: validFrom.toTime(),
      validTo: validTo.toTime(),
    )
  )

proc verifiedIdentityKey*(self: P2pCertificate): Opt[PublicKey] =
  ## Returns the embedded identity public key when the certificate is valid.
  let currentTime = getTime()
  if not (currentTime >= self.validFrom and currentTime < self.validTo):
    return Opt.none(PublicKey)

  var sig: Signature
  var publicKey: PublicKey
  if sig.init(self.extension.signature) and publicKey.init(self.extension.publicKey):
    let msg = makeSignatureMessage(self.pubKeyDer)
    if sig.verify(msg, publicKey):
      return Opt.some(publicKey)

  Opt.none(PublicKey)

proc verify*(self: P2pCertificate, expectedPeerId: PeerId): bool =
  ## Verifies that P2pCertificate is valid and belongs to `expectedPeerId`.
  ##
  ## Parameters:
  ## - `self`: The P2pCertificate.
  ## - `expectedPeerId`: The peer id expected to own the certificate.
  ##
  ## Returns:
  ## `true` if certificate is valid and its identity key matches `expectedPeerId`.

  let key = self.verifiedIdentityKey().valueOr:
    return false

  let actualPeerId = PeerId.init(key).valueOr:
    return false

  actualPeerId == expectedPeerId

when defined(libp2p_testing):
  export parseCertTime
