# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import chronos/streams/tlsstream, stew/byteutils, times
import ../../libp2p/[crypto/crypto, peerid, transports/tls/certificate]

var
  rngSingleton {.threadvar.}: Rng
  randomPrivateKeyCount {.threadvar.}: int

rngSingleton = newRng()

const DefaultTlsCertValidToUnix* = 67090165200
  ## The default `validTo` used by `generateX509` (4096-01-01T13:00:00Z).

proc getRng(): Rng =
  rngSingleton

template rng*(): Rng =
  getRng()

proc random*(T: typedesc[PrivateKey], scheme: PKScheme): PrivateKey =
  ## A fresh private key of the requested scheme using the shared test rng.
  PrivateKey.random(scheme, rng()).expect("the rng produces a valid private key") #nolint

proc randomKeyScheme(): PKScheme =
  ## Select RSA every 100 calls and otherwise cycle through inexpensive schemes.
  const schemes = SupportedSchemes - {PKScheme.RSA}
  when schemes.card == 0:
    raiseAssert "no inexpensive private key scheme is supported"
  else:
    randomPrivateKeyCount = (randomPrivateKeyCount + 1) mod (100 * schemes.card)
    when supported(PKScheme.RSA):
      if randomPrivateKeyCount mod 100 == 0:
        return PKScheme.RSA
    let target = randomPrivateKeyCount mod schemes.card
    var index = 0
    for scheme in schemes:
      if index == target:
        return scheme
      inc index
    raiseAssert "supported private key scheme must exist"

proc random*(T: typedesc[PrivateKey]): PrivateKey =
  ## Generate a fresh key using a selected supported scheme.
  PrivateKey.random(randomKeyScheme())

proc random*(T: typedesc[KeyPair]): KeyPair =
  ## Generate a key pair using the same scheme selection as private keys.
  let seckey = PrivateKey.random()
  KeyPair(seckey: seckey, pubkey: seckey.getPublicKey().expect("valid public key"))

proc random*(T: typedesc[KeyPair], scheme: PKScheme): KeyPair =
  ## Generate a key pair using the requested scheme.
  let seckey = PrivateKey.random(scheme)
  KeyPair(seckey: seckey, pubkey: seckey.getPublicKey().expect("valid public key"))

proc random*(T: typedesc[PeerId]): PeerId =
  ## A random peer id drawn from the shared test rng.
  PeerId.random(rng()).expect("the rng produces a valid peer id") #nolint

proc random*(T: typedesc[PeerId], count: int): seq[PeerId] =
  ## `count` random peer ids drawn from the shared test rng.
  PeerId.random(count.uint, rng()).expect("the rng produces valid peer ids") #nolint

proc tlsCertGenerator*(
    kp: Opt[KeyPair] = Opt.none(KeyPair)
): (TLSPrivateKey, TLSCertificate) {.gcsafe, raises: [].} =
  try:
    let keyPair = kp.valueOr:
      KeyPair.random()
    let certX509 = generateX509(keyPair, encodingFormat = EncodingFormat.PEM)

    let secureKey = TLSPrivateKey.init(string.fromBytes(certX509.privateKey))
    let secureCert = TLSCertificate.init(string.fromBytes(certX509.certificate))

    (secureKey, secureCert)
  except TLSStreamProtocolError, TLSCertificateError:
    raiseAssert "should not happen"

proc tlsCertPemGenerator*(
    validTo: Time = fromUnix(DefaultTlsCertValidToUnix)
): string {.gcsafe, raises: [].} =
  ## The certificate as a server hands it over, before `TLSCertificate.init`.
  try:
    let keyPair = KeyPair.random()
    let certX509 = generateX509(
      keyPair, validTo = validTo, encodingFormat = EncodingFormat.PEM
    ).certificate

    string.fromBytes(certX509)
  except TLSCertificateError:
    raiseAssert "should not happen"
