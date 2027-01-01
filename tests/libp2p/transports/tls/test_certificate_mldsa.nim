# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import ../../../../libp2p/crypto/crypto

when supported(PKScheme.MLDSA):
  import results
  import ../../../../libp2p/[transports/tls/certificate, peerid]
  import ../../../tools/[unittest, crypto as cryptoTools]

  suite "Certificate of an ML-DSA identity":
    test "generates, parses and verifies against the peer id":
      let keypair = KeyPair.random(PKScheme.MLDSA, rng()).expect("a key pair")
      let peerId = PeerId.init(keypair.pubkey).tryGet()

      let certX509 = generateX509(keypair, encodingFormat = EncodingFormat.DER)
      let cert = parse(certX509.certificate).get()

      check:
        cert.peerId() == peerId
        cert.publicKey().scheme == PKScheme.MLDSA
        cert.verify(peerId)
        cert.verifiedIdentityKey().isSome
        cert.extension.signature.len == 3309

    test "does not verify against another peer id":
      let keypair = KeyPair.random(PKScheme.MLDSA, rng()).expect("a key pair")
      let other = KeyPair.random(PKScheme.MLDSA, rng()).expect("a key pair")

      let certX509 = generateX509(keypair, encodingFormat = EncodingFormat.DER)
      let cert = parse(certX509.certificate).get()

      check not cert.verify(PeerId.init(other.pubkey).tryGet())

    test "is about 5.2 KB larger than the certificate of an Ed25519 identity":
      let mldsaCert = generateX509(
        KeyPair.random(PKScheme.MLDSA, rng()).expect("a key pair"),
        encodingFormat = EncodingFormat.DER,
      )
      let edCert = generateX509(
        KeyPair.random(PKScheme.Ed25519, rng()).expect("a key pair"),
        encodingFormat = EncodingFormat.DER,
      )
      let growth = mldsaCert.certificate.len - edCert.certificate.len

      # 1,979 - 36 bytes of key, 3,309 - 64 bytes of signature, plus DER lengths.
      # The ECDSA signature on each certificate varies by a few bytes.
      check growth >= 5180 and growth <= 5200
