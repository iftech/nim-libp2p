# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import ../../../libp2p/crypto/crypto as crypto

when supported(PKScheme.MLDSA):
  import stew/byteutils, results
  import
    ../../../libp2p/
      [peerid, peerinfo, protocols/pubsub/rpc/message, protocols/pubsub/rpc/messages]
  import ../../tools/[unittest, crypto as cryptoTools]

  suite "Message signed with an ML-DSA identity":
    const topic = "foobar"

    proc mldsaMessage(): Message =
      let
        key = PrivateKey.random(PKScheme.MLDSA, rng()).expect("a key")
        peer = PeerInfo.newUnsignedPeerInfo(key).get()
      var message = Message.init(peer.peerId, "hello".toBytes(), topic, 1'u64)
      message.signMessage(key).expect("sign message")
      message

    test "signs a message that verifies, and carries the key":
      let msg = mldsaMessage()

      check:
        msg.verify()
        # the peer ID is a hash, so the key has to travel with the message
        msg.key.len == 1979
        msg.signature.len == 3309

    test "rejects changed data":
      var msg = mldsaMessage()
      msg.data = "hellp".toBytes()

      check not msg.verify()

    test "rejects the key of another peer":
      var msg = mldsaMessage()
      msg.key = mldsaMessage().key

      check not msg.verify()

    test "rejects a message without the key":
      var msg = mldsaMessage()
      msg.key = @[]

      check not msg.verify()
