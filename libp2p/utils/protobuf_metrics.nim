# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

when defined(libp2p_protobuf_metrics):
  import metrics
  import ./linked_metrics
  export metrics

  declarePublicCounter(
    libp2p_protobuf_received_bytes, "protobuf bytes received", labels = ["kind"]
  )
  declareLegacyMetric(libp2p_protobuf_received_bytes, "libp2p_protobuf_bytes_received")


  declarePublicCounter(
    libp2p_protobuf_sent_bytes, "protobuf bytes sent", labels = ["kind"]
  )
  declareLegacyMetric(libp2p_protobuf_sent_bytes, "libp2p_protobuf_bytes_sent")


  declarePublicCounter(
    libp2p_protobuf_messages_received, "protobuf messages received", labels = ["kind"]
  )
  declarePublicCounter(
    libp2p_protobuf_messages_sent, "protobuf messages sent", labels = ["kind"]
  )
