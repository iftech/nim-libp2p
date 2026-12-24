# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import metrics
import ../../utils/linked_metrics

export metrics

# Message metrics
declarePublicCounter cd_messages_sent, "service discovery messages sent", ["type"]
declarePublicCounter cd_messages_received,
  "service discovery messages received", ["type"]
declarePublicCounter cd_message_sent_bytes,
  "service discovery message bytes sent", ["type"]
declareLegacyMetric(cd_message_sent_bytes, "cd_message_bytes_sent")

declarePublicCounter cd_message_received_bytes,
  "service discovery message bytes received", ["type"]
declareLegacyMetric(cd_message_received_bytes, "cd_message_bytes_received")

declarePublicHistogram cd_message_duration_ms,
  "service discovery request round trip duration in milliseconds for received responses",
  ["type"],
  buckets = [10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0]
declarePublicHistogram cd_message_duration_seconds,
  "service discovery request round trip duration in seconds for received responses",
  ["type"],
  buckets = [0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]

# Registration metrics
declarePublicCounter cd_register_responses,
  "registration responses received", ["status"]
declarePublicCounter cd_register_requests, "registration requests handled", ["status"]

# Lookup metrics
declarePublicCounter cd_lookup_requests, "service lookup requests initiated"
declarePublicCounter cd_lookup_peers_found, "peers found during service lookup"

# Provider discovery latency metrics
const DiscoveryLatencyBuckets =
  [0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0]

const LegacyDiscoveryLatencyBuckets = [
  50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 30000.0, 60000.0,
  120000.0, 300000.0,
]

declarePublicHistogram cd_provider_discovery_ms,
  "milliseconds between the registration of an interest in a service and the discovery of one of its providers",
  buckets = LegacyDiscoveryLatencyBuckets
declarePublicHistogram cd_first_provider_discovery_ms,
  "milliseconds between the registration of an interest in a service and the discovery of its first provider",
  buckets = LegacyDiscoveryLatencyBuckets

declarePublicHistogram cd_provider_discovery_seconds,
  "seconds between the registration of an interest in a service and the discovery of one of its providers",
  buckets = DiscoveryLatencyBuckets
declarePublicHistogram cd_first_provider_discovery_seconds,
  "seconds between the registration of an interest in a service and the discovery of its first provider",
  buckets = DiscoveryLatencyBuckets

# Registrar cache metrics
declarePublicGauge cd_registrar_cache_ads, "total advertisements in registrar cache"
declarePublicGauge cd_registrar_cache_services, "number of services in registrar cache"
declarePublicCounter cd_registrar_ads_expired,
  "advertisements expired from registrar cache"

# Service routing tables metrics
declarePublicGauge cd_service_tables_count, "number of service routing tables"
declarePublicGauge cd_service_table_peers, "total peers across all service tables"
declarePublicCounter cd_service_table_insertions,
  "peer insertions into service routing tables"

# IpTree metrics
declarePublicGauge cd_iptree_total_ips,
  "total IP entries currently tracked in the IP tree (counts repeat inserts of the same address, not distinct addresses)"

# Advertiser metrics
declarePublicGauge cd_advertiser_pending_actions,
  "pending registration actions in queue"
declarePublicCounter cd_advertiser_actions_executed, "registration actions executed"
declarePublicCounter cd_advertiser_services_added, "services added for advertisement"
declarePublicCounter cd_advertiser_services_removed,
  "services removed from advertisement"
