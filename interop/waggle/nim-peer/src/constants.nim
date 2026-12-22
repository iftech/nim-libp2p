# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import chronos

const
  EventTimeout* = 20.seconds

  ReconcileScenario* = "reconcile"
  TopologyScenario* = "topology"
  LifecycleScenario* = "lifecycle"
  PressureScenario* = "pressure"

  # Object ID prefixes agreed with rust-peer/src/main.rs.
  RustObjectPrefix* = byte 'R'
  NimObjectPrefix* = byte 'N'

  MetadataOnlyKind* = 0.byte
  PayloadKind* = 1.byte
  EmptyFieldsKind* = 2.byte
  AbsentKind* = 3.byte
  EmptyIdKind* = 4.byte
  FixtureKinds* = MetadataOnlyKind .. EmptyIdKind
