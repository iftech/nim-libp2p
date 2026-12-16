# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

future.cancel()
if not future.completed():
  cleanup()
  future.cancel()
