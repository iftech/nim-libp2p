# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

from ../../libp2p/switch import Switch, mount
from ../../libp2p/protocols/protocol import LPProtocol

static:
  doAssert compiles(default(Switch).mount(default(LPProtocol)))
