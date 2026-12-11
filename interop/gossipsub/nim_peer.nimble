version = "0.1.0"
author = "Status Research & Development GmbH"
description = "GossipSub interop test binary"
license = "MIT"
bin = @["peer"]

requires "nim >= 2.2.14"
# libp2p is resolved via nimble.paths from the project root
