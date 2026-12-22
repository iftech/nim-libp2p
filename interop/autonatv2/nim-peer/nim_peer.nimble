version = "0.1.0"
author = "Status Research & Development Gmb"
description = "AutoNATv2 peer for interop testing"
license = "MIT"
srcDir = "src"
bin = @["nim_peer"]

# Dependencies

requires "nim >= 2.2.14"
# libp2p is resolved via nimble.paths from the project root
