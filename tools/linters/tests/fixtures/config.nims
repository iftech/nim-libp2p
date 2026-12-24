# The payload check supports a single text sink, not the tests' multi-sink setup.
switch("define", "chronicles_sinks=textlines[dynamic]")
switch("define", "chronicles_runtime_filtering=on")
switch("define", "chronicles_log_level=TRACE")
