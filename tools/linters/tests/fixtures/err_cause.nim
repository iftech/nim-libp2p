# Positive: free-form causes, including qualified and named calls.
err("literal")
results.err("detail", "cause")
err(cause = "named")
err(outer = "outer")
err("prefix " & detail)
err(fmt"formatted {detail}")
err(&"interpolated {detail}")
err(("parenthesized"))

# Negative: named causes and details paired with a named cause.
err(NamedCause)
err("detail", NamedCause)
results.err(cause = NamedCause)
err(outer = NamedCause)
other("not an err call")

# Positive but suppressed: the finding is on the string argument's line.
err("suppressed") #nolint
err("detail", "suppressed") #nolint
