# Positive: a completed guard around cancellation is redundant.
if not future.completed():
  future.cancel()

# Positive: completed can also be called without parentheses.
if not future.completed:
  future.cancel()

# Positive but suppressed: the finding is located on the if statement.
if not future.completed(): #nolint
  future.cancel()

# Negative: unconditional cancellation needs no guard.
future.cancel()

# Negative: the guard also protects work before cancellation.
if not future.completed():
  cleanup()
  future.cancel()

# Negative: the guard also protects work after cancellation.
if not future.completed():
  future.cancel()
  cleanup()
