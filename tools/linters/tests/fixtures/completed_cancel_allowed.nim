future.cancel()
if not future.completed():
  cleanup()
  future.cancel()
