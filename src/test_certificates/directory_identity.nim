## The Windows writer's decision whether the content directory it wrote into
## has left the store (Transport §2.5). Internal: ``put`` imports it, the
## package module does not re-export it, and ``tests/t_prune.nim`` imports it
## directly. Pure and defined on every platform, so the decision is tested
## everywhere while the writer that uses it runs only on Windows.

proc directoryLeftStore*(written, current: string): bool =
  ## ``written`` is the content directory's identity (volume and file index)
  ## when the attempt began, ``current`` the identity of whatever is at its
  ## path now, "" for nothing. Gone, or a different directory a producer
  ## recreated at the same path, means a prune moved it aside, and the writer
  ## retries once. An identity that could not be read at the start decides
  ## nothing (false), so an unreadable one cannot make every attempt look
  ## lost. The POSIX writer compares the directory it holds open instead
  ## (``stillInStore`` in ``put``).
  written.len > 0 and current != written
