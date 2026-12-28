## The file access ``ContentIdHost()`` uses in a native build: ``std/os`` and
## ``std/tempfiles``, on this process's filesystem. A JavaScript build does
## not import this module; its host supplies every field.

import std/[os, tempfiles, times]
import ./content_host

proc defaultContentIdFiles*(): ContentIdFiles =
  ## The file access ``ContentIdHost()`` uses: ``std/os`` and
  ## ``std/tempfiles``, on this process's filesystem.
  ContentIdFiles(
    createTempDir: proc(prefix, suffix: string): string =
      createTempDir(prefix, suffix),
    removeDir: proc(path: string) =
      removeDir(path),
    fileExists: proc(path: string): bool =
      fileExists(path),
    dirExists: proc(path: string): bool =
      dirExists(path),
    symlinkExists: proc(path: string): bool =
      symlinkExists(path),
    copyFile: proc(source, dest: string) =
      copyFile(source, dest),
    setModificationTime: proc(path: string, unixSeconds: int64) =
      setLastModificationTime(path, fromUnix(unixSeconds)),
  )
