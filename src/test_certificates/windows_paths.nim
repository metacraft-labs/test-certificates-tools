## Windows path facts the working-tree guard needs (``tree_guard``): the
## final path of an existing file or directory, with every symbolic link and
## junction resolved, and whether a directory compares the names in it with
## regard to case.
##
## Both open the object with ``FILE_FLAG_BACKUP_SEMANTICS``, which a
## directory needs, and without ``FILE_FLAG_OPEN_REPARSE_POINT``, so the
## handle is to the object a link or junction leads to.
## https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew
import std/strutils

proc dosPath*(final: string): string =
  ## A path as ``GetFinalPathNameByHandleW`` gives it (``VOLUME_NAME_DOS``),
  ## without the ``\\?\`` prefix it always carries: ``\\?\C:\x`` is
  ## ``C:\x``, and ``\\?\UNC\server\share\x`` is ``\\server\share\x``.
  ## Pure and defined on every platform, so it is tested everywhere.
  if final.startsWith(r"\\?\UNC\"):
    r"\\" & final[8 ..^ 1]
  elif final.startsWith(r"\\?\"):
    final[4 ..^ 1]
  else:
    final

when defined(windows):
  import std/[os, widestrs, winlean]

  const
    FileReadAttributes = DWORD(0x80)
    ShareAll = DWORD(7) # FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    OpenExisting = DWORD(3)
    BackupSemantics = DWORD(0x02000000)
    FileCaseSensitiveInfo = DWORD(23) # FILE_INFO_BY_HANDLE_CLASS
    CaseSensitiveDirFlag = 1'u32 # FILE_CS_FLAG_CASE_SENSITIVE_DIR

  type FileCaseSensitiveInformation = object ## FILE_CASE_SENSITIVE_INFO
    flags: uint32

  proc pathsCreateFile(
    name: WideCString,
    access, sharing: DWORD,
    security: pointer,
    creation, flags: DWORD,
    templateFile: Handle,
  ): Handle {.stdcall, dynlib: "kernel32", importc: "CreateFileW".}

  proc pathsGetFinalPathNameByHandle(
    handle: Handle, buffer: WideCString, size, flags: DWORD
  ): DWORD {.stdcall, dynlib: "kernel32", importc: "GetFinalPathNameByHandleW".}
    ## https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew

  proc pathsGetFileInformationByHandleEx(
    handle: Handle, class: DWORD, buffer: pointer, size: DWORD
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "GetFileInformationByHandleEx".}
    ## https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getfileinformationbyhandleex

  proc openExisting(path: string): Handle =
    pathsCreateFile(
      newWideCString(path),
      FileReadAttributes,
      ShareAll,
      nil,
      OpenExisting,
      BackupSemantics,
      Handle(0),
    )

  proc finalPath*(path: string): tuple[ok: bool, path, problem: string] =
    ## ``path``, which must exist, with every link and junction resolved.
    let handle = openExisting(path)
    if handle == INVALID_HANDLE_VALUE:
      return (false, "", "could not open '" & path & "': " & osErrorMsg(osLastError()))
    defer:
      discard closeHandle(handle)
    var size = DWORD(512)
    while true:
      var buffer = newWideCString(size.int)
      let n = pathsGetFinalPathNameByHandle(handle, buffer, size, 0)
      if n == 0:
        return
          (false, "", "could not resolve '" & path & "': " & osErrorMsg(osLastError()))
      if n < size:
        return (true, dosPath($buffer), "")
      size = n + 1 # n is the size needed, terminator included

  proc directoryCaseSensitive*(dir: string): tuple[known, sensitive: bool] =
    ## Whether ``dir`` has per-directory case sensitivity set
    ## (``FILE_CS_FLAG_CASE_SENSITIVE_DIR``). ``known`` is false when it could
    ## not be asked: the directory cannot be opened, or the file system or
    ## Windows version does not answer the query.
    let handle = openExisting(dir)
    if handle == INVALID_HANDLE_VALUE:
      return (false, false)
    defer:
      discard closeHandle(handle)
    var info: FileCaseSensitiveInformation
    if pathsGetFileInformationByHandleEx(
      handle, FileCaseSensitiveInfo, addr info, DWORD(sizeof(info))
    ) == 0:
      return (false, false)
    (true, (info.flags and CaseSensitiveDirFlag) != 0)
