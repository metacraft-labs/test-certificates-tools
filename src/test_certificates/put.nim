## Writing a certificate into a store root, atomically (Transport §2.3).
##
## 1. The directories are created as needed. A user root created here is
##    readable and writable by its owner only (``0700``), and so is every
##    directory created below it; record files and the writer lock are
##    ``0600``. Each mode is set on the new entry's descriptor, so the umask
##    cannot narrow it. That holds while the umask leaves the owner read
##    permission (``0377`` included): a new directory is opened, and given
##    its mode, before anything is created in it. A umask that takes the
##    owner's read permission away (``0477``) leaves a new directory that
##    cannot be opened, and the write fails rather than publish with other
##    modes.
## 2. The record is written under a temporary name in the SAME directory,
##    beginning with ``.`` and not ending in ``.toml``.
## 3. It is flushed (``fsync``), then renamed onto its final name.
##
## Two writers share this one path, and differ only in what they do with a
## file already under the name (Transport §2.3):
##
## * ``putCertificate`` (and the ``put`` command, and every other command,
##   hook and notes operation) is a **relay**. This tool relays signatures;
##   it never makes or verifies them. A signed relay replaces an unsigned
##   record, but preserves an existing signed copy.
## * ``putOwnSignedCertificate`` is the **signing writer**, and no command
##   reaches it (Tooling §5). It replaces whatever regular file of its
##   caller's account is under the name.
##
## Relay rules:
## An unsigned record keeps an existing readable, matching record. Malformed,
## unreadable and misnamed existing records are reported and left unchanged.
## The name hashes the payload; the signature block is excluded. The tool does not verify signatures (Tooling §1),
## so "signed" here means a non-empty ``[certificate.signature]`` block. The
## directory of a kept file is touched, so a just-re-tested content does not
## look old to the next prune.
##
## The file written is the record exactly as given, byte for byte: the store
## holds "the certificate as a TOML document" (Transport §2.2), and
## re-rendering it could only lose something a verifier wants.
##
## **Racing a prune (Transport §2.5).** A prune takes a content directory out
## of the store by renaming it aside, then deletes the renamed tree. A writer
## that lost its directory that way finds out in one of two ways: its
## temporary file vanished before the rename (the tree was deleted), or after
## the rename the path no longer leads to the directory it wrote into (it was
## renamed aside). Either way it recreates the directory and retries ONCE,
## which is what §2.5 promises is enough: the retry's directory was created
## after the rename aside, so that prune's deletion cannot reach it.
##
## **The system root (``put --system``).** For a privileged producer with no
## client to return the certificate to. Its partition must already exist
## (created by the producer's installer, with the platform's ownership and
## permissions, Transport §2.3) and be owned by the writing account: a
## partition the user can write is one a privileged write must not enter.
## Every component below the partition is opened with ``O_NOFOLLOW``, so a
## planted symbolic link fails the write rather than redirecting it, and
## directories and files created there take the partition's own permission
## bits (minus execute, for files), so the installer's choice of who may read
## carries down. Windows is not supported for ``--system`` in this release:
## the no-follow guarantee there needs reparse-point handling this package
## does not yet implement, and a write that cannot keep the promise is
## refused rather than attempted.

import std/os
import ./[certificate, layout]

when defined(windows):
  import std/[times, widestrs]
  import ./[directory_identity, windows_owner]
  from std/winlean import BY_HANDLE_FILE_INFORMATION, Handle, getFileInformationByHandle
else:
  import std/posix
  import ./[posix_at, permissions]

type
  PutStepHook* = proc(attempt: int) {.closure, gcsafe.}
    ## A test seam: called with the attempt number (0, then 1 on a retry) at
    ## one named step of a write (``beforeRename``, ``beforeInspect``).
    ## ``nil`` in production.

  WriterRole = enum
    ## Which Transport §2.3 writer a write is. Not exported: the role is
    ## chosen by calling ``putCertificate`` or ``putOwnSignedCertificate``,
    ## never passed in, so no command can turn a relay into a signer.
    relayWriter ## Received the certificate; keeps an existing signed copy.
    signingWriter ## Made the signature it delivers; replaces what is there.

  ExistingRead = tuple[text, problem: string]
    ## The bytes of the file under the name, or why they could not be read.

  PutResult* = object
    ok*: bool
    path*: string ## The record's full path.
    relative*: string ## ``v1/<algorithm>/<digest>/<hash>.toml``.
    signed*: bool
    kept*: bool ## An existing copy was preserved by the relay rule.
    retried*: bool ## The first attempt lost its directory to a prune.
    problem*: string

const
  UserDirMode = 0o700
  UserFileMode = 0o600

proc keepExisting(
    role: WriterRole,
    signed: bool,
    name: StoreName,
    ownerProblem: proc(): string {.closure, gcsafe.},
    readExisting: proc(): ExistingRead {.closure, gcsafe.},
): tuple[keep: bool, problem: string] =
  ## The replace decision, the ONLY place the two writers differ. Called
  ## under the writer lock, once the name is known to hold a regular file
  ## (anything else is refused before this, by both writers).
  ##
  ## * A signing writer replaces the file whatever it holds: unreadable,
  ##   malformed, another payload, or a copy carrying another signature
  ##   (Transport §2.3, "A signing writer may repair such a file"). It
  ##   refuses only a file owned by another account (Tooling §5), and so
  ##   never reads the file.
  ## * A relay keeps an existing signed copy, and an existing unsigned copy
  ##   when what it delivers is unsigned too. It cannot tell a valid
  ##   signature from an invalid one, so a file it cannot read or parse, or
  ##   that holds another payload, is reported and left as it is.
  case role
  of signingWriter:
    (false, ownerProblem())
  of relayWriter:
    let existing = readExisting()
    if existing.problem.len > 0:
      return (false, existing.problem)
    try:
      let parsed = parseCertificate(existing.text)
      if not parsed.ok:
        return (false, "the existing certificate is malformed: " & parsed.problem)
      let oldName = storeNameOf(parsed.certificate)
      if not oldName.ok or oldName.relativePath != name.relativePath:
        return (false, "the existing certificate does not match its store name")
      (not signed or parsed.certificate.isSigned, "")
    except CatchableError as err:
      (false, "could not inspect the existing certificate: " & err.msg)

proc systemPutSupported*(): bool =
  ## Whether ``put --system`` can keep its no-follow promise on this host.
  not defined(windows)

when not defined(windows):
  proc errorText(context: string): string =
    context & ": " & $strerror(errno)

  proc closeFd(fd: cint) =
    if fd >= 0:
      discard posix.close(fd)

  const LockCreateAttempts = 200
    ## With a 1 ms pause between attempts: far longer than the creation
    ## race below lasts, and short enough to fail promptly if it does not end.

  proc openLockFile(
      rootFd: cint, policy: StorePolicy
  ): tuple[fd: cint, problem: string] =
    ## Open, creating it if missing, the root's persistent writer lock.
    ##
    ## The writer that creates the lock sets its mode on the descriptor
    ## (``applyPolicy``): ``open``'s mode argument is narrowed by the umask,
    ## and a lock the umask left without owner write (``0400`` under
    ## ``0277``) could be opened by no later writer. Creation is therefore
    ## exclusive, so a writer knows whether the lock is its own; an existing
    ## lock keeps its mode (Transport §2.3 refuses to repair metadata).
    ##
    ## Two transient failures are retried while ``rootFd`` still names a
    ## directory with a name in the file system:
    ##
    ## * EACCES on an existing lock, which another writer has created and
    ##   not yet given its mode. A lock that stays unwritable fails once the
    ##   attempts run out.
    ## * ENOENT from the creating ``open``. On macOS, when several writers
    ##   create the same lock at once (the first publishers into a new root),
    ##   a losing ``open(O_CREAT)`` has been seen to fail with ENOENT although
    ##   the directory it names exists: CI run 40879149840, two of sixteen
    ##   concurrent publishers. A removed root is a real ENOENT and fails at
    ##   once.
    let flags = O_RDWR or O_NOFOLLOW or O_CLOEXEC or O_NONBLOCK
    for attempt in 1 .. LockCreateAttempts:
      let created =
        openat(rootFd, ".write-lock", flags or O_CREAT or O_EXCL, cint(policy.fileMode))
      if created >= 0:
        let problem = applyPolicy(created, policy, directory = false)
        if problem.len > 0:
          closeFd(created)
          return (cint(-1), problem)
        return (created, "")
      var retry = errno == ENOENT
      if errno == EEXIST:
        let existing = openat(rootFd, ".write-lock", flags)
        if existing >= 0:
          return (existing, "")
        retry = errno == EACCES or errno == ENOENT
      if not retry or attempt == LockCreateAttempts:
        return (cint(-1), errorText("could not open the store writer lock"))
      let savedErrno = errno
      var st: Stat
      if fstat(rootFd, st) != 0 or st.st_nlink == 0:
        errno = savedErrno
        return (cint(-1), errorText("could not open the store writer lock"))
      sleep(1)

  proc flock(fd, operation: cint): cint {.importc, header: "<sys/file.h>".}

  type DirOpen = object
    fd: cint
    problem: string
    vanished: bool ## A component was missing and ``create`` was false.

  proc openChain(
      rootFd: cint,
      rootPath: string,
      components: openArray[string],
      create, noFollow: bool,
      policy: StorePolicy,
  ): DirOpen =
    ## Open ``components`` below ``rootFd`` one at a time, creating missing
    ## ones when ``create``. With ``noFollow``, a symbolic link at any
    ## component is refused.
    var fd = posix.dup(rootFd)
    if fd < 0:
      return DirOpen(fd: -1, problem: errorText("dup"))
    var shown = rootPath
    for comp in components:
      shown = shown / comp
      var flags = O_RDONLY or O_DIRECTORY or O_CLOEXEC
      if noFollow:
        flags = flags or O_NOFOLLOW
      var next = openat(fd, comp.cstring, flags)
      if next < 0 and errno == ENOENT:
        if not create:
          closeFd(fd)
          return
            DirOpen(fd: -1, vanished: true, problem: "'" & shown & "' does not exist")
        var created = true
        if mkdirat(fd, comp.cstring, Mode(policy.dirMode)) != 0:
          if errno != EEXIST:
            let problem = errorText("could not create '" & shown & "'")
            closeFd(fd)
            return DirOpen(fd: -1, problem: problem)
          created = false # another writer made it first
        next = openat(fd, comp.cstring, flags)
        if next >= 0 and created:
          let problem = applyPolicy(next, policy, directory = true)
          if problem.len > 0:
            closeFd(next)
            closeFd(fd)
            return DirOpen(fd: -1, problem: problem)
      if next < 0:
        let savedErrno = errno
        var st: Stat
        if noFollow and fstatat(fd, comp.cstring, st, AT_SYMLINK_NOFOLLOW) == 0 and
            S_ISLNK(st.st_mode):
          closeFd(fd)
          return DirOpen(
            fd: -1,
            problem:
              "refusing to follow the symbolic link at '" & shown &
              "': a write into the system root never follows links (Transport §2.3)",
          )
        errno = savedErrno
        let problem = errorText("could not open '" & shown & "'")
        closeFd(fd)
        return DirOpen(fd: -1, problem: problem)
      if noFollow:
        let problem = checkAccess(next, shown, policy)
        if problem.len > 0:
          closeFd(next)
          closeFd(fd)
          return DirOpen(fd: -1, problem: problem)
      closeFd(fd)
      fd = next
    DirOpen(fd: fd)

  proc sameDirectory(a, b: cint): bool =
    var x, y: Stat
    fstat(a, x) == 0 and fstat(b, y) == 0 and x.st_dev == y.st_dev and
      x.st_ino == y.st_ino

  proc writeAll(fd: cint, bytes: string): bool =
    var written = 0
    while written < bytes.len:
      let n = posix.write(fd, unsafeAddr bytes[written], bytes.len - written)
      if n < 0:
        if errno == EINTR:
          continue
        return false
      written += n
    true

  proc openRoot(
      root: string, system: bool
  ): tuple[fd: cint, policy: StorePolicy, problem: string] =
    ## The root's directory descriptor, and the modes for what is created
    ## below it.
    ##
    ## A user root this call creates is made ``0700`` on its descriptor once
    ## it is open: ``mkdir``'s mode is narrowed by the umask, which would
    ## otherwise decide the root's mode (``0500`` under ``0277``, a root no
    ## writer could create its lock in). An existing root keeps the mode its
    ## owner gave it (Transport §2.3). The root's missing parents are not
    ## part of the store and take the platform's defaults.
    var created = false
    if not system and not dirExists(root):
      try:
        let parent = root.parentDir
        if parent.len > 0 and not dirExists(parent):
          createDir(parent)
        if mkdir(root.cstring, Mode(UserDirMode)) == 0:
          created = true
        elif errno != EEXIST:
          return (
            cint(-1),
            StorePolicy(),
            errorText("could not create the user root '" & root & "'"),
          )
      except OSError as err:
        return (cint(-1), StorePolicy(), err.msg)
    let flags = O_RDONLY or O_DIRECTORY or O_CLOEXEC or (if system: O_NOFOLLOW else: 0)
    let fd = posix.open(root.cstring, flags)
    if fd < 0:
      var st: Stat
      let why =
        if system and lstat(root.cstring, st) == 0 and S_ISLNK(st.st_mode):
          "refusing to follow the symbolic link at the system partition '" & root & "'"
        elif system and errno == ENOENT:
          "the system partition '" & root &
            "' does not exist; its installer must create it"
        else:
          errorText("could not open the store root '" & root & "'")
      return (cint(-1), StorePolicy(), why)
    let checked =
      if system:
        systemPolicy(fd, root)
      else:
        (
          policy: StorePolicy(dirMode: UserDirMode, fileMode: UserFileMode),
          problem: checkOwner(fd, root),
        )
    if checked.problem.len > 0:
      closeFd(fd)
      return (cint(-1), StorePolicy(), checked.problem)
    if created:
      let problem = applyPolicy(fd, checked.policy, directory = true)
      if problem.len > 0:
        closeFd(fd)
        return (cint(-1), StorePolicy(), problem)
    (fd, checked.policy, "")

  proc writeRecord(
      root: string,
      name: StoreName,
      bytes: string,
      signed, system: bool,
      role: WriterRole,
      hook: PutStepHook,
      inspectHook: PutStepHook,
  ): PutResult =
    result.relative = name.relativePath
    result.path = root / toNative(result.relative)
    result.signed = signed
    let components = [LayoutVersion, name.algorithm, name.digest]
    let fileName = name.payloadSha256 & RecordSuffix
    for attempt in 0 .. 1:
      result.retried = attempt > 0
      let opened = openRoot(root, system)
      if opened.fd < 0:
        result.problem = opened.problem
        return
      let rootFd = opened.fd
      defer:
        closeFd(rootFd)
      # Reject an unsafe existing chain before even creating the lock file.
      # Missing directories are created only after writers are serialized.
      if system:
        let checkedChain = openChain(
          rootFd, root, components, create = false, noFollow = true, opened.policy
        )
        if checkedChain.fd >= 0:
          closeFd(checkedChain.fd)
        elif not checkedChain.vanished:
          result.problem = checkedChain.problem
          return
      # Every writer, including a signer, locks this persistent root file.
      # Never unlink it: waiters must continue to name the same inode.
      let (lockFd, lockOpenProblem) = openLockFile(rootFd, opened.policy)
      if lockFd < 0:
        result.problem = lockOpenProblem
        return
      defer:
        closeFd(lockFd)
      var lockStat: Stat
      if fstat(lockFd, lockStat) != 0 or not S_ISREG(lockStat.st_mode):
        result.problem = "the store writer lock is not a regular file"
        return
      let lockProblem =
        checkAccess(lockFd, root / ".write-lock", opened.policy, requireRead = false)
      if lockProblem.len > 0:
        result.problem = lockProblem
        return
      while flock(lockFd, 2) != 0: # LOCK_EX, common to Linux and BSD/macOS
        if errno != EINTR:
          result.problem = errorText("could not lock the store writer lock")
          return
      let chain = openChain(
        rootFd, root, components, create = true, noFollow = system, opened.policy
      )
      if chain.fd < 0:
        result.problem = chain.problem
        return
      let dirFd = chain.fd
      defer:
        closeFd(dirFd)

      # Whether the directory we hold is still the one the path leads to.
      proc stillInStore(): bool =
        let again = openChain(
          rootFd, root, components, create = false, noFollow = system, opened.policy
        )
        if again.fd < 0:
          return false
        result = sameDirectory(again.fd, dirFd)
        closeFd(again.fd)

      var st: Stat
      let exists = fstatat(dirFd, fileName.cstring, st, AT_SYMLINK_NOFOLLOW) == 0
      if not exists and errno != ENOENT:
        result.problem = errorText("could not inspect the existing certificate")
        return
      if exists and not S_ISREG(st.st_mode):
        result.problem = "the existing certificate is not a regular file"
        return
      if exists:
        if inspectHook != nil:
          inspectHook(attempt)
        let shown = result.path
        let existingUid = st.st_uid
        let (keep, problem) = keepExisting(
          role,
          signed,
          name,
          ownerProblem = proc(): string =
            if existingUid != geteuid():
              "the existing certificate '" & shown & "' is owned by uid " & $existingUid &
                ", not by this account (uid " & $geteuid() & "); refusing to replace it"
            else:
              "",
          readExisting = proc(): ExistingRead =
            let existingFd =
              openat(dirFd, fileName.cstring, O_RDONLY or O_NOFOLLOW or O_CLOEXEC)
            if existingFd < 0:
              return ("", errorText("could not inspect the existing certificate"))
            var existing: File
            if not open(existing, FileHandle(existingFd), fmRead):
              closeFd(existingFd)
              return ("", "could not read the existing certificate")
            try:
              result = (existing.readAll(), "")
            except CatchableError as err:
              result = ("", "could not inspect the existing certificate: " & err.msg)
            finally:
              existing.close(),
        )
        if problem.len > 0:
          # A judgement of a file that left the store with its directory
          # (a prune took it after it was found) is about nothing the store
          # holds: Transport §2.5's one retry, as for every other loss of
          # the directory. While the directory is still the store's, the
          # problem is the stored file's and is reported.
          if not stillInStore():
            if attempt == 0:
              continue
            result.problem =
              "the content directory disappeared twice while it was written"
            return
          result.problem = problem
          return
        if keep:
          discard futimens(dirFd, nil)
          if stillInStore():
            result.ok = true
            result.kept = true
            return
          if attempt == 0:
            continue
          result.problem =
            "the content directory disappeared twice while it was written"
          return

      let temporary = temporaryName(fileName)
      let tfd = openat(
        dirFd,
        temporary.cstring,
        O_WRONLY or O_CREAT or O_EXCL or O_NOFOLLOW or O_CLOEXEC,
        cint(opened.policy.fileMode),
      )
      if tfd < 0:
        if errno == ENOENT and attempt == 0:
          continue # the directory was removed under us
        result.problem = errorText(
          "could not create a temporary file in '" & result.path.parentDir & "'"
        )
        return
      let permissionProblem = applyPolicy(tfd, opened.policy, directory = false)
      var ok = permissionProblem.len == 0 and writeAll(tfd, bytes) and fsync(tfd) == 0
      let writeProblem =
        if ok:
          ""
        elif permissionProblem.len > 0:
          permissionProblem
        else:
          errorText("could not write '" & temporary & "'")
      if posix.close(tfd) != 0 and ok:
        ok = false
      if not ok:
        discard unlinkat(dirFd, temporary.cstring, 0)
        result.problem =
          if writeProblem.len > 0:
            writeProblem
          else:
            errorText("could not close '" & temporary & "'")
        return
      if hook != nil:
        hook(attempt)
      if renameat(dirFd, temporary.cstring, dirFd, fileName.cstring) != 0:
        let savedErrno = errno
        discard unlinkat(dirFd, temporary.cstring, 0)
        if savedErrno == ENOENT and attempt == 0:
          continue # the temporary file vanished: a prune deleted the tree
        errno = savedErrno
        result.problem =
          errorText("could not rename the record into place at '" & result.path & "'")
        return
      discard fsync(dirFd) # durability of the rename; best effort
      if stillInStore():
        result.ok = true
        return
      if attempt == 0:
        continue
      result.problem = "the content directory disappeared twice while it was written"
      return

else:
  proc createFileW(
    path: WideCString,
    access, share: uint32,
    security: pointer,
    creation, flags: uint32,
    templateHandle: int,
  ): int {.stdcall, dynlib: "kernel32", importc: "CreateFileW".}

  proc closeHandle(
    handle: int
  ): int32 {.stdcall, dynlib: "kernel32", importc: "CloseHandle".}

  proc getLastError(): uint32 {.stdcall, dynlib: "kernel32", importc: "GetLastError".}

  proc directoryIdentity(dir: string): string =
    ## The volume serial number and file index of ``dir``; "" when there is
    ## none. Its own handle, closed on every path: ``std/os.getFileInfo``
    ## leaves its handle open when ``GetFileInformationByHandle`` fails. No
    ## access rights and every share mode, so the handle never stands in a
    ## prune's way; ``FILE_FLAG_BACKUP_SEMANTICS``, which a directory needs.
    ## https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfileinformationbyhandle
    const
      ShareAll = 0x7'u32 # FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
      OpenExisting = 3'u32
      BackupSemantics = 0x02000000'u32
    let handle = createFileW(
      newWideCString(extendedPath(dir)),
      0,
      ShareAll,
      nil,
      OpenExisting,
      BackupSemantics,
      0,
    )
    if handle == -1:
      return ""
    defer:
      discard closeHandle(handle)
    var info: BY_HANDLE_FILE_INFORMATION
    if getFileInformationByHandle(Handle(handle), addr info) == 0:
      return ""
    $info.dwVolumeSerialNumber & ":" & $info.nFileIndexHigh & ":" & $info.nFileIndexLow

  proc writeRecord(
      root: string,
      name: StoreName,
      bytes: string,
      signed, system: bool,
      role: WriterRole,
      hook: PutStepHook,
      inspectHook: PutStepHook,
  ): PutResult =
    ## Path-based: Windows has no ``openat``. Only the user root is written
    ## here (see ``systemPutSupported``).
    result.relative = name.relativePath
    result.path = root / toNative(result.relative)
    result.signed = signed
    let dir = result.path.parentDir
    try:
      createDirTree(root)
    except OSError as err:
      result.problem = "could not create the store root: " & err.msg
      return
    let ownerProblem = checkUserRootOwner(root)
    if ownerProblem.len > 0:
      result.problem = ownerProblem
      return
    var lockHandle: int
    while true:
      lockHandle = createFileW(
        newWideCString(extendedPath(root / ".write-lock")),
        0xC0000000'u32,
        0,
        nil,
        4,
        0x80,
        0,
      )
      if lockHandle != -1:
        break
      let code = getLastError()
      if code != 32: # ERROR_SHARING_VIOLATION: another writer owns it.
        result.problem = "could not open the store writer lock: Windows error " & $code
        return
      sleep(10)
    defer:
      discard closeHandle(lockHandle)
    for attempt in 0 .. 1:
      result.retried = attempt > 0
      try:
        createDirTree(dir)
      except OSError as err:
        result.problem = "could not create '" & dir & "': " & err.msg
        return
      # Which directory this attempt writes into, to tell it from one a
      # producer recreated at the same path after a prune moved it aside.
      let identity = directoryIdentity(dir)
      var keep = false
      let target = extendedPath(result.path)
      if symlinkExists(target) or dirExists(target):
        # Never followed or replaced, by either writer: the POSIX writer's
        # "not a regular file". symlinkExists does not follow the link.
        result.problem = "the existing certificate is not a regular file"
        return
      if fileExists(target):
        if inspectHook != nil:
          inspectHook(attempt)
        var problem: string
        (keep, problem) = keepExisting(
          role,
          signed,
          name,
          ownerProblem = proc(): string =
            checkOwnedByCaller(target, "the existing certificate"),
          readExisting = proc(): ExistingRead =
            try:
              (readFile(target), "")
            except CatchableError as err:
              ("", "could not inspect the existing certificate: " & err.msg),
        )
        if problem.len > 0:
          # As on POSIX: a judgement of a file whose directory has left the
          # store costs one retry; otherwise the problem is reported.
          if directoryLeftStore(identity, directoryIdentity(dir)):
            if attempt == 0:
              continue
            result.problem =
              "the content directory disappeared twice while it was written"
            return
          result.problem = problem
          return
      if keep:
        try:
          setLastModificationTime(extendedPath(dir), getTime())
        except OSError:
          discard
        # The kept copy counts only if its directory is still the store's.
        if not directoryLeftStore(identity, directoryIdentity(dir)):
          result.ok = true
          result.kept = true
          return
        if attempt == 0:
          continue
        result.problem = "the content directory disappeared twice while it was written"
        return
      let temporary = dir / temporaryName(result.path.extractFilename)
      var created = false
      try:
        var f: File
        if not open(f, extendedPath(temporary), fmWrite):
          raise newException(IOError, "cannot open '" & temporary & "'")
        created = true
        try:
          f.write(bytes)
          f.flushFile()
        finally:
          f.close()
        if hook != nil:
          hook(attempt)
        # MoveFileExW with MOVEFILE_REPLACE_EXISTING: an atomic replace
        # within one volume.
        moveFile(extendedPath(temporary), extendedPath(result.path))
      except CatchableError as err:
        # Transport §2.5: a prune that took the directory costs one retry.
        # It shows as the temporary file gone with the moved tree, or as a
        # different directory at the path, which another producer recreated.
        # Whether the path exists says neither: a recreated directory exists.
        let lost =
          (created and not fileExists(extendedPath(temporary))) or
          directoryLeftStore(identity, directoryIdentity(dir))
        try:
          removeFile(extendedPath(temporary))
        except CatchableError:
          discard
        if attempt == 0 and lost:
          continue
        result.problem = "could not write '" & result.path & "': " & err.msg
        return
      # The rename landed, but a prune may have moved the directory aside
      # just before it, so the record is in a tree that left the store: the
      # POSIX writer's ``stillInStore`` check, by identity.
      if not directoryLeftStore(identity, directoryIdentity(dir)):
        result.ok = true
        return
      if attempt == 0:
        continue
      result.problem = "the content directory disappeared twice while it was written"
      return

proc writeAs(
    role: WriterRole,
    root: string,
    bytes: string,
    system: bool,
    beforeRename, beforeInspect: PutStepHook,
): PutResult =
  ## The one writer behind both entry points: name the certificate, then
  ## write it as ``role``.
  if root.len == 0:
    return PutResult(problem: "no store root to write to")
  if system and not systemPutSupported():
    return PutResult(
      problem:
        "`put --system` is not supported on this platform: writing a system " &
        "partition without following links is not implemented here (Transport §2.3)"
    )
  let parsed = parseCertificate(bytes)
  if not parsed.ok:
    return
      PutResult(problem: "not a certificate this store can name: " & parsed.problem)
  if role == signingWriter and not parsed.certificate.isSigned:
    return PutResult(
      problem:
        "putOwnSignedCertificate delivers only a signed certificate (a non-empty " &
        "signature algorithm and value, Transport §2.3); this one is not signed"
    )
  let name = storeNameOf(parsed.certificate)
  if not name.ok:
    return PutResult(problem: name.problem)
  writeRecord(
    root, name, bytes, parsed.certificate.isSigned, system, role, beforeRename,
    beforeInspect,
  )

proc putCertificate*(
    root: string,
    bytes: string,
    system = false,
    beforeRename: PutStepHook = nil,
    beforeInspect: PutStepHook = nil,
): PutResult =
  ## Parse ``bytes`` as a certificate and write it under its Transport §2.2
  ## name in ``root`` (a user root, or with ``system`` a system partition),
  ## as a relay (Transport §2.3): an existing signed copy is kept.
  ##
  ## ``beforeRename`` and ``beforeInspect`` are test seams, ``nil`` in
  ## production, called with the attempt number (0, then 1 on the retry):
  ## ``beforeRename`` once the temporary file is written and flushed, just
  ## before the rename; ``beforeInspect`` when a file is found under the
  ## name, before it is judged (read by a relay, its owner checked by the
  ## signing writer).
  writeAs(relayWriter, root, bytes, system, beforeRename, beforeInspect)

proc putOwnSignedCertificate*(
    root: string,
    bytes: string,
    system = false,
    beforeRename: PutStepHook = nil,
    beforeInspect: PutStepHook = nil,
): PutResult =
  ## Write a certificate whose signature the CALLER made, as Transport §2.3's
  ## signing writer (Tooling §5): it replaces the file under the name.
  ##
  ## **Only the process that made the signature calls this.** A client of a
  ## signing daemon is a relay, even when it is the framework's own test
  ## runner, and uses ``putCertificate``: a relay that called this could
  ## replace a good stored signature with a bad one, since it cannot tell
  ## the two apart. That is why it is a call of its own rather than an
  ## option of put, and why no command, hook or notes operation reaches it.
  ##
  ## ``bytes`` is the certificate itself, never a path: there is no file or
  ## standard-input form. A certificate that is not signed (a non-empty
  ## signature ``algorithm`` and ``value``) is refused and nothing is
  ## written.
  ##
  ## It replaces the existing file even when that file cannot be read or
  ## parsed, or holds another payload. It replaces only a regular file owned
  ## by the caller's account: a symbolic link, a directory or a file owned by
  ## another account is refused and left unchanged. Everything else is
  ## ``putCertificate``'s: the same ``.write-lock``, the same atomic write and
  ## modes, the same retry after a prune, and in a system partition every
  ## check a relay makes. ``beforeRename`` and ``beforeInspect`` are the same
  ## test seams as ``putCertificate``'s; ``beforeInspect`` comes before the
  ## owner check, the one judgement this writer makes of a stored file.
  writeAs(signingWriter, root, bytes, system, beforeRename, beforeInspect)

proc putFile*(root, path: string, system = false): PutResult =
  ## ``putCertificate`` over a file's contents.
  var bytes: string
  try:
    bytes = readFile(path)
  except IOError as err:
    return PutResult(problem: "could not read '" & path & "': " & err.msg)
  except OSError as err:
    return PutResult(problem: "could not read '" & path & "': " & err.msg)
  result = putCertificate(root, bytes, system)
  if not result.ok:
    result.problem = path & ": " & result.problem
