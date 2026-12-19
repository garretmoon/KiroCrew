"""The Windows profiles a WSL host mounts, each one more home for the path floor.

WSL mounts each Windows drive through DrvFs with the Windows user's access, so a
Windows profile's credential stores and a native install's data home are files a Linux
process can open. ``paths_targets`` anchors the read+write floor's entries under each
profile listed here, as it does under ``$HOME``. A change to which folders count as such
a home goes here.

``kiro_crew.security.paths`` serves every name defined here, and a patch through it
reaches this module (:mod:`kiro_crew._facade_mirror`). This module reads the resolver in
``paths_resolver``, below it.
"""

from __future__ import annotations

import os
import threading
import time
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FuturesTimeoutError

from .paths_resolver import (
    PathResolutionStalled,
    StallCause,
    _child_budget,
    _stall_prefix,
    path_resolve_executor,
)

#: The Windows system drive's user folders at WSL's default automount root (the one
#: ``chat_folders_paths`` assumes too), listed beside every drive the mount table names.
_WSL_WINDOWS_USERS = "/mnt/c/Users"
#: The mount table that names each Windows drive WSL mounts, wherever it mounts it.
_MOUNTINFO = "/proc/self/mountinfo"

_WSL_LISTING_LOCK = threading.Lock()
#: ``users folder -> (future, missed a deadline)`` of each folder's last pooled listing.
_wsl_listing: dict[  # process-cache-ok: folders in the mount table + listings still running
    str, tuple[Future[tuple[str, ...]], bool]
] = {}


def _wsl_windows_profiles() -> tuple[str, ...]:
    """The Windows profile folders this WSL host mounts, or ``()`` off WSL.

    Each users folder of :func:`_wsl_users_folders` is listed in turn. Under a resolution
    deadline a listing runs on the resolver pool's threads and the caller waits at most
    until that deadline, so a slow mount refuses each decision that waits for it rather
    than holding the event loop. A listing that misses its deadline raises
    :class:`PathResolutionStalled` and stays the one listing in flight for its folder:
    later decisions refuse at once until it returns, so a wedged mount holds one thread
    and costs one deadline. With no deadline a folder is listed on the calling thread.
    Each build of the target set reads the folders again, so a profile created since the
    last build joins the next one; a folder that cannot be read gives no profile to that
    build. Each build drops the finished listing of any folder it does not list.
    """
    # Call-time: sandbox_probe load-imports the sandbox tier lists, which import this package.
    from kiro_crew.sandbox_probe import is_wsl

    if not is_wsl():
        return ()
    folders = _wsl_users_folders()
    with _WSL_LISTING_LOCK:
        for gone in [u for u, p in _wsl_listing.items() if u not in folders and p[0].done()]:
            del _wsl_listing[gone]
    return tuple(sorted(p for u, dev in folders.items() for p in _listed_profiles(u, dev)))


def _wsl_users_folders() -> dict[str, int | None]:
    """The ``Users`` folder of each Windows drive WSL mounts at its root, and the fixed one.

    WSL mounts a drive through DrvFs (type ``drvfs`` on WSL 1, ``9p`` with an
    ``aname=drvfs;...`` option on WSL 2) from its bare drive (``C:`` or ``C:\\``), at a
    point the automount root and the drive letter decide. A drive's subfolder, a bind of
    one and a UNC share mounted the same way are no drive and are never listed. Each
    folder maps to its drive's device as the table records it; the fixed one has none.
    """
    # Call-time: only a WSL host reads the table, through the launcher's one decoder.
    from kiro_crew.sandbox_launcher_program import _unescape_mount_point

    folders: dict[str, int | None] = {}
    try:
        with open(_MOUNTINFO, "rb") as fh:
            rows = [line.split() for line in fh.read().splitlines()]
    except OSError:
        rows = []
    for row in rows:
        # Fields: id, parent, dev, root, mount point, options, tags..., "-", type, source, options.
        tail = row[row.index(b"-", 6) + 1 :] if b"-" in row[6:] else []
        if len(tail) < 3 or row[3] != b"/":
            continue
        fstype, drive = tail[0], _unescape_mount_point(tail[1])
        drvfs = fstype == b"drvfs" or (
            fstype == b"9p" and b"aname=drvfs" in (o.split(b";")[0] for o in tail[2].split(b","))
        )
        major, _, minor = row[2].partition(b":")
        bare = drive[:1].isalpha() and drive[1:] in (b":", b":\\")
        if drvfs and bare and major.isdigit() and minor.isdigit():
            users = os.path.join(os.fsdecode(_unescape_mount_point(row[4])), "Users")
            folders[users] = os.makedev(int(major), int(minor))
    folders[_WSL_WINDOWS_USERS] = None
    return dict(sorted(folders.items()))


def _listed_profiles(users: str, dev: int | None) -> tuple[str, ...]:
    """The profiles in one users folder, bounded as :func:`_wsl_windows_profiles` says."""
    deadline = getattr(_child_budget, "deadline", None)
    if deadline is None:
        try:
            return _profiles_under(users, dev)
        except OSError:
            return ()
    with _WSL_LISTING_LOCK:
        pending = _wsl_listing.get(users)
        if pending is None or pending[0].done():
            pending = (path_resolve_executor().submit(_profiles_under, users, dev), False)
            _wsl_listing[users] = pending
    wait = 0.0 if pending[1] else max(0.0, deadline - time.monotonic())
    try:
        return pending[0].result(timeout=wait)
    except FuturesTimeoutError:
        with _WSL_LISTING_LOCK:
            if _wsl_listing.get(users) is pending:
                _wsl_listing[users] = (pending[0], True)
        raise PathResolutionStalled(
            users, _stall_prefix(users), cause=StallCause.INLINE_TIMEOUT
        ) from None
    except OSError:
        return ()


def _profiles_under(users: str, dev: int | None) -> tuple[str, ...]:
    """Every real folder directly in *users*; a link is no profile. A failed listing raises.

    A *users* off the device *dev* names (a mount over the drive) holds no profile.
    """
    if dev is not None and os.stat(users).st_dev != dev:
        return ()
    with os.scandir(users) as entries:
        return tuple(sorted(e.path for e in entries if e.is_dir(follow_symlinks=False)))
