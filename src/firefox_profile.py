"""Refresh a dedicated Firefox profile from a regular Firefox profile."""

import contextlib
import os
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path

SYNC_MARKER = ".lmarenabridge-profile-sync"
DEFAULT_SYNC_INTERVAL = 1800

_IGNORED = {
    "lock",
    ".parentlock",
    "parent.lock",
    SYNC_MARKER,
    "cache",
    "cache2",
    "startupCache",
    "shader-cache",
    "temporary",
    "sessionstore.jsonlz4",
    "sessionstore-backups",
    "datareporting",
    "minidumps",
    "saved-telemetry-pings",
    "crashes",
}
_SQLITE_SIDECARS = ("-wal", "-shm", "-journal")


@contextlib.contextmanager
def firefox_profile_lock(profile_dir: Path):
    """Keep the sync helper and bridge browser from using the copy simultaneously."""
    profile_dir.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_path = profile_dir.parent / f".{profile_dir.name}.bridge-lock"
    with lock_path.open("a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt

                if lock.tell() == 0:
                    lock.write(b"\0")
                    lock.flush()
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError("The bridge Firefox profile is currently in use.") from exc
        yield


def _ignore_profile_files(directory: str, names: list[str]) -> list[str]:
    return [
        name
        for name in names
        if name in _IGNORED
        or name.endswith(_SQLITE_SIDECARS)
        or (Path(directory) / name).is_symlink()
    ]


def _file_signature(path: Path) -> tuple | None:
    try:
        stat = path.stat()
        return stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns
    except FileNotFoundError:
        return None


def _copy_profile_file(source: str, destination: str) -> None:
    src, dst = Path(source), Path(destination)
    if src.suffix not in (".sqlite", ".db"):
        try:
            shutil.copy2(src, dst)
        except FileNotFoundError:
            # Firefox can remove temporary files during the snapshot.
            dst.unlink(missing_ok=True)
        return

    # Firefox may hold an exclusive SQLite lock. Copy the database and its WAL or
    # rollback journal together, retrying if any of them changed during the copy.
    files = [src, Path(f"{src}-wal"), Path(f"{src}-journal")]
    for _ in range(5):
        before = [_file_signature(path) for path in files]
        if before[0] is None:
            for path in files:
                (dst.parent / path.name).unlink(missing_ok=True)
            return
        try:
            for path, signature in zip(files, before, strict=True):
                target = dst.parent / path.name
                if signature is None:
                    target.unlink(missing_ok=True)
                else:
                    shutil.copy2(path, target)
        except FileNotFoundError:
            continue
        if before == [_file_signature(path) for path in files]:
            return
        time.sleep(0.05)
    raise RuntimeError(f"Firefox database kept changing during snapshot: {src.name}")


def is_synced_profile(profile_dir: Path, source_dir: Path) -> bool:
    """Check whether the directory was created by this helper for the source profile."""
    marker = profile_dir / SYNC_MARKER
    return marker.is_file() and marker.read_text() == str(source_dir.resolve())


def sync_firefox_profile(config: dict, profile_dir: Path, *, force: bool = False) -> bool:
    """Create or refresh the managed copy. The caller must hold its profile lock."""
    source_dir = Path(config["firefox_profile_source_dir"]).expanduser().resolve()
    profile_dir = profile_dir.expanduser().resolve()
    if not source_dir.is_dir():
        raise FileNotFoundError(f"Firefox source profile does not exist: {source_dir}")
    if (
        source_dir == profile_dir
        or source_dir in profile_dir.parents
        or profile_dir in source_dir.parents
    ):
        raise ValueError("Firefox source and managed copy must be separate directories.")

    interval = float(config.get("firefox_profile_sync_interval_seconds", DEFAULT_SYNC_INTERVAL))
    marker = profile_dir / SYNC_MARKER
    if profile_dir.exists():
        if not is_synced_profile(profile_dir, source_dir):
            raise ValueError("Refusing to replace a Firefox profile that is not a managed copy.")
        if not force and (interval <= 0 or time.time() - marker.stat().st_mtime < interval):
            return False

    # Build and validate the new snapshot before replacing the previous usable copy.
    temporary = Path(tempfile.mkdtemp(prefix=".profile-sync-", dir=profile_dir.parent))
    snapshot = temporary / "snapshot"
    previous = temporary / "previous"
    replaced = False
    try:
        shutil.copytree(
            source_dir,
            snapshot,
            ignore=_ignore_profile_files,
            copy_function=_copy_profile_file,
        )
        snapshot.chmod(0o700)
        cookies = snapshot / "cookies.sqlite"
        if cookies.exists():
            with contextlib.closing(sqlite3.connect(cookies)) as db:
                if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise RuntimeError("Firefox cookie snapshot failed its integrity check.")
                db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        (snapshot / SYNC_MARKER).write_text(str(source_dir))

        if profile_dir.exists():
            profile_dir.rename(previous)
        try:
            snapshot.rename(profile_dir)
        except BaseException:
            if previous.exists():
                previous.rename(profile_dir)
            raise
        replaced = True
    finally:
        # If rollback itself failed, keep the old copy available in the staging directory.
        if replaced or not previous.exists():
            shutil.rmtree(temporary)

    return True


def main() -> None:
    """Refresh the profile immediately using the project configuration."""
    from .config import get_config

    config = get_config()
    if not config.get("firefox_profile_source_dir") or not config.get("firefox_profile_dir"):
        raise SystemExit("Configure firefox_profile_source_dir and firefox_profile_dir first.")
    profile_dir = Path(config["firefox_profile_dir"]).expanduser().resolve()
    with firefox_profile_lock(profile_dir):
        sync_firefox_profile(config, profile_dir, force=True)
    print("Firefox profile copy refreshed.")


if __name__ == "__main__":
    main()
