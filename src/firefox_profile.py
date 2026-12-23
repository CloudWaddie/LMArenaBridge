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


def _file_signature(path: Path) -> tuple | None:
    try:
        stat = path.stat()
        return stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns
    except FileNotFoundError:
        return None


def _snapshot_cookies(source: Path, destination: Path) -> None:
    for suffix in ("", *_SQLITE_SIDECARS):
        if Path(f"{source}{suffix}").is_symlink():
            raise ValueError("Firefox cookie files cannot be symbolic links.")
    with (
        contextlib.closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as src,
        contextlib.closing(sqlite3.connect(":memory:")) as filtered,
    ):
        src.backup(filtered)
        filtered.execute("PRAGMA trusted_schema=OFF")
        tables = {
            row[0]
            for row in filtered.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table','trigger','view')"
            )
        }
        if tables - {"moz_cookies", "sqlite_sequence"} or "moz_cookies" not in tables:
            raise ValueError("Unexpected Firefox cookie schema.")
        filtered.execute("PRAGMA secure_delete=ON")
        filtered.execute(
            "DELETE FROM moz_cookies WHERE host IS NULL OR lower(host) NOT IN "
            "('arena.ai', '.arena.ai', 'lmarena.ai', '.lmarena.ai')"
        )
        filtered.commit()
        filtered.execute("VACUUM")
        with contextlib.closing(sqlite3.connect(destination)) as dst:
            filtered.backup(dst)
            if dst.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise RuntimeError("Firefox cookie snapshot failed its integrity check.")


def is_synced_profile(profile_dir: Path, source_dir: Path) -> bool:
    """Check whether the directory was created by this helper for the source profile."""
    marker = profile_dir / SYNC_MARKER
    return (
        not profile_dir.is_symlink()
        and not marker.is_symlink()
        and marker.is_file()
        and marker.read_text() == str(source_dir.resolve())
    )


def sync_firefox_profile(config: dict, profile_dir: Path, *, force: bool = False) -> bool:
    """Create or refresh the managed copy. The caller must hold its profile lock."""
    source_dir = Path(config["firefox_profile_source_dir"]).expanduser().resolve()
    profile_dir = profile_dir.expanduser()
    if profile_dir.is_symlink():
        raise ValueError("The managed Firefox profile cannot be a symbolic link.")
    profile_dir = profile_dir.resolve()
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
    previous_marker = _file_signature(marker)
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
        snapshot.mkdir(mode=0o700)
        cookies = snapshot / "cookies.sqlite"
        _snapshot_cookies(source_dir / "cookies.sqlite", cookies)
        (snapshot / SYNC_MARKER).write_text(str(source_dir))

        if profile_dir.exists():
            if (
                not previous_marker
                or _file_signature(marker) != previous_marker
                or not is_synced_profile(profile_dir, source_dir)
            ):
                raise ValueError("The managed Firefox profile changed during synchronization.")
            if (profile_dir / "cookies.sqlite").exists() and not cookies.exists():
                raise RuntimeError("The Firefox snapshot is missing its cookie database.")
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
    profile_dir = Path(config["firefox_profile_dir"]).expanduser()
    with firefox_profile_lock(profile_dir):
        sync_firefox_profile(config, profile_dir, force=True)
    print("Firefox profile copy refreshed.")


if __name__ == "__main__":
    main()
