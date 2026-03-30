import os
import re
import base64
import json
import subprocess
import sys
from collections import Counter
from hashlib import sha1
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from Cryptodome.Cipher import AES
from Cryptodome.Util.Padding import pad, unpad

from ridi_decrypt import (
    BookFormat,
    FileKind,
    book_infos,
    decrypt_book_bytes,
    decrypt_key,
    infer_user_idx,
    library_path,
)


UUID_RE = re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
DEVICE_ID_QUERY_RE = re.compile(rb"device_id=([0-9a-fA-F-]{36})")
DEVICE_ID_HELP_MESSAGE = (
    "device_id auto-detect failed. Open any book once in the Ridibooks app, "
    "then try again so the app writes a fresh device_id into local sentry logs."
)
DIRECT_FILE_NAMES = (
    ".updaterId",
    "Preferences",
    "session.json",
    "scope_v2.json",
    "Settings",
    "UserSettings",
)
SKIP_DIR_NAMES = {
    ".git",
    "__pycache__",
    "blob_storage",
    "Dictionaries",
    "GPUCache",
}
GLOBAL_DATASTORE_DEFAULT_KEY = "dkdlfeksdkanzlsksjgdjdiwl"
DATASTORE_HEADER_SIZE = 256
DATASTORE_SIGNATURE = 1684108385
DATASTORE_CHECKSUM_OFFSET = 108
DATASTORE_CHECKSUM_SIZE = 40


def _debug(debug: bool, message: str) -> None:
    if debug:
        print(f"  {message}")


def _candidate_roots() -> List[Path]:
    home = Path.home()
    roots: List[Path] = []

    if sys.platform == "darwin":
        roots.extend(
            [
                home / "Library" / "Application Support" / "Ridibooks",
                home / "Library" / "Preferences" / "com.ridi.books.plist",
                home / "Library" / "HTTPStorages" / "com.ridi.books",
                home / "Library" / "Logs" / "Ridibooks",
                home / "Library" / "Caches" / "com.ridi.books",
            ]
        )
    elif sys.platform == "win32":
        appdata = Path(os.environ.get("APPDATA", ""))
        localappdata = Path(os.environ.get("LOCALAPPDATA", ""))
        roots.extend(
            [
                appdata / "Ridibooks",
                localappdata / "Ridibooks",
                localappdata / "com.ridi.books",
            ]
        )

    return [path for path in roots if path.exists()]


def _scope_v2_paths() -> List[Path]:
    return [
        root if root.name == "scope_v2.json" else root / "sentry" / "scope_v2.json"
        for root in _candidate_roots()
        if (root.name == "scope_v2.json" and root.exists()) or (root / "sentry" / "scope_v2.json").exists()
    ]


def _fast_plaintext_paths() -> List[Path]:
    paths: List[Path] = []
    seen = set()

    for path in _scope_v2_paths():
        if path not in seen:
            seen.add(path)
            paths.append(path)

    for root in _candidate_roots():
        sentry_dir = root / "sentry"
        if not sentry_dir.exists() or not sentry_dir.is_dir():
            continue
        for pattern in ("*.json", "*.log"):
            for path in sorted(sentry_dir.glob(pattern)):
                if path.is_file() and path not in seen:
                    seen.add(path)
                    paths.append(path)

    return paths


def _iter_files(root: Path) -> Iterator[Path]:
    if root.is_file():
        yield root
        return

    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIR_NAMES for part in path.parts):
            continue
        yield path


def _is_priority_file(path: Path) -> bool:
    return path.name in DIRECT_FILE_NAMES


def _extract_uuids_from_bytes(data: bytes) -> List[str]:
    seen = set()
    ordered: List[str] = []
    for match in UUID_RE.finditer(data):
        value = match.group().decode("ascii", errors="ignore")
        if value not in seen:
            seen.add(value)
            ordered.append(value)
    return ordered


def _collect_candidates(debug: bool = False) -> Tuple[List[str], Dict[str, List[Path]]]:
    counts: Counter[str] = Counter()
    priority_hits: List[str] = []
    origins: Dict[str, List[Path]] = {}

    for root in _candidate_roots():
        _debug(debug, f"Scanning candidate root: {root}")
        for path in _iter_files(root):
            try:
                data = path.read_bytes()
            except Exception:
                continue

            hits = _extract_uuids_from_bytes(data)
            if not hits:
                continue

            if _is_priority_file(path):
                _debug(debug, f"  Found {len(hits)} UUID hit(s) in priority file: {path}")
                priority_hits.extend(hits)

            weight = 10 if _is_priority_file(path) else 1
            for hit in hits:
                counts[hit] += weight
                paths = origins.setdefault(hit, [])
                if path not in paths:
                    paths.append(path)

    ordered: List[str] = []
    seen = set()
    for hit in priority_hits:
        if hit not in seen:
            seen.add(hit)
            ordered.append(hit)
    for hit, _count in counts.most_common():
        if hit not in seen:
            seen.add(hit)
            ordered.append(hit)

    _debug(debug, f"Collected {len(ordered)} unique UUID candidate(s)")
    return ordered, origins


def _debug_candidate_origins(candidate: str, origins: Dict[str, List[Path]], debug: bool = False) -> None:
    if not debug:
        return

    paths = origins.get(candidate, [])
    if not paths:
        _debug(debug, f"Candidate source(s) unknown for {candidate}")
        return

    _debug(debug, f"Candidate {candidate} seen in {len(paths)} file(s):")
    for path in paths:
        label = "priority" if _is_priority_file(path) else "scanned"
        _debug(debug, f"  [{label}] {path}")


def _extract_device_from_fast_plaintext(debug: bool = False) -> Optional[str]:
    for path in _fast_plaintext_paths():
        try:
            data = path.read_bytes()
        except Exception as exc:
            _debug(debug, f"Failed to read plaintext candidate: {path} ({exc})")
            continue

        match = DEVICE_ID_QUERY_RE.search(data)
        if not match:
            continue

        device_id = match.group(1).decode("ascii", errors="ignore")
        if len(device_id) == 36:
            _debug(debug, f"Found device_id in plaintext log: {device_id}")
            _debug(debug, f"  [priority] {path}")
            return device_id

    return None


def _app_key(secret: str) -> bytes:
    raw = secret.encode("utf-8")
    return raw if len(raw) % 16 == 0 else pad(raw, 16)


def _decode_datastore_payload(payload: bytes, key: bytes) -> dict:
    plaintext = unpad(AES.new(key, AES.MODE_ECB).decrypt(payload), 16)
    return json.loads(plaintext.decode("utf-8"))


def _read_datastore(path: Path, key: bytes) -> dict:
    raw = path.read_bytes()
    if len(raw) < DATASTORE_HEADER_SIZE:
        raise ValueError(f"datastore too small: {path}")
    if int.from_bytes(raw[0:4], "big") != DATASTORE_SIGNATURE:
        raise ValueError(f"invalid datastore signature: {path}")
    digest = raw[DATASTORE_CHECKSUM_OFFSET : DATASTORE_CHECKSUM_OFFSET + DATASTORE_CHECKSUM_SIZE].decode("utf-8")
    payload = raw[DATASTORE_HEADER_SIZE:]
    if sha1(payload).hexdigest() != digest:
        raise ValueError(f"datastore checksum mismatch: {path}")
    return _decode_datastore_payload(payload, key)


def _macos_keychain_global_key() -> Optional[str]:
    try:
        result = subprocess.run(
            ["security", "find-generic-password", "-s", "com.ridi.books", "-a", "global", "-w"],
            capture_output=True,
            text=True,
            check=False,
        )
    except Exception:
        return None

    if result.returncode != 0:
        return None

    secret = result.stdout.strip()
    if not secret:
        return None

    try:
        return base64.b64decode(secret).decode("utf-8")
    except Exception:
        return secret


def _global_secret(debug: bool = False) -> Optional[str]:
    if sys.platform != "darwin":
        return None

    secret = _macos_keychain_global_key()
    if secret:
        _debug(debug, "Loaded global datastore key from macOS Keychain")
        return secret

    _debug(debug, "macOS Keychain item com.ridi.books/global not available")
    return None


def _extract_device_from_current_settings(debug: bool = False) -> Optional[str]:
    roots = _candidate_roots()
    ridi_root = next((path for path in roots if path.name == "Ridibooks"), None)
    if ridi_root is None:
        return None

    secret = _global_secret(debug=debug)
    if not secret:
        return None

    settings_path = ridi_root / "datastores" / "global" / "Settings"
    if not settings_path.exists():
        return None

    try:
        obj = _read_datastore(settings_path, _app_key(secret))
    except Exception as exc:
        _debug(debug, f"Failed to decrypt current Settings datastore: {exc}")
        return None

    data = obj.get("data", obj)
    device_id = (((data.get("device") or {}).get("deviceId")) if isinstance(data, dict) else None)
    if isinstance(device_id, str) and len(device_id) == 36:
        _debug(debug, f"Found device_id in current Settings datastore: {device_id}")
        return device_id
    return None


def _extract_device_from_legacy_global(debug: bool = False) -> Optional[str]:
    roots = _candidate_roots()
    ridi_root = next((path for path in roots if path.name == "Ridibooks"), None)
    if ridi_root is None:
        return None

    secret = _global_secret(debug=debug)
    if not secret:
        return None

    legacy_path = ridi_root / "datastores" / "global" / "device"
    if not legacy_path.exists():
        return None

    try:
        obj = _read_datastore(legacy_path, _app_key(secret))
    except Exception as exc:
        _debug(debug, f"Failed to decrypt legacy global device datastore: {exc}")
        return None

    data = obj.get("data", obj)
    device_id = (((data.get("device") or {}).get("deviceId")) if isinstance(data, dict) else None)
    if isinstance(device_id, str) and len(device_id) == 36:
        _debug(debug, f"Found device_id in legacy device datastore: {device_id}")
        return device_id
    return None


def _sample_books(user_idx: str) -> List:
    try:
        lib_path = library_path(user_idx)
    except Exception:
        return []

    infos = book_infos(lib_path)
    infos.sort(key=lambda info: (info.format == BookFormat.ZIP, info.id))
    return infos


def _is_valid_plaintext(fmt: BookFormat, data: bytes) -> bool:
    if fmt in (BookFormat.EPUB, BookFormat.ZIP):
        return data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))
    if fmt == BookFormat.PDF:
        return data.startswith(b"%PDF")
    return False


def _validate_candidate(candidate: str, books: Sequence, debug: bool = False) -> bool:
    for info in books:
        try:
            book_bytes = info.file_path(FileKind.BOOK).read_bytes()
            if _is_valid_plaintext(info.format, book_bytes):
                continue
            key = decrypt_key(info, candidate, debug=False)
            plaintext = decrypt_book_bytes(book_bytes, key, info.format)
            if _is_valid_plaintext(info.format, plaintext):
                _debug(debug, f"Validated device_id with book {info.id}.{info.format.extension()}")
                return True
        except Exception:
            continue
    return False


def auto_extract(debug: bool = False, allow_legacy_fallback: bool = False) -> Tuple[Optional[str], Optional[str]]:
    user_idx = infer_user_idx()
    if user_idx:
        _debug(debug, f"Detected user_idx: {user_idx}")
    else:
        _debug(debug, "Could not infer user_idx from the local library path")

    device_id = _extract_device_from_fast_plaintext(debug=debug)
    if device_id:
        return device_id, user_idx

    if not allow_legacy_fallback:
        _debug(debug, f"{DEVICE_ID_HELP_MESSAGE} Skipping legacy fallback.")
        return None, user_idx

    for extractor in (_extract_device_from_current_settings, _extract_device_from_legacy_global):
        device_id = extractor(debug=debug)
        if device_id:
            return device_id, user_idx

    candidates, origins = _collect_candidates(debug=debug)
    if not candidates:
        return None, user_idx

    books = _sample_books(user_idx) if user_idx else []
    if books:
        _debug(debug, f"Trying {len(candidates)} candidate(s) against {len(books)} local book(s)")
        for idx, candidate in enumerate(candidates, start=1):
            if _validate_candidate(candidate, books, debug=debug):
                _debug(debug, f"Selected candidate #{idx}: {candidate}")
                _debug_candidate_origins(candidate, origins, debug=debug)
                return candidate, user_idx
        _debug(debug, "No candidate UUID decrypted the local books successfully")
        return None, user_idx

    _debug(debug, "No downloaded books found; returning only user_idx")
    return None, user_idx


if __name__ == "__main__":
    device_id, user_idx = auto_extract(debug=True)
    print(f"device_id={device_id or ''}")
    print(f"user_idx={user_idx or ''}")
