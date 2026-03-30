import argparse
import io
import os
import re
import sys
import zipfile
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Iterable, List, Optional, Tuple
from xml.etree import ElementTree as ET

from Cryptodome.Cipher import AES
from Cryptodome.Util.Padding import unpad

AUTO_DETECT_DEVICE_ID_HINT = (
    "Auto-detect could not find a current device_id. Open any book once in the Ridibooks app, "
    "close the viewer, then try again."
)


class BookFormat(Enum):
    EPUB = "epub"
    PDF = "pdf"
    ZIP = "zip"

    @classmethod
    def from_path(cls, path: Path) -> "BookFormat":
        ext = path.suffix[1:].lower()
        for value in cls:
            if value.value == ext:
                return value
        raise ValueError(f"not a supported book file: {path}")

    def extension(self) -> str:
        return self.value


class FileKind(Enum):
    BOOK = "book"
    DATA = "data"


@dataclass
class BookInfo:
    path: Path
    id: str
    format: BookFormat

    @classmethod
    def from_dir(cls, path: Path) -> "BookInfo":
        if not path.is_dir():
            raise ValueError(f"not a directory: {path}")
        return cls(path=path, id=path.name, format=cls._detect_format(path))

    @staticmethod
    def _detect_format(path: Path) -> BookFormat:
        for entry in path.iterdir():
            if not entry.is_file():
                continue
            try:
                return BookFormat.from_path(entry)
            except ValueError:
                continue
        raise ValueError(f"not a book path: {path}")

    def file_path(self, kind: FileKind) -> Path:
        if kind == FileKind.BOOK:
            for entry in self.path.iterdir():
                if entry.is_file() and entry.name.startswith(self.id):
                    try:
                        if BookFormat.from_path(entry) == self.format:
                            return entry
                    except ValueError:
                        continue
            return self.path / f"{self.id}.{self.format.extension()}"

        if kind == FileKind.DATA:
            for entry in self.path.iterdir():
                if entry.is_file() and entry.name.startswith(self.id) and entry.suffix.lower() == ".dat":
                    return entry
            return self.path / f"{self.id}.dat"

        raise ValueError(f"unknown file kind: {kind}")

    def default_output_name(self) -> str:
        return f"{self.id}.{self.format.extension()}"


@dataclass
class DecryptResult:
    path: Path
    skipped: bool = False


def verify(device_id: str, user_idx: str) -> None:
    if len(device_id) != 36:
        raise ValueError(f"invalid device id: {device_id}")
    if not user_idx:
        raise ValueError("invalid user_idx")


def library_path(user_idx: str) -> Path:
    if sys.platform == "darwin":
        home = Path(os.environ.get("HOME", "~")).expanduser()
        return home / "Library" / "Application Support" / "Ridibooks" / "library" / f"_{user_idx}"
    if sys.platform == "win32":
        appdata = Path(os.environ.get("APPDATA", ""))
        if not appdata.exists():
            raise ValueError("APPDATA environment variable not found")
        return appdata / "Ridibooks" / "library" / f"_{user_idx}"
    raise NotImplementedError("library_path() not implemented for this OS")


def infer_user_idx() -> Optional[str]:
    try:
        if sys.platform == "darwin":
            home = Path(os.environ.get("HOME", "~")).expanduser()
            base = home / "Library" / "Application Support" / "Ridibooks" / "library"
        elif sys.platform == "win32":
            appdata = Path(os.environ.get("APPDATA", ""))
            if not appdata.exists():
                return None
            base = appdata / "Ridibooks" / "library"
        else:
            return None
        if not base.exists():
            return None
        candidates = [
            entry.name[1:]
            for entry in base.iterdir()
            if entry.is_dir() and entry.name.startswith("_") and len(entry.name) > 1
        ]
        if len(candidates) == 1:
            return candidates[0]
    except Exception:
        return None
    return None


def book_infos(path: Path) -> List[BookInfo]:
    infos: List[BookInfo] = []
    if not path.exists():
        return infos
    for entry in path.iterdir():
        if not entry.is_dir():
            continue
        try:
            infos.append(BookInfo.from_dir(entry))
        except ValueError:
            continue
    return infos


def _aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    return AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext)


def _pkcs7_unpad(data: bytes) -> bytes:
    return unpad(data, 16)


def decrypt_key(book_info: BookInfo, device_id: str, debug: bool = False) -> bytes:
    data_file_path = book_info.file_path(FileKind.DATA)
    if not data_file_path.exists():
        raise FileNotFoundError(f"data file not found: {data_file_path}")

    data_file = data_file_path.read_bytes()
    if len(data_file) < 16:
        raise ValueError(f"data file too small to contain IV: {data_file_path}")

    key = device_id.encode("utf-8")[:16]
    decrypted = _aes_cbc_decrypt(key, data_file[:16], data_file[16:])

    if book_info.format == BookFormat.ZIP:
        result_key = decrypted[2:18]
        if len(result_key) != 16:
            raise ValueError(f"derived zip key is not 16 bytes: {len(result_key)}")
        if debug:
            print(f"  Data file: {data_file_path}")
            print(f"  Format: zip")
            print(f"  Extracted key bytes[2:18]: {result_key.hex()}")
        return result_key

    plaintext = _pkcs7_unpad(decrypted)
    if len(plaintext) < 84:
        raise ValueError(f".dat plaintext too short: {len(plaintext)} bytes (need at least 84)")

    try:
        plain_str = plaintext.decode("utf-8")
    except Exception as exc:
        raise ValueError(f".dat plaintext is not valid UTF-8: {exc}") from exc

    result_key = plain_str[68:84].encode("utf-8")
    if len(result_key) != 16:
        raise ValueError(f"derived key is not 16 bytes: {len(result_key)} bytes")

    if debug:
        print(f"  Data file: {data_file_path}")
        print(f"  Format: {book_info.format.extension()}")
        print(f"  Extracted key ascii[68:84]: {plain_str[68:84]}")
        print(f"  Session key: {result_key.hex()}")

    return result_key


def _looks_like_valid_output(fmt: BookFormat, data: bytes) -> bool:
    if fmt in (BookFormat.EPUB, BookFormat.ZIP):
        return data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))
    if fmt == BookFormat.PDF:
        return data.startswith(b"%PDF")
    return False


def decrypt_encrypted_blob(blob: bytes, key: bytes) -> bytes:
    if len(blob) < 16:
        raise ValueError("encrypted blob too small to contain IV")
    decrypted = _aes_cbc_decrypt(key, blob[:16], blob[16:])
    return _pkcs7_unpad(decrypted)


def decrypt_book_bytes(book_file: bytes, key: bytes, fmt: BookFormat) -> bytes:
    if _looks_like_valid_output(fmt, book_file):
        return book_file
    return decrypt_encrypted_blob(book_file, key)


def decrypt_book(book_info: BookInfo, key: bytes, debug: bool = False) -> bytes:
    book_file_path = book_info.file_path(FileKind.BOOK)
    if not book_file_path.exists():
        raise FileNotFoundError(f"book file not found: {book_file_path}")
    book_file = book_file_path.read_bytes()
    if debug:
        print(f"  Book file: {book_file_path}")
        print(f"  Book format: {book_info.format.extension()}")
        print(f"  Book size: {len(book_file)} bytes")
    return decrypt_book_bytes(book_file, key, book_info.format)


def _sanitize_filename(name: str, max_len: int = 120) -> str:
    name = name.strip()
    name = re.sub(r"[\\/:*?\"<>|]", " ", name)
    name = re.sub(r"\s+", " ", name).strip()
    if len(name) > max_len:
        name = name[:max_len].rstrip()
    reserved = {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    }
    if name.upper() in reserved:
        name = f"_{name}"
    return name or "untitled"


def _extract_title_epub(data: bytes) -> Optional[str]:
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            with zf.open("META-INF/container.xml") as handle:
                container_xml = handle.read()
            container = ET.fromstring(container_xml)
            ns = {"c": "urn:oasis:names:tc:opendocument:xmlns:container"}
            rootfile = container.find(".//c:rootfile", ns)
            if rootfile is None:
                return None
            opf_path = rootfile.attrib.get("full-path")
            if not opf_path:
                return None
            with zf.open(opf_path) as handle:
                opf_xml = handle.read()
            opf = ET.fromstring(opf_xml)
            title_el = opf.find(".//{http://purl.org/dc/elements/1.1/}title")
            if title_el is not None and title_el.text:
                return title_el.text.strip()
            for element in opf.iter():
                if element.tag.lower().endswith("title") and element.text:
                    return element.text.strip()
    except Exception:
        return None
    return None


def _extract_title_pdf(data: bytes) -> Optional[str]:
    try:
        import PyPDF2  # type: ignore

        reader = PyPDF2.PdfReader(io.BytesIO(data))
        meta = reader.metadata
        if meta and getattr(meta, "title", None):
            return str(meta.title).strip()
    except Exception:
        return None
    return None


def extract_title(fmt: BookFormat, data: bytes) -> Optional[str]:
    if fmt == BookFormat.EPUB:
        return _extract_title_epub(data)
    if fmt == BookFormat.PDF:
        return _extract_title_pdf(data)
    return None


def _unique_path(target: Path) -> Path:
    if not target.exists():
        return target
    for idx in range(1, 1000):
        candidate = target.with_name(f"{target.stem} ({idx}){target.suffix}")
        if not candidate.exists():
            return candidate
    raise FileExistsError(f"could not create unique path for {target}")


def _standard_output_path(book_info: BookInfo, data: bytes, output_dir: Path) -> Path:
    title = extract_title(book_info.format, data)
    file_name = f"{_sanitize_filename(title)}.{book_info.format.extension()}" if title else book_info.default_output_name()
    return output_dir / file_name


def expected_output_path(book_info: BookInfo, device_id: str, output_dir: Path) -> Path:
    key = decrypt_key(book_info, device_id, debug=False)
    if book_info.format == BookFormat.ZIP:
        return output_dir / _sanitize_filename(book_info.id)
    return _standard_output_path(book_info, decrypt_book(book_info, key, debug=False), output_dir)


def write_standard_book(book_info: BookInfo, data: bytes, output_dir: Path) -> DecryptResult:
    target = _standard_output_path(book_info, data, output_dir)
    if target.exists():
        return DecryptResult(path=target, skipped=True)
    target.write_bytes(data)
    return DecryptResult(path=target)


def _safe_members(zf: zipfile.ZipFile) -> Iterable[zipfile.ZipInfo]:
    for info in zf.infolist():
        posix_name = PurePosixPath(info.filename)
        if info.is_dir():
            continue
        if posix_name.name == "zzzzzzzzzz":
            continue
        if posix_name.is_absolute() or ".." in posix_name.parts:
            continue
        yield info


def decrypt_manga(book_info: BookInfo, key: bytes, output_dir: Path, debug: bool = False) -> DecryptResult:
    zip_bytes = decrypt_book(book_info, key, debug)
    book_output_dir = output_dir / _sanitize_filename(book_info.id)
    if book_output_dir.exists():
        return DecryptResult(path=book_output_dir, skipped=True)
    book_output_dir.mkdir(parents=True, exist_ok=False)

    extracted = 0
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        for info in _safe_members(zf):
            encrypted = zf.read(info)
            if len(encrypted) < 16:
                if debug:
                    print(f"  Skipping short entry: {info.filename}")
                continue
            decrypted = decrypt_encrypted_blob(encrypted, key)
            dest = book_output_dir.joinpath(*PurePosixPath(info.filename).parts)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(decrypted)
            extracted += 1

    if extracted == 0:
        raise ValueError(f"no decryptable image files found in {book_info.file_path(FileKind.BOOK)}")
    return DecryptResult(path=book_output_dir)


def decrypt_to_disk(book_info: BookInfo, device_id: str, output_dir: Path, debug: bool = False) -> DecryptResult:
    key = decrypt_key(book_info, device_id, debug)
    if book_info.format == BookFormat.ZIP:
        return decrypt_manga(book_info, key, output_dir, debug)
    return write_standard_book(book_info, decrypt_book(book_info, key, debug), output_dir)


def auto_detect(debug: bool = False) -> Tuple[Optional[str], Optional[str]]:
    try:
        from ridi_auto_extract import auto_extract  # type: ignore
    except Exception:
        if debug:
            print("  Auto-detect unavailable: ridi_auto_extract.py not found")
        return None, None
    return auto_extract(debug=debug)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Ridibooks decryptor using PyCryptodome/Cryptodome",
        prog="new_new_ridi_decrypt",
    )
    parser.add_argument("-d", "--device-id", dest="device_id", default=None)
    parser.add_argument("-u", "--user-idx", dest="user_idx", default=None)
    parser.add_argument("--auto", action="store_true")
    parser.add_argument("--book-id", dest="book_id", default=None)
    parser.add_argument("-o", "--output", dest="output_dir", default="DRM-REMOVED")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    device_id = args.device_id
    user_idx = args.user_idx

    if args.auto or not device_id or not user_idx:
        auto_device, auto_user = auto_detect(debug=args.debug)
        if not device_id and auto_device:
            device_id = auto_device
        if not user_idx and auto_user:
            user_idx = auto_user

    default_user_idx = None if user_idx else infer_user_idx()
    if not user_idx and default_user_idx:
        user_idx = default_user_idx

    if not device_id or not user_idx:
        print("Missing required values. Please enter them below.")
    if not device_id:
        print(AUTO_DETECT_DEVICE_ID_HINT)
        device_id = input("Input your device ID (36 chars): ").strip()
    if not user_idx:
        entered = input(f"Input your user_idx (Enter for default: {default_user_idx or 'none'}): ").strip()
        user_idx = entered or (default_user_idx or "")

    verify(device_id, user_idx)

    lib_path = library_path(user_idx)
    if not lib_path.exists():
        raise SystemExit(f"library path does not exist: {lib_path}")

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    infos = book_infos(lib_path)
    if args.book_id:
        infos = [info for info in infos if info.id == args.book_id]
        if not infos:
            raise SystemExit(f"book id not found or unsupported: {args.book_id}")
    if not infos:
        raise SystemExit("no supported books found")

    for info in infos:
        print(f'Decrypting "{info.id}.{info.format.extension()}"...')
        try:
            result = decrypt_to_disk(info, device_id, output_dir, args.debug)
            if result.skipped:
                print(f"  Skipped existing: {result.path}")
            else:
                print(f"  Wrote: {result.path}")
        except Exception as exc:
            print(f"  Failed: {exc}", file=sys.stderr)


if __name__ == "__main__":
    main()
