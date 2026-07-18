#!/usr/bin/env python3
"""Decrypt desktop-WeChat wxapkg files and extract their contents."""

from __future__ import annotations

import argparse
import hashlib
import struct
from pathlib import Path, PurePosixPath

from Crypto.Cipher import AES


ENCRYPTED_MAGIC = b"V1MMWX"
SALT = b"saltiest"
IV = b"the iv: 16 bytes"


def decrypt_package(data: bytes, appid: str) -> bytes:
    """Decrypt a V1MMWX package, or return an unencrypted package unchanged."""
    if not data.startswith(ENCRYPTED_MAGIC):
        return data

    payload = data[len(ENCRYPTED_MAGIC) :]
    if len(payload) < 1024:
        raise ValueError("encrypted package is shorter than the AES block")

    key = hashlib.pbkdf2_hmac("sha1", appid.encode(), SALT, 1000, 32)
    prefix = AES.new(key, AES.MODE_CBC, IV).decrypt(payload[:1024])
    xor_key = ord(appid[-2]) if len(appid) >= 2 else 0x66
    suffix = bytes(value ^ xor_key for value in payload[1024:])

    # WeChat's split overlaps by one byte: AES contains plaintext bytes
    # 0..1023, while the XOR region begins at plaintext offset 1023.
    return prefix[:1023] + suffix


def read_u32(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 4 > len(data):
        raise ValueError("unexpected end of package index")
    return struct.unpack_from(">I", data, offset)[0], offset + 4


def safe_target(root: Path, package_name: str) -> Path:
    """Resolve an archive path while preventing writes outside output root."""
    normalized = package_name.replace("\\", "/").lstrip("/")
    parts = PurePosixPath(normalized).parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"unsafe package path: {package_name!r}")

    target = root.joinpath(*parts)
    root_resolved = root.resolve()
    target_resolved = target.resolve()
    if root_resolved != target_resolved and root_resolved not in target_resolved.parents:
        raise ValueError(f"path escapes output directory: {package_name!r}")
    return target


def extract_package(data: bytes, output_dir: Path) -> int:
    """Extract a decrypted wxapkg and return the extracted file count."""
    if len(data) < 18 or data[0] != 0xBE or data[13] != 0xED:
        preview = data[:16].hex(" ")
        raise ValueError(f"invalid decrypted wxapkg header: {preview}")

    _unknown, cursor = read_u32(data, 1)
    index_length, cursor = read_u32(data, cursor)
    body_length, cursor = read_u32(data, cursor)
    cursor += 1  # 0xED
    file_count, cursor = read_u32(data, cursor)

    if index_length > len(data) or body_length > len(data):
        raise ValueError("package lengths exceed input size")

    entries: list[tuple[str, int, int]] = []
    for _ in range(file_count):
        name_length, cursor = read_u32(data, cursor)
        if cursor + name_length > len(data):
            raise ValueError("file name exceeds package index")
        name = data[cursor : cursor + name_length].decode("utf-8")
        cursor += name_length
        file_offset, cursor = read_u32(data, cursor)
        file_size, cursor = read_u32(data, cursor)
        if file_offset + file_size > len(data):
            raise ValueError(f"file data exceeds package: {name!r}")
        entries.append((name, file_offset, file_size))

    output_dir.mkdir(parents=True, exist_ok=True)
    for name, file_offset, file_size in entries:
        target = safe_target(output_dir, name)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data[file_offset : file_offset + file_size])
    return len(entries)


def collect_packages(inputs: list[Path]) -> list[Path]:
    """Expand input files and directories into a stable wxapkg file list."""
    packages: list[Path] = []
    for source in inputs:
        if source.is_dir():
            packages.extend(sorted(source.glob("*.wxapkg")))
        elif source.is_file():
            packages.append(source)
        else:
            raise FileNotFoundError(f"input does not exist: {source}")

    unique: dict[Path, None] = {}
    for package in packages:
        if package.suffix.lower() != ".wxapkg":
            raise ValueError(f"input is not a .wxapkg file: {package}")
        unique[package.resolve()] = None
    if not unique:
        raise ValueError("no .wxapkg files found")
    return list(unique)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Decrypt and extract desktop-WeChat wxapkg files."
    )
    parser.add_argument("appid", help="mini program appid, for example wx123...")
    parser.add_argument(
        "inputs",
        nargs="+",
        type=Path,
        help="wxapkg files or directories containing wxapkg files",
    )
    parser.add_argument("-o", "--output", type=Path, default=Path("unpacked"))
    parser.add_argument(
        "--keep-decrypted",
        action="store_true",
        help="also save decrypted wxapkg containers",
    )
    args = parser.parse_args()

    try:
        packages = collect_packages(args.inputs)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    failures = 0
    for package in packages:
        try:
            decrypted = decrypt_package(package.read_bytes(), args.appid)
            destination = args.output / package.stem
            count = extract_package(decrypted, destination)
            if args.keep_decrypted:
                decrypted_dir = args.output / "_decrypted_packages"
                decrypted_dir.mkdir(parents=True, exist_ok=True)
                (decrypted_dir / package.name).write_bytes(decrypted)
            print(f"OK  {package.name}: {count} files -> {destination}")
        except Exception as exc:
            failures += 1
            print(f"ERR {package.name}: {exc}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
