"""My Tail Was Just Resting There.

Entry for the make.fun bounty "The Cat Clearly Did Not Knock Over That Mug".

The artwork (entry.png, 1024x1024) shows a large orange tabby sitting bolt
upright on a kitchen table beside a freshly tipped red mug. Coffee pools
across the table, three wet paw prints lead straight to him, and he wears a
deadpan, innocent face -- while his tail is still looped through the mug's
handle.

This program locates entry.png beside itself, validates it as a complete,
well-formed PNG (signature, IHDR, IDAT, IEND, every CRC32, size limits), and
copies it atomically to $MAKEFUN_OUTPUT_DIR/entry.png (default /output).
It uses only the Python standard library.
"""

import os
import struct
import sys
import zlib
from pathlib import Path

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_FILE_BYTES = 1_048_576
MAX_DIMENSION = 1024
ENTRY_NAME = "entry.png"
DEFAULT_OUTPUT_DIR = "/output"


class PNGError(Exception):
    """Raised when entry.png is invalid or cannot be read, copied or verified."""


def validate_png(data):
    """Validate ``data`` as a whole PNG file and return ``(width, height)``.

    Walks every chunk from the signature to IEND, checking lengths against the
    remaining bytes so truncation is reported as a PNGError, never a crash.
    """
    if len(data) > MAX_FILE_BYTES:
        raise PNGError(
            f"file is {len(data)} bytes; limit is {MAX_FILE_BYTES} bytes"
        )
    if len(data) < len(PNG_SIGNATURE):
        raise PNGError("file too short to contain a PNG signature")
    if data[: len(PNG_SIGNATURE)] != PNG_SIGNATURE:
        raise PNGError("bad PNG signature")

    pos = len(PNG_SIGNATURE)
    index = 0
    ihdr_count = 0
    idat_count = 0
    dims = None
    saw_iend = False

    while pos < len(data):
        if len(data) - pos < 8:
            raise PNGError(f"truncated chunk header at offset {pos}")
        length, ctype = struct.unpack(">I4s", data[pos : pos + 8])
        # Readable label even when the type bytes are corrupted (e.g. IDA\xab).
        label = ctype.decode("ascii", "backslashreplace")
        data_start = pos + 8
        data_end = data_start + length
        crc_end = data_end + 4
        if crc_end > len(data):
            raise PNGError(
                f"chunk {label} at offset {pos} declares {length} data bytes "
                f"but only {max(len(data) - data_start - 4, 0)} remain"
            )
        body = data[data_start:data_end]
        (stored_crc,) = struct.unpack(">I", data[data_end:crc_end])
        actual_crc = zlib.crc32(ctype + body) & 0xFFFFFFFF
        if stored_crc != actual_crc:
            raise PNGError(
                f"CRC mismatch in chunk {label} at offset {pos} "
                f"(stored {stored_crc:08x}, computed {actual_crc:08x})"
            )

        if index == 0 and ctype != b"IHDR":
            raise PNGError(f"first chunk is {label}, expected IHDR")
        if ctype == b"IHDR":
            ihdr_count += 1
            if ihdr_count > 1:
                raise PNGError("more than one IHDR chunk")
            if length != 13:
                raise PNGError(f"IHDR length is {length}, expected 13")
            width, height = struct.unpack(">II", body[:8])
            for name, value in (("width", width), ("height", height)):
                if not 1 <= value <= MAX_DIMENSION:
                    raise PNGError(
                        f"{name} {value} outside 1..{MAX_DIMENSION}"
                    )
            dims = (width, height)
        elif ctype == b"IDAT":
            idat_count += 1
        elif ctype == b"IEND":
            saw_iend = True
            pos = crc_end
            break

        pos = crc_end
        index += 1

    if not saw_iend:
        raise PNGError("no IEND chunk; file is truncated")
    if pos != len(data):
        raise PNGError(f"{len(data) - pos} trailing bytes after IEND")
    if dims is None:
        raise PNGError("missing IHDR chunk")
    if idat_count == 0:
        raise PNGError("no IDAT chunk")
    return dims


def copy_atomic(data, out_dir):
    """Write ``data`` to ``out_dir/entry.png`` atomically and verify it.

    Uses a staging file in the same directory plus os.replace, then re-reads
    the destination and compares it byte for byte. Returns the destination.
    """
    out_dir = Path(out_dir)
    dest = out_dir / ENTRY_NAME
    staging = out_dir / f".{ENTRY_NAME}.{os.getpid()}.tmp"
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        with open(staging, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(staging, dest)
    except OSError as exc:
        raise PNGError(f"cannot write {dest}: {exc}") from exc
    finally:
        # Runs on any failure (even KeyboardInterrupt); no-op after replace.
        try:
            staging.unlink()
        except OSError:
            pass

    try:
        written = dest.read_bytes()
    except OSError as exc:
        raise PNGError(f"cannot re-read {dest}: {exc}") from exc
    if written != data:
        raise PNGError(f"verification failed: {dest} differs from source")
    return dest


def main():
    """Validate entry.png and publish it; return the process exit code."""
    src = Path(__file__).resolve().parent / ENTRY_NAME
    # Unset or empty MAKEFUN_OUTPUT_DIR means /output. Made absolute once here
    # so the reported destination never depends on the working directory.
    out_dir = os.path.abspath(
        os.environ.get("MAKEFUN_OUTPUT_DIR") or DEFAULT_OUTPUT_DIR
    )
    try:
        try:
            # Read one byte past the limit so oversize files are rejected
            # without loading them whole into memory.
            with open(src, "rb") as fh:
                data = fh.read(MAX_FILE_BYTES + 1)
        except OSError as exc:
            raise PNGError(f"cannot read {src}: {exc}") from exc
        if len(data) > MAX_FILE_BYTES:
            raise PNGError(f"{src} exceeds {MAX_FILE_BYTES} bytes")
        width, height = validate_png(data)
        dest = copy_atomic(data, out_dir)
    except PNGError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"wrote {dest} ({len(data)} bytes, {width}x{height})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
