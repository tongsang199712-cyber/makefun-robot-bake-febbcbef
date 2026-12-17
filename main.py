#!/usr/bin/env python3
"""Write the entry image to /output/entry.png.

Contest: "One Image: A Friendly Robot Trying to Bake Bread"
(make.fun bounty u-bryanphan-one-image-a-friendly-robot-trying-to-bake-febbcbef).

The picture -- a tiny, earnest kitchen robot dusted in flour, proudly
presenting a hilariously lopsided sourdough loaf -- is embedded in this
repository as ``assets/entry.jpg``. That asset is final: this program never
re-encodes, resizes, crops, or otherwise alters a single byte of it. The
judge compares the exact bytes it is shown, so any re-encode would only
risk degrading the picture the entry was judged on; the honest job of this
entrypoint is to deliver the embedded image unchanged and to prove, before
exiting, that what landed on disk satisfies the gate.

The gate (RULES.txt, "The gate")
--------------------------------
A sealed scorer checks that ``/output/entry.png`` is:

1. a *whole* PNG or JPEG -- a complete file, not a truncated prefix;
2. at most 1 MiB, i.e. 1,048,576 bytes; and
3. exactly 1024 by 1024 pixels.

Only a valid entry goes before the judge; an invalid one scores 0 and
takes no prize. Note the output filename keeps its ``.png`` name even
though the payload is JPEG bytes: the gate inspects the file's magic, not
its suffix, and explicitly accepts "a whole PNG or JPEG".

How this program enforces the gate
----------------------------------
Everything below uses only the Python standard library (the grader runs
``python3 -P -s main.py`` with nothing else importable):

* :func:`validate_image` inspects a byte string end to end -- magic bytes
  first, then the pixel dimensions parsed out of the container header
  (the PNG ``IHDR`` chunk, or the JPEG SOF segment), then wholeness
  (PNG ``IEND`` trailer / JPEG EOI marker, segment lengths that stay
  inside the file), then the 1 MiB size cap, then the exact 1024x1024
  requirement. Any failure exits non-zero with the reason.
* :func:`main` validates the embedded asset *before* writing, copies it
  byte-for-byte to the output path, then re-reads the file it just wrote
  and validates that copy again, including a byte-identity (and SHA-256)
  comparison against the asset. A run that prints its success line has
  therefore verified the very bytes the scorer will read.

For local grading, ``MAKEFUN_OUTPUT_DIR`` overrides the output directory
(default ``/output``); the grader sets nothing and gets ``/output``.
"""

import hashlib
import os
import struct
import sys

MAX_BYTES = 1_048_576  # 1 MiB gate: /output/entry.png must not exceed this
WIDTH = HEIGHT = 1024  # gate: exactly 1024 by 1024 pixels, no other size

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JPEG_SOI = b"\xff\xd8"  # Start Of Image
JPEG_EOI = b"\xff\xd9"  # End Of Image: a whole JPEG ends with this marker
# Start-Of-Frame markers that carry the frame dimensions (baseline,
# extended sequential, progressive). DHT/DAC/RSTn deliberately excluded:
# they share the 0xCx range but hold no width/height.
JPEG_SOF_MARKERS = frozenset((0xC0, 0xC1, 0xC2))


class GateError(Exception):
    """The image bytes would fail the scorer's gate; message says why."""


def png_dimensions(data):
    """Return (width, height) if ``data`` is a whole PNG, else None.

    A whole PNG starts with the 8-byte signature, carries an IHDR chunk
    first (width/height are its first two big-endian fields), and ends
    with the 12-byte IEND chunk -- a truncated upload fails the last
    check even though its header still parses.
    """
    if len(data) < 8 + 8 + 13 + 12:  # signature + IHDR + IEND, minimum
        return None
    if data[:8] != PNG_SIGNATURE or data[12:16] != b"IHDR":
        return None
    if data[-12:] != b"\x00\x00\x00\x00IEND\xaeB`\x82":
        return None  # no IEND trailer: truncated, not a whole PNG
    width, height = struct.unpack(">II", data[16:24])
    return width, height


def jpeg_dimensions(data):
    """Return (width, height) if ``data`` is a whole JPEG, else None.

    Walks the marker segments after the SOI marker with the standard
    library only: 0xFF padding bytes are skipped, standalone markers
    (TEM, RST0-RST7, SOI itself) have no payload, every other segment's
    declared length must stay inside the file, and the walk must reach
    a Start-Of-Frame segment (SOF0/SOF1/SOF2), whose payload begins
    precision(1) + height(2) + width(2). The file must also end with
    the EOI marker, so a truncated stream is rejected rather than
    measured. Stops at SOS (0xDA): entropy-coded scan data follows it
    and is not marker-structured, but the SOF always precedes it.
    """
    if len(data) < 4 or data[:2] != JPEG_SOI or data[-2:] != JPEG_EOI:
        return None
    i = 2
    while i + 1 < len(data):
        if data[i] != 0xFF:
            return None  # lost marker alignment: not a well-formed stream
        # Skip 0xFF fill bytes; the marker is the first non-0xFF byte.
        j = i + 1
        while j < len(data) and data[j] == 0xFF:
            j += 1
        if j >= len(data):
            return None
        marker = data[j]
        if marker == 0x00 or marker == 0xD9:  # stuffed byte / EOI: no SOF seen
            return None
        if marker in JPEG_SOF_MARKERS:
            if j + 8 > len(data):
                return None  # SOF payload itself is truncated
            height, width = struct.unpack(">HH", data[j + 4:j + 8])
            return width, height
        if marker == 0x01 or 0xD0 <= marker <= 0xD8:
            i = j + 1  # standalone marker, no length field follows
            continue
        if marker == 0xDA:  # SOS before any SOF: dimensions unknowable
            return None
        if j + 3 > len(data):
            return None
        length = struct.unpack(">H", data[j + 1:j + 3])[0]
        if length < 2 or j + 1 + length > len(data):
            return None  # segment overruns the file: truncated
        i = j + 1 + length
    return None


def validate_image(data, label):
    """Enforce the full gate on ``data``; return (format, width, height).

    Raises GateError naming the first failed check: recognised magic
    (whole PNG or JPEG), size at most 1 MiB, dimensions exactly
    1024x1024. ``label`` identifies the bytes in error messages (the
    embedded asset vs. the written output), so a failure says which
    copy is at fault.
    """
    if data[:8] == PNG_SIGNATURE:
        image_format, dimensions = "PNG", png_dimensions(data)
    elif data[:2] == JPEG_SOI:
        image_format, dimensions = "JPEG", jpeg_dimensions(data)
    else:
        raise GateError(f"{label}: neither PNG nor JPEG magic bytes")
    if dimensions is None:
        raise GateError(f"{label}: {image_format} header is not whole/parseable")
    if len(data) > MAX_BYTES:
        raise GateError(
            f"{label}: {len(data)} bytes exceeds the 1 MiB gate ({MAX_BYTES})"
        )
    width, height = dimensions
    if (width, height) != (WIDTH, HEIGHT):
        raise GateError(
            f"{label}: {width}x{height} pixels, gate wants exactly 1024x1024"
        )
    return image_format, width, height


def verify_output(dest, source_data):
    """Re-read the written output and prove it passes the gate as-is.

    Three independent checks on the bytes actually on disk: the full
    gate via :func:`validate_image`, byte-identity against the embedded
    asset, and a SHA-256 match (the digest the success line reports, so
    a human can confirm the graded file is the intended picture).
    Returns (image_format, sha256_hexdigest).
    """
    with open(dest, "rb") as fh:
        written = fh.read()
    image_format, _width, _height = validate_image(written, dest)
    if written != source_data:
        raise GateError(f"{dest}: output copy differs from assets/entry.jpg")
    digest = hashlib.sha256(written).hexdigest()
    if digest != hashlib.sha256(source_data).hexdigest():
        raise GateError(f"{dest}: SHA-256 differs from assets/entry.jpg")
    return image_format, digest


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    source = os.path.join(here, "assets", "entry.jpg")
    out_dir = os.environ.get("MAKEFUN_OUTPUT_DIR", "/output")
    dest = os.path.join(out_dir, "entry.png")

    try:
        with open(source, "rb") as fh:
            data = fh.read()
        # Refuse to ship anything the scorer would reject: validate the
        # embedded asset before a single output byte is written.
        validate_image(data, "assets/entry.jpg")

        os.makedirs(out_dir, exist_ok=True)
        with open(dest, "wb") as fh:
            fh.write(data)

        image_format, digest = verify_output(dest, data)
    except GateError as exc:
        sys.exit(str(exc))
    print(
        f"wrote {dest}: {len(data)} bytes, 1024x1024 {image_format}, "
        f"sha256 {digest}, gate OK"
    )


if __name__ == "__main__":
    main()
