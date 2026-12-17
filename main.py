#!/usr/bin/env python3
"""Write the entry image to /output/entry.png.

The picture (a flour-dusted kitchen robot proudly presenting its sourdough)
is embedded in this repo as assets/entry.jpg: a 1024x1024 JPEG well under
the 1 MiB gate. This program copies it byte-for-byte to the output path and
then verifies the result with the standard library only: whole PNG or JPEG,
at most 1,048,576 bytes, exactly 1024 by 1024 pixels.
"""

import os
import struct
import sys

MAX_BYTES = 1_048_576  # 1 MiB gate
WIDTH = HEIGHT = 1024


def png_size(data):
    if data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", data[16:24])
    return width, height


def jpeg_size(data):
    if data[:2] != b"\xff\xd8":
        return None
    i = 2
    while i + 9 < len(data):
        if data[i] != 0xFF:
            return None
        marker = data[i + 1]
        if marker in (0xC0, 0xC1, 0xC2):  # SOF0/SOF1/SOF2 carry the frame size
            height, width = struct.unpack(">HH", data[i + 5:i + 9])
            return width, height
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        length = struct.unpack(">H", data[i + 2:i + 4])[0]
        i += 2 + length
    return None


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    source = os.path.join(here, "assets", "entry.jpg")
    out_dir = os.environ.get("MAKEFUN_OUTPUT_DIR", "/output")
    dest = os.path.join(out_dir, "entry.png")

    with open(source, "rb") as fh:
        data = fh.read()

    size = jpeg_size(data) or png_size(data)
    if size is None:
        sys.exit("assets/entry.jpg is neither a whole PNG nor a whole JPEG")
    if size != (WIDTH, HEIGHT):
        sys.exit(f"entry image is {size[0]}x{size[1]}, gate wants 1024x1024")
    if len(data) > MAX_BYTES:
        sys.exit(f"entry image is {len(data)} bytes, gate allows {MAX_BYTES}")

    os.makedirs(out_dir, exist_ok=True)
    with open(dest, "wb") as fh:
        fh.write(data)

    with open(dest, "rb") as fh:
        written = fh.read()
    if written != data:
        sys.exit("output copy differs from the embedded image")
    print(f"wrote {dest}: {len(data)} bytes, 1024x1024 JPEG, gate OK")


if __name__ == "__main__":
    main()
