"""Hide and reveal messages inside uncompressed BMP images.

This module implements least-significant-bit (LSB) image steganography for
24-bit and 32-bit uncompressed BMP files. It stores a small header containing a
magic value and message length, followed by the UTF-8 or binary payload.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path
from typing import Iterable, Iterator

MAGIC = b"STEG"
HEADER_SIZE = len(MAGIC) + 4
SUPPORTED_BPP = {24, 32}


class SteganographyError(ValueError):
    """Raised when an image cannot hide or reveal a payload."""


class BmpImage:
    """A minimal parser for uncompressed 24-bit and 32-bit BMP files."""

    def __init__(self, data: bytearray) -> None:
        self.data = data
        self.pixel_offset, self.width, self.height, self.bpp, self.compression = self._parse_header(data)
        if self.bpp not in SUPPORTED_BPP:
            raise SteganographyError(
                f"Unsupported BMP bit depth: {self.bpp}. Use a 24-bit or 32-bit BMP image."
            )
        if self.compression != 0:
            raise SteganographyError("Compressed BMP images are not supported. Use BI_RGB/uncompressed BMP.")

        self.abs_height = abs(self.height)
        self.bytes_per_pixel = self.bpp // 8
        self.row_size = ((self.bpp * self.width + 31) // 32) * 4
        required_size = self.pixel_offset + self.row_size * self.abs_height
        if required_size > len(self.data):
            raise SteganographyError("BMP file appears to be truncated or malformed.")

    @staticmethod
    def _parse_header(data: bytearray) -> tuple[int, int, int, int, int]:
        if len(data) < 54 or data[:2] != b"BM":
            raise SteganographyError("Input is not a valid BMP file.")

        pixel_offset = struct.unpack_from("<I", data, 10)[0]
        dib_header_size = struct.unpack_from("<I", data, 14)[0]
        if dib_header_size < 40:
            raise SteganographyError("Unsupported BMP DIB header. Use a Windows BITMAPINFOHEADER BMP.")

        width = struct.unpack_from("<i", data, 18)[0]
        height = struct.unpack_from("<i", data, 22)[0]
        planes = struct.unpack_from("<H", data, 26)[0]
        bpp = struct.unpack_from("<H", data, 28)[0]
        compression = struct.unpack_from("<I", data, 30)[0]

        if planes != 1:
            raise SteganographyError("Invalid BMP plane count.")
        if width <= 0 or height == 0:
            raise SteganographyError("BMP image dimensions must be positive.")

        return pixel_offset, width, height, bpp, compression

    @property
    def capacity_bits(self) -> int:
        """Number of data bits available across color channels."""
        return self.abs_height * self.width * 3

    @property
    def capacity_bytes(self) -> int:
        """Maximum payload bytes after reserving the internal header."""
        return max(0, (self.capacity_bits // 8) - HEADER_SIZE)

    def color_byte_indexes(self) -> Iterator[int]:
        """Yield indexes for blue, green, and red bytes for every pixel.

        For 32-bit BMP files the fourth byte is commonly alpha or reserved, so
        it is deliberately left unchanged to avoid introducing transparency
        artifacts.
        """
        for row in range(self.abs_height):
            row_start = self.pixel_offset + row * self.row_size
            for column in range(self.width):
                pixel_start = row_start + column * self.bytes_per_pixel
                yield pixel_start
                yield pixel_start + 1
                yield pixel_start + 2


def _bytes_to_bits(payload: bytes) -> Iterator[int]:
    for byte in payload:
        for shift in range(7, -1, -1):
            yield (byte >> shift) & 1


def _bits_to_bytes(bits: Iterable[int]) -> bytes:
    collected = bytearray()
    current = 0
    count = 0
    for bit in bits:
        current = (current << 1) | bit
        count += 1
        if count == 8:
            collected.append(current)
            current = 0
            count = 0
    if count:
        raise SteganographyError("Hidden payload ended on a partial byte.")
    return bytes(collected)


def _read_exact_bits(bit_stream: Iterator[int], bit_count: int) -> list[int]:
    try:
        return [next(bit_stream) for _ in range(bit_count)]
    except StopIteration as exc:
        raise SteganographyError("Image does not contain enough data for a hidden payload.") from exc


def load_bmp(path: str | Path) -> BmpImage:
    """Load and validate a BMP image from disk."""
    return BmpImage(bytearray(Path(path).read_bytes()))


def encode_payload(input_image: str | Path, output_image: str | Path, payload: bytes) -> None:
    """Hide bytes inside a BMP image and write the encoded image."""
    image = load_bmp(input_image)
    if len(payload) > image.capacity_bytes:
        raise SteganographyError(
            f"Payload is too large: {len(payload)} bytes provided, "
            f"but this image can store {image.capacity_bytes} bytes."
        )

    packed_payload = MAGIC + struct.pack("<I", len(payload)) + payload
    indexes = image.color_byte_indexes()
    for bit in _bytes_to_bits(packed_payload):
        index = next(indexes)
        image.data[index] = (image.data[index] & 0xFE) | bit

    Path(output_image).write_bytes(image.data)


def decode_payload(encoded_image: str | Path) -> bytes:
    """Reveal hidden bytes from an encoded BMP image."""
    image = load_bmp(encoded_image)
    bit_stream = ((image.data[index] & 1) for index in image.color_byte_indexes())

    header_bits = _read_exact_bits(bit_stream, HEADER_SIZE * 8)
    header = _bits_to_bytes(header_bits)
    magic = header[: len(MAGIC)]
    if magic != MAGIC:
        raise SteganographyError("No steganography payload was found in this BMP image.")

    payload_length = struct.unpack("<I", header[len(MAGIC) : HEADER_SIZE])[0]
    if payload_length > image.capacity_bytes:
        raise SteganographyError("Hidden payload length is invalid for this image.")

    payload_bits = _read_exact_bits(bit_stream, payload_length * 8)
    return _bits_to_bytes(payload_bits)


def _read_payload_from_args(args: argparse.Namespace) -> bytes:
    if args.message is not None:
        return args.message.encode("utf-8")
    if args.file is not None:
        return Path(args.file).read_bytes()
    raise SteganographyError("Provide either --message or --file when encoding.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Hide and reveal data in 24-bit or 32-bit uncompressed BMP images using LSB steganography."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    encode = subparsers.add_parser("encode", help="Hide a message or file in a BMP image")
    encode.add_argument("input", help="source BMP image")
    encode.add_argument("output", help="encoded BMP image to create")
    payload_group = encode.add_mutually_exclusive_group(required=True)
    payload_group.add_argument("-m", "--message", help="text message to hide")
    payload_group.add_argument("-f", "--file", help="file whose bytes should be hidden")

    decode = subparsers.add_parser("decode", help="Reveal hidden data from a BMP image")
    decode.add_argument("input", help="encoded BMP image")
    decode.add_argument("-o", "--output", help="write decoded bytes to a file instead of stdout")

    capacity = subparsers.add_parser("capacity", help="Show how many payload bytes a BMP image can hold")
    capacity.add_argument("input", help="BMP image to inspect")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "encode":
            encode_payload(args.input, args.output, _read_payload_from_args(args))
            print(f"Hidden payload written to {args.output}")
        elif args.command == "decode":
            payload = decode_payload(args.input)
            if args.output:
                Path(args.output).write_bytes(payload)
                print(f"Decoded payload written to {args.output}")
            else:
                sys.stdout.write(payload.decode("utf-8"))
                if payload and not payload.endswith(b"\n"):
                    sys.stdout.write("\n")
        elif args.command == "capacity":
            image = load_bmp(args.input)
            print(f"{image.capacity_bytes} bytes")
    except (SteganographyError, UnicodeDecodeError, OSError) as exc:
        parser.exit(1, f"error: {exc}\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
