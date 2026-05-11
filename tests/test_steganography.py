import struct
from pathlib import Path

import pytest

from steganography import SteganographyError, decode_payload, encode_payload, load_bmp


def write_bmp(path: Path, width: int = 24, height: int = 24, bpp: int = 24) -> None:
    bytes_per_pixel = bpp // 8
    row_size = ((bpp * width + 31) // 32) * 4
    pixel_offset = 54
    pixel_data_size = row_size * height
    file_size = pixel_offset + pixel_data_size

    header = bytearray()
    header.extend(b"BM")
    header.extend(struct.pack("<IHHI", file_size, 0, 0, pixel_offset))
    header.extend(struct.pack("<IiiHHIIiiII", 40, width, height, 1, bpp, 0, pixel_data_size, 2835, 2835, 0, 0))

    pixels = bytearray(pixel_data_size)
    for row in range(height):
        for col in range(width):
            start = row * row_size + col * bytes_per_pixel
            pixels[start : start + 3] = bytes([(row * 7 + col) % 256, (row + col * 5) % 256, 190])
            if bpp == 32:
                pixels[start + 3] = 255

    path.write_bytes(header + pixels)


def test_encode_and_decode_text_payload(tmp_path: Path) -> None:
    source = tmp_path / "source.bmp"
    encoded = tmp_path / "encoded.bmp"
    write_bmp(source)

    encode_payload(source, encoded, b"Secret message")

    assert decode_payload(encoded) == b"Secret message"
    assert source.read_bytes() != encoded.read_bytes()


def test_encode_and_decode_binary_payload_in_32_bit_bmp(tmp_path: Path) -> None:
    source = tmp_path / "source32.bmp"
    encoded = tmp_path / "encoded32.bmp"
    payload = bytes([0, 1, 2, 250, 255])
    write_bmp(source, bpp=32)

    encode_payload(source, encoded, payload)

    assert decode_payload(encoded) == payload


def test_capacity_accounts_for_internal_header(tmp_path: Path) -> None:
    source = tmp_path / "source.bmp"
    write_bmp(source, width=8, height=8)

    image = load_bmp(source)

    assert image.capacity_bytes == 16


def test_rejects_payload_that_is_too_large(tmp_path: Path) -> None:
    source = tmp_path / "source.bmp"
    encoded = tmp_path / "encoded.bmp"
    write_bmp(source, width=8, height=8)

    with pytest.raises(SteganographyError, match="Payload is too large"):
        encode_payload(source, encoded, b"x" * 17)


def test_decode_rejects_image_without_payload(tmp_path: Path) -> None:
    source = tmp_path / "source.bmp"
    write_bmp(source)

    with pytest.raises(SteganographyError, match="No steganography payload"):
        decode_payload(source)


def test_decode_rejects_tiny_image_without_enough_header_bits(tmp_path: Path) -> None:
    source = tmp_path / "tiny.bmp"
    write_bmp(source, width=1, height=1)

    with pytest.raises(SteganographyError, match="not contain enough data"):
        decode_payload(source)
