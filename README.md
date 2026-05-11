# Data Hiding Using Image Steganography

A small Python command-line project for hiding text or binary files inside BMP images with least-significant-bit (LSB) steganography.

## What it does

The tool changes the least significant bit of each blue, green, and red color channel in a 24-bit or 32-bit uncompressed BMP image. Those tiny color changes are visually difficult to notice, but they can store a hidden payload that the same tool can later extract.

Supported images:

- 24-bit uncompressed BMP files
- 32-bit uncompressed BMP files, with the alpha/reserved byte preserved

> Use a lossless format. Saving an encoded image as JPEG will usually destroy the hidden data.

## Requirements

- Python 3.10 or newer
- No third-party packages are required for the application

`pytest` is only needed if you want to run the test suite.

## Usage

Show how much data an image can store:

```bash
python steganography.py capacity cover.bmp
```

Hide a text message:

```bash
python steganography.py encode cover.bmp encoded.bmp --message "Meet me at 10"
```

Reveal a text message:

```bash
python steganography.py decode encoded.bmp
```

Hide a file:

```bash
python steganography.py encode cover.bmp encoded.bmp --file secret.txt
```

Reveal hidden bytes into a file:

```bash
python steganography.py decode encoded.bmp --output recovered-secret.txt
```

## How the payload is stored

The encoded data is stored as:

1. A four-byte magic marker, `STEG`
2. A four-byte little-endian payload length
3. The original payload bytes

The image must have enough color-channel bits to store that header plus the payload. The `capacity` command reports the maximum payload size after reserving the header.

## Security note

LSB steganography hides the existence of data; it does not encrypt it. If the hidden content is sensitive, encrypt it before embedding it in the image.

## Run tests

```bash
python -m pytest
```
