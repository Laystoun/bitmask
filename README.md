# BitMask

**BitMask** is a command-line cryptographic application written in C++17, designed to provide efficient and flexible data encryption through multiple cryptographic algorithms.

The project focuses on cryptographic primitives, low-level optimization, and performance-oriented implementation, combining portable C++ code with hardware acceleration where available.

## Features

### Cryptographic algorithms

BitMask provides a modular cryptographic architecture supporting multiple encryption algorithms and operating modes.

- **Kuznyechik (GOST R 34.12-2015)** — block cipher implementation with ECB and CBC modes.
- **ChaCha20** — stream cipher implementation based on RFC 8439, including an AVX2-optimized implementation.
- **AES-256** — 256-bit Advanced Encryption Standard support.

### Performance optimization

Performance is an important aspect of BitMask. The project uses several techniques to improve execution speed:

- **AVX2 SIMD** — parallel processing of multiple data blocks.
- **OpenMP** — multithreaded computation.
- **CPU feature detection** — runtime identification of supported processor instruction sets.
- **Compiler optimizations** — optimized builds using GCC and C++17.

### Cryptographic utilities

The project also includes supporting components for cryptographic operations:

- SHA-256 hashing.
- HMAC-SHA256 authentication.
- PKCS padding utilities.
- Key management and cryptographic helper functions.
- CPU capability detection.

## Project Structure

```text
bitmask/
│
├── Include/
│   ├── sodium/              # libsodium headers and library
│   └── npcap/               # bundled Npcap dependencies
│
├── crypto/
│   ├── utils/
│   │   ├── auth/            # authentication utilities
│   │   ├── cpu/             # CPU feature detection
│   │   └── key_utils.cpp    # key-related utilities
│   │
│   ├── kyznechik.cpp        # Kuznyechik implementation
│   ├── kyznechik.h
│   ├── kyznechik_avx2.cpp   # AVX2 implementation
│   ├── kyz_cbc.cpp          # CBC mode
│   ├── chacha20-avx.cpp     # AVX2 ChaCha20 implementation
│   ├── SHA256.cpp           # SHA-256
│   └── pkcs.cpp             # PKCS padding
│
├── shell/
│   ├── log/                 # logging components
│   ├── main.cpp             # application entry point
│   ├── shell.cpp            # CLI implementation
│   └── shell.h
│
├── CMakeLists.txt
├── .gitignore
└── README.md
```

### Directory overview

| Directory | Description |
|---|---|
| `Include/` | Third-party dependencies and external libraries. |
| `crypto/` | Cryptographic algorithms and their implementations. |
| `crypto/utils/` | Supporting cryptographic utilities and CPU detection. |
| `shell/` | Command-line interface and application logic. |
| `shell/log/` | Logging and console output functionality. |

## Requirements

- C++17 compatible compiler.
- CMake 3.22 or newer.
- GCC / MinGW-w64.
- OpenMP.
- libsodium.

AVX2 support is required for executing AVX2-specific implementations.

## Building

Clone the repository:

```bash
git clone https://github.com/Laystoun/bitmask.git
cd bitmask
```

Configure the project:

```bash
cmake -B build -G Ninja -DCMAKE_RELEASE_TYPE=Release
```

Build:

```bash
cmake --build build --config Release
```

The executable is generated in the `build/` directory.

## Usage

BitMask provides a command-line interface for selecting cryptographic operations and encryption parameters.

Example:

```bash
bitmask crypto --input ./document.txt --mode chacha20 --encrypt
```

Available parameters and supported operations can be inspected through the application's help command:

```bash
bitmask --help
```

## Security Notice

BitMask is a cryptographic software project under active development.

The security of encrypted data depends not only on the underlying cipher but also on the selected encryption mode, key generation, nonce management, and implementation details.

In particular, ECB mode does not provide semantic security for structured data, and raw ChaCha20 does not provide authentication or integrity protection.

Do not assume that every available algorithm and mode provides authenticated encryption.

## License

See the repository for licensing information.