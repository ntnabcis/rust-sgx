# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

The Fortanix Rust Enclave Development Platform (EDP) is a comprehensive platform for developing Intel SGX secure enclaves in Rust. This repository contains the tools, libraries, and runtime components needed to build and run secure enclaves using the `x86_64-fortanix-unknown-sgx` target.

## Key Architecture Components

### Main Workspace Structure
- **intel-sgx/**: Core Intel SGX support including AESM client, DCAP attestation, enclave runner, and SGX tools
- **fortanix-vme/**: Fortanix Virtual Machine Extensions support for AWS Nitro Enclaves
- **em-app/**: Enclave Manager application for certificate management and attestation
- **ipc-queue/**: Inter-process communication queue implementations
- **rs-libc/**: Rust libc implementation for SGX enclaves
- **examples/**: Various example applications demonstrating SGX functionality

### Critical Libraries
- **sgxs**: Core SGXS file format handling and enclave loading
- **enclave-runner**: Runtime for executing SGX enclaves
- **fortanix-sgx-abi**: ABI definitions for Fortanix SGX platform
- **async-usercalls**: Asynchronous user-mode calls from enclaves
- **dcap-ql**: Data Center Attestation Primitives Quote Library

## Development Commands

### Initial Setup
```bash
# Install build dependencies (Ubuntu/Debian)
./install_build_deps.sh

# Install Rust SGX target and tools
rustup target add x86_64-fortanix-unknown-sgx --toolchain nightly
cargo install fortanix-sgx-tools sgxs-tools

# Configure cargo runner
echo '[target.x86_64-fortanix-unknown-sgx]' >> ~/.cargo/config
echo 'runner = "ftxsgx-runner-cargo"' >> ~/.cargo/config
```

### Building
```bash
# Build entire workspace
cargo build

# Build for SGX target
cargo +nightly build --target x86_64-fortanix-unknown-sgx

# Build specific component
cargo build -p fortanix-sgx-tools
```

### Testing
```bash
# Run all tests
cargo test

# Run SGX-specific tests (requires SGX hardware/simulation)
cargo +nightly test --target x86_64-fortanix-unknown-sgx

# Run tests for specific package
cargo test -p sgxs

# Check SGX hardware status
sgx-detect
```

### Running SGX Enclaves
```bash
# Run an enclave directly
cargo +nightly run --target x86_64-fortanix-unknown-sgx

# Convert ELF to SGXS format
ftxsgx-elf2sgxs target/x86_64-fortanix-unknown-sgx/debug/myapp --heap-size 0x20000 --stack-size 0x20000 --threads 1 --debug

# Sign an enclave
sgxs-sign --key private.pem target/x86_64-fortanix-unknown-sgx/debug/myapp.sgxs myapp.sig -d --xfrm 7/0 --isvprodid 0 --isvsvn 0
```

## Testing Infrastructure

Tests are organized by component:
- Unit tests within each crate's `src/` directory  
- Integration tests in `tests/` directories
- Live hardware tests requiring SGX: `tests/live_quote.rs` files
- Example applications with test scripts: `examples/*/test.sh`

Environment variables for testing:
- `PCS_API_KEY`: Intel Provisioning Certification Service API key
- `PCCS_URL`: URL for PCCS server
- `RUST_BACKTRACE=1`: Enable backtrace for debugging

## Release Process

Releases are managed through GitHub Actions:
- Create a new release with tag format: `${crate_name}_v${version}`
- The `release.yml` workflow automatically publishes to crates.io
- Version bumps should be done in the respective `Cargo.toml` files

## Important Implementation Notes

1. **Security-Critical Code**: This codebase implements SGX enclave functionality. All code modifications must maintain security guarantees and proper enclave isolation.

2. **ABI Compatibility**: The `fortanix-sgx-abi` defines the interface between enclaves and the host. Changes here require careful coordination.

3. **Attestation Flow**: The attestation process involves multiple components (AESM, DCAP, PCS). Understanding the flow through `aesm-client`, `dcap-ql`, and `pcs` is essential.

4. **Build Flags**: Critical environment variables for builds:
   - `CFLAGS_x86_64_fortanix_unknown_sgx`: Includes LVI hardening flags
   - `CC_x86_64_fortanix_unknown_sgx`: Must use clang-18
   - Nightly Rust is required for the SGX target

5. **Workspace Dependencies**: Several crates are patched in `Cargo.toml` to use Fortanix forks for SGX compatibility.