# Fortanix Rust SGX Architecture Diagrams

This document provides architectural diagrams explaining how components in the Fortanix Rust SGX system work together.

## 1. High-Level System Architecture

```mermaid
graph TB
    subgraph "Development Layer"
        RustCode[Rust Application Code]
        SGXTarget[x86_64-fortanix-unknown-sgx Target]
    end
    
    subgraph "Build Tools"
        FortanixTools[fortanix-sgx-tools]
        SGXSTools[sgxs-tools]
        ELF2SGXS[ftxsgx-elf2sgxs]
        SGXSSign[sgxs-sign]
    end
    
    subgraph "Runtime Components"
        EnclaveRunner[enclave-runner]
        SGXSLoader[sgxs-loaders]
        AsyncUsercalls[async-usercalls]
        FortanixABI[fortanix-sgx-abi]
    end
    
    subgraph "Intel SGX Infrastructure"
        AESM[AESM Service]
        DCAP[DCAP Libraries]
        SGXDriver[SGX Driver]
        SGXHardware[SGX Hardware]
    end
    
    subgraph "Attestation & Security"
        IAS[Intel Attestation Service]
        PCS[Provisioning Certification Service]
        QuoteGen[Quote Generation]
        QuoteVerify[Quote Verification]
    end
    
    RustCode --> SGXTarget
    SGXTarget --> FortanixTools
    FortanixTools --> ELF2SGXS
    ELF2SGXS --> SGXSSign
    SGXSSign --> EnclaveRunner
    EnclaveRunner --> SGXSLoader
    EnclaveRunner --> AsyncUsercalls
    AsyncUsercalls --> FortanixABI
    SGXSLoader --> SGXDriver
    SGXDriver --> SGXHardware
    AESM --> QuoteGen
    DCAP --> QuoteVerify
    QuoteGen --> IAS
    QuoteGen --> PCS
```

## 2. SGX Enclave Lifecycle

```mermaid
sequenceDiagram
    participant Dev as Developer
    participant Cargo as Cargo Build
    participant Tools as SGX Tools
    participant Runner as Enclave Runner
    participant Loader as SGXS Loader
    participant HW as SGX Hardware
    
    Dev->>Cargo: cargo build --target x86_64-fortanix-unknown-sgx
    Cargo->>Cargo: Compile to ELF binary
    Cargo->>Tools: ftxsgx-elf2sgxs (convert ELF to SGXS)
    Tools->>Tools: Set heap/stack/thread configuration
    Tools->>Tools: sgxs-sign (sign enclave)
    Tools-->>Dev: Generated .sgxs and .sig files
    
    Dev->>Runner: ftxsgx-runner (execute enclave)
    Runner->>Loader: Load SGXS file
    Loader->>HW: Create enclave (ECREATE)
    HW-->>Loader: Enclave ID
    Loader->>HW: Add pages (EADD)
    Loader->>HW: Initialize enclave (EINIT)
    HW-->>Loader: Enclave ready
    Runner->>HW: Enter enclave (EENTER)
    HW->>HW: Execute enclave code
    HW-->>Runner: Exit enclave (EEXIT)
    Runner-->>Dev: Execution results
```

## 3. Attestation Flow

```mermaid
graph LR
    subgraph "Enclave"
        App[Application]
        Report[EREPORT]
    end
    
    subgraph "Platform"
        QE[Quoting Enclave]
        PCE[Provisioning Cert Enclave]
        AESM[AESM Service]
    end
    
    subgraph "Remote Services"
        IAS[Intel Attestation Service]
        PCCS[PCCS Server]
        PCS[Intel PCS API]
    end
    
    subgraph "Verifier"
        Client[Client Application]
        Verify[Quote Verification]
    end
    
    App -->|1. Generate| Report
    Report -->|2. Send to| QE
    QE -->|3. Sign with| PCE
    PCE -->|4. Get cert from| AESM
    AESM -->|5. Fetch from| PCCS
    PCCS -->|6. Cache from| PCS
    QE -->|7. Generate quote| Client
    Client -->|8. Verify with| Verify
    Verify -->|9. Check against| IAS
    Verify -->|10. Validate cert| PCCS
```

## 4. Build and Deployment Pipeline

```mermaid
graph TD
    subgraph "Development"
        Code[Rust Source Code]
        Tests[Unit/Integration Tests]
    end
    
    subgraph "Build Process"
        NightlyRust[Nightly Rust Compiler]
        TargetSGX[SGX Target Triple]
        BuildFlags[Build Flags<br/>- LVI Hardening<br/>- Clang-18]
    end
    
    subgraph "Artifact Generation"
        ELF[ELF Binary]
        SGXS[SGXS Format]
        Signed[Signed Enclave]
    end
    
    subgraph "Deployment Options"
        Local[Local SGX Hardware]
        Cloud[Cloud SGX Instances]
        Nitro[AWS Nitro Enclaves]
    end
    
    Code --> NightlyRust
    Tests --> NightlyRust
    NightlyRust --> TargetSGX
    TargetSGX --> BuildFlags
    BuildFlags --> ELF
    ELF -->|ftxsgx-elf2sgxs| SGXS
    SGXS -->|sgxs-sign| Signed
    Signed --> Local
    Signed --> Cloud
    Code -->|fortanix-vme| Nitro
```

## 5. Component Interaction Diagram

```mermaid
graph TB
    subgraph "Application Layer"
        UserApp[User Application]
        EMApp[EM-App<br/>Certificate Management]
    end
    
    subgraph "Enclave Runtime"
        EnclaveCode[Enclave Code]
        RSLibc[rs-libc]
        StdLib[Rust std for SGX]
    end
    
    subgraph "Communication Layer"
        IPCQueue[IPC Queue]
        AsyncCalls[Async Usercalls]
        SyncCalls[Sync Usercalls]
    end
    
    subgraph "SGX Core Components"
        AESMClient[AESM Client]
        DCAPProvider[DCAP Provider]
        DCAPQL[DCAP-QL]
        SGXLoaders[SGX Loaders]
    end
    
    subgraph "Hardware Abstraction"
        ISGXDriver[isgx Driver]
        SGXCommon[sgx_enclave_common]
        IntelSGX[Intel SGX Hardware]
    end
    
    UserApp <--> EMApp
    UserApp --> EnclaveCode
    EnclaveCode --> RSLibc
    EnclaveCode --> StdLib
    EnclaveCode <--> AsyncCalls
    EnclaveCode <--> SyncCalls
    AsyncCalls --> IPCQueue
    SyncCalls --> IPCQueue
    IPCQueue --> SGXLoaders
    EMApp --> AESMClient
    AESMClient --> DCAPProvider
    DCAPProvider --> DCAPQL
    SGXLoaders --> ISGXDriver
    SGXLoaders --> SGXCommon
    ISGXDriver --> IntelSGX
    SGXCommon --> IntelSGX
```

## 6. Data Flow in Enclave Execution

```mermaid
flowchart LR
    subgraph "Host Process"
        HostMem[Host Memory]
        Runner[ftxsgx-runner]
    end
    
    subgraph "Enclave"
        ECALL[ECALL Entry]
        UserCode[User Code]
        OCALL[OCALL Exit]
    end
    
    subgraph "Usercalls"
        Alloc[alloc]
        Free[free]
        Read[read]
        Write[write]
        Exit[exit]
    end
    
    HostMem -->|1. Load enclave| Runner
    Runner -->|2. EENTER| ECALL
    ECALL -->|3. Execute| UserCode
    UserCode -->|4. Request service| OCALL
    OCALL -->|5. EEXIT| Runner
    Runner -->|6. Handle usercall| Usercalls
    Usercalls -->|7. Return result| Runner
    Runner -->|8. ERESUME| ECALL
    UserCode -->|9. Complete| Exit
    Exit -->|10. Final EEXIT| Runner
```

## 7. Testing Infrastructure

```mermaid
graph TD
    subgraph "Test Types"
        Unit[Unit Tests<br/>src/*.rs]
        Integration[Integration Tests<br/>tests/*.rs]
        Live[Live Hardware Tests<br/>live_quote.rs]
        Examples[Example Tests<br/>examples/*/test.sh]
    end
    
    subgraph "Test Execution"
        CargoTest[cargo test]
        SGXTest[cargo +nightly test<br/>--target sgx]
        Scripts[Test Scripts]
    end
    
    subgraph "Test Environment"
        MockSGX[Mock SGX]
        SimSGX[SGX Simulation]
        RealSGX[Real SGX Hardware]
    end
    
    Unit --> CargoTest
    Integration --> CargoTest
    Live --> SGXTest
    Examples --> Scripts
    
    CargoTest --> MockSGX
    SGXTest --> SimSGX
    SGXTest --> RealSGX
    Scripts --> RealSGX
```

## 8. Security Boundaries

```mermaid
graph TB
    subgraph "Untrusted Zone"
        Host[Host Application]
        OS[Operating System]
        Hypervisor[Hypervisor]
        Network[Network Stack]
    end
    
    subgraph "SGX Security Perimeter"
        EnclaveMemory[Encrypted Memory]
        CPUPackage[CPU Package]
    end
    
    subgraph "Trusted Zone"
        EnclaveApp[Enclave Application]
        Secrets[Secrets/Keys]
        SensitiveData[Sensitive Data]
    end
    
    Host -.->|ECALL/OCALL| EnclaveApp
    OS -.->|Cannot access| EnclaveMemory
    Hypervisor -.->|Cannot access| EnclaveMemory
    Network -.->|Encrypted channel| EnclaveApp
    
    EnclaveApp --> Secrets
    EnclaveApp --> SensitiveData
    Secrets --> EnclaveMemory
    SensitiveData --> EnclaveMemory
    EnclaveMemory --> CPUPackage
    
    style EnclaveMemory fill:#90EE90
    style CPUPackage fill:#90EE90
    style EnclaveApp fill:#90EE90
    style Secrets fill:#FFD700
    style SensitiveData fill:#FFD700
```

## Component Descriptions

### Core Components

- **fortanix-sgx-tools**: Command-line tools for building and running SGX enclaves
- **sgxs**: Library for SGXS file format handling and enclave measurement
- **enclave-runner**: Runtime for loading and executing SGX enclaves
- **fortanix-sgx-abi**: ABI definitions for communication between host and enclave
- **async-usercalls**: Asynchronous interface for enclave-to-host calls

### Attestation Components

- **aesm-client**: Client for Intel's AESM service for quote generation
- **dcap-ql**: Data Center Attestation Primitives Quote Library
- **pcs**: Provisioning Certification Service client
- **ias**: Intel Attestation Service client

### Support Components

- **rs-libc**: Minimal libc implementation for SGX enclaves
- **ipc-queue**: Inter-process communication queue for enclave communication
- **em-app**: Enclave Manager application for certificate management

### Platform Extensions

- **fortanix-vme**: Support for AWS Nitro Enclaves
- **sgx-isa**: SGX instruction set architecture definitions
- **sgx_pkix**: PKI extensions for SGX attestation