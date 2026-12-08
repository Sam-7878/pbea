# Multi-OS Zero-Trust Distributed Architecture Design

This document specifies the HETE system's Zero-Trust separation model. It establishes the design requirements for running the HETE Core Security Layer inside an isolated OpenBSD 7.9 virtual machine, separating it physically and privilege-wise from the Process and Consensus layers running on WSL2 Ubuntu 24.04.

---

## 1. Physical & Logical Privilege Separation

Rather than running the entire banking and transaction validation stack on a single operating system, HETE enforces a **Zero-Trust Network Isolation (ZTNI)** model. The stack is split into three layers:

```
+-------------------------------------------------------+
|                   Windows Host OS                     |
|                                                       |
|   +--------------------------+                        |
|   |    WSL2 Ubuntu 24.04     |                        |
|   |                          |                        |
|   |  - API Gateway / Facade  |                        |
|   |  - CosmWasm Consensus    |                        |
|   |  - ML GNN Pipelines      |                        |
|   +------------+-------------+                        |
|                |                                      |
|                | TCP Socket Query (Port 50051)        |
|                v                                      |
|   +------------+-------------+                        |
|   |    Hyper-V OpenBSD 7.9   |                        |
|   |                          |                        |
|   |  - HETE Security Core    |                        |
|   |    (pledge & unveil)     |                        |
|   +--------------------------+                        |
+-------------------------------------------------------+
```

1. **Process Layer (WSL2 Ubuntu)**:
   - Contains KFTC OpenAPI Facade (Axum REST API), issuing tokens, translating request formats, and handling communication.
2. **Consensus Layer (WSL2 Ubuntu)**:
   - Contains Cosmos-SDK/wasmd validator nodes and CosmWasm smart contracts.
3. **Core Security Layer (OpenBSD 7.9)**:
   - Contains the `verifier` server. It performs cryptographic validation of 3-Key DID derivations and Query Context constraints.

---

## 2. OpenBSD OS-Level Sandboxing

The Core Security Layer runs on OpenBSD to take advantage of its unique, low-overhead kernel-level isolation mechanisms:

### A. Filesystem Isolation (`unveil`)
Immediately after opening the TCP socket, the verifier invokes:
```rust
libc::unveil(std::ptr::null(), std::ptr::null());
```
This hides the entire filesystem from the process address space. If an attacker gains remote code execution (RCE) on the verifier through a parsing exploit, they cannot read, write, or list any files on the system, preventing data exfiltration or malware persistence.

### B. Syscall Restrictions (`pledge`)
The verifier also limits its allowed system calls:
```rust
libc::pledge(promises.as_ptr(), std::ptr::null()); // promises = "stdio inet"
```
This locks down the process privileges. It is only permitted to perform basic standard input/output (`stdio`) and network sockets operations (`inet`). If the compromised process attempts to launch a shell (`execve`), mount a folder, or create a raw socket, the OpenBSD kernel instantly aborts the process (`SIGABRT`).

---

## 3. Sequence Flow Diagram (CQRS & Validation)

```mermaid
sequenceDiagram
    autonumber
    actor Client as KFTC Client / Burde App
    participant Facade as KFTC OpenAPI Facade (Ubuntu)
    participant Verifier as Sandboxed Verifier (OpenBSD)
    participant Contract as CosmWasm Contract (Ubuntu)

    Client->>Facade: POST /openapi/transfer/withdraw (Bearer Token)
    Note over Facade: Decodes JWT claims & constructs QueryContext
    Facade->>Verifier: TCP socket query (Credential, Context, Scope, Time)
    Note over Verifier: 1. Checks 3-Key DID integrity<br/>2. Verifies temporal window, rate limits & scopes
    Verifier-->>Facade: Return VerificationResponse (valid: true/false)
    
    alt Verification fails
        Facade-->>Client: Return HTTP 403 Forbidden
    else Verification succeeds
        Facade->>Contract: Execute deposit/withdraw transaction
        Note over Contract: Executes double-entry balance updates
        Contract-->>Facade: Confirm txn status & emit block events
        Facade-->>Client: Return KFTC Success Response
    end
```

---

## 4. Integration Specifications for Future Projects

All future services (such as drone tactical controllers, voting engines, or savings pipelines) that process critical transactions must follow this paradigm:
1. **Separation**: Split the frontend API or network relayers from the verification engine.
2. **Interface**: The relayer queries the verifier via a lightweight JSON socket protocol.
3. **Sandbox Enforcement**: Compile the verification engine for OpenBSD and activate `pledge` and `unveil` immediately after setup.
