# Anchor-DKG & GJKR-DKG Artifact
[![DOI](https://zenodo.org/badge/1274019504.svg)](https://doi.org/10.5281/zenodo.20756820)


This repository contains a pure Java implementation and benchmarking suite for the Anchor-DKG protocol, alongside a baseline implementation of the GJKR-DKG protocol. It does not rely on external C/C++ native libraries, so the measurements reflect Java-only computational efficiency rather than platform-specific native acceleration.

This artifact is fully self-contained and designed to be easily reproducible using Docker. 


---


## Quick Start (Using Docker)


Docker is the recommended execution vector for this artifact. 

### 1. Build the Artifact Image
Run the following build command from the root directory of the repository:
```bash
docker build -t anchor-dkg-benchmark .
```
> **Note:** The initial build may take 1–2 minutes while Maven pulls the standard public dependencies (BouncyCastle, Guava, Rings, JUnit) from Maven Central. The local `mpc4j` library is resolved directly from the bundled `libs/` folder.

### 2. Execute the Benchmarks
To run the automated benchmarking script and print real-time execution statistics to the console, execute:
```bash
docker run --name dkg-eval --rm anchor-dkg-benchmark
```
The console will display millisecond execution latencies across configured protocol sizes where $n \in \{16,32,64,128,256,512\}$ and threshold bounds $t \in \{n/2,4n/5\}$.

### 3. Extract Performance Data CSV
The benchmark writes an aggregated, tabular matrix to a persistent file named `benchmark_results.csv`. To extract this file to your host filesystem for analysis or plotting without destroying the container context, run the benchmark container without the `--rm` flag:

```bash
# 1. Run the benchmark run to completion in the container space
docker run --name dkg-eval anchor-dkg-benchmark

# 2. Extract the resulting tabular matrix directly to your host machine
docker cp dkg-eval:/app/benchmark_results.csv ./benchmark_results.csv

# 3. Purge the stopped evaluation container
docker rm dkg-eval
```

---

## Manual Execution (Native Host System)

If you prefer to run the benchmark natively within your host development environment:

1. Verify that your system path resolves **Java 17** and **Maven 3.9+**.
2. Make the benchmarking orchestration wrapper executable:
   ```bash
   chmod +x run_benchmarks.sh
   ```
3. Run the script:
   ```bash
   ./run_benchmarks.sh
   ```

The execution metrics will populate within a newly generated `benchmark_results.csv` file located in your project's root folder.


---

## Scope and Benchmarking Methodology

Please note the following design characteristics regarding the scope of this implementation and its automated benchmarks:

* **Academic Proof of Concept:** This codebase is a research prototype intended strictly for academic peer review and artifact evaluation. It is not audited for production deployment and is not suitable for direct real-world use.
* **Pure Java Implementation:** The implementation is deliberately pure Java and does not use external C/C++ libraries. This keeps the benchmark focused on Java computation efficiency for the Anchor-DKG schemes rather than platform-specific native performance optimizations.
* **Local Computation Isolation:** To strictly isolate and evaluate the cryptographic computational overhead of the core protocols, the benchmarks measure local CPU costs only. Network transport layers, message serialization overheads, and network latencies are intentionally excluded.
* **Simulated Multi-Party Input:** To evaluate how a single node scales when processing messages from $n$ distinct parties without the immense infrastructure overhead of orchestrating $n$ separate containers, `BenchmarkUtils.java` generates simulated inputs by safely cloning a single honest node's cryptographic outputs.
* **Simulated Round 5 Execution:** In Anchor-DKG's fifth round, a node verifies zero-knowledge proofs from all other parties. Because our benchmark environment simulates inputs by cloning a single node's output, strict verification of these identical proofs against non-identical protocol commitments would cause the state machine to reject and abort. To capture the precise, real-world computational cost without an early abort, we use specialized `fakeRoundFive` (and `fakeProtocolEnd` for GJKR) execution blocks. These methods execute the exact heavy cryptographic primitives (e.g., Pedersen commitments and NIZK proof verification) to capture accurate CPU execution times, but bypass final boolean conditional flags to force a successful "happy path" protocol completion.

---

## Repository Structure

Reviewers looking to audit or inspect the underlying cryptographic implementations can navigate via the following structure:

```plaintext
├── libs/
│   └── mpc4j-common-tool-1.1.1.jar  <- Pre-bundled pure-Java library archive
├── src/
│   ├── main/java/demo/
│   │   ├── AnchorDkgNode.java       <- Core logic and round state-machine for Anchor-DKG
│   │   ├── EccZpPoly.java           <- Polynomial operations over a scalar field of an elliptic curve
│   │   ├── EccZpPolyFactory.java    <- Factory pattern for instantiating polynomial operations
│   │   ├── EccZpPolyNTL.java        <- Specific implementation library for polynomial operations
│   │   ├── GjkrDkgNode.java         <- Core logic and baseline implementation for GJKR-DKG
│   │   ├── LagrangeBasisModP.java   <- Computes Lagrange basis polynomials modulo P for reconstruction
│   │   ├── PolyCommitVerify.java    <- Verifies polynomial commitments underlying Anchor-DKG
│   │   └── ZkUtilities.java         <- Zero-knowledge proof generation and verification algorithms for Anchor-DKG
│   └── test/java/demo/
│       ├── AnchorDkgNodeTest.java   <- Functional correctness & public key reconstruction tests
│       ├── GjkrDkgNodeTest.java     <- Functional correctness tests for baseline GJKR
│       ├── BenchmarkRunner.java     <- Automated benchmarking execution engine
│       └── BenchmarkUtils.java      <- Input simulation utility suite
├── pom.xml                          <- Consolidated Maven project object model
├── Dockerfile                       <- Multi-stage container definition file
└── run_benchmarks.sh                <- Master automation orchestration script
```

---

## AI Usage Disclosure

A significant portion of the structural boilerplate code, unit tests, benchmarking framework components, and documentation in this repository was generated with the assistance of an AI coding assistant (Google's Gemini Code Assist). Its contributions include:

* Generating round-by-round assertions for `AnchorDkgNodeTest.java` and `GjkrDkgNodeTest.java`.
* Designing the `BenchmarkRunner.java` execution entry point and the `run_benchmarks.sh` shell wrapper.
* Drafting and formatting the `README.md` and `Dockerfile`.

The core cryptographic primitives, mathematical protocol logic, and state-machine sequence constraints in `AnchorDkgNode.java` and `GjkrDkgNode.java` were produced by the human author, with the AI tool used solely for quality adjustments and routine debugging.

