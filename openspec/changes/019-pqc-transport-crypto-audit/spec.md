# Spec 019 - PQC Transport, Protocol and DNS Cryptographic Audit

## Status

Implemented. Builds on Spec 015 (structured observations) and Spec 016
(service reachability and protocol observations). Uses Go 1.26 standard-library
`crypto/tls` ML-KEM hybrid key exchange support with zero C/OpenSSL
dependencies.

## Motivation

Post-quantum cryptography (PQC) migration requires distinguishing urgent
Harvest Now, Decrypt Later (HNDL) exposure on key exchange from medium-term
signature migration and immediate classically broken cryptography. Vantage
already probes TLS, STARTTLS, HTTP(S), DNSSEC, DKIM, DANE and Certificate
Transparency behind a scope-enforced transport. Extending those bounded probes
with cryptographic observation fields and a deterministic PQC classifier gives
both standalone operators and embedding consumers (such as Trawl) trustworthy,
coverage-preserving transport and DNS crypto inventories plus CycloneDX 1.6
CBOM output.

## Requirements

### R1 - Structured TLS and STARTTLS cryptographic observations

`observation.ServiceEvidence` SHALL record:
- `tls_negotiated_group` (e.g. `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519`)
- `tls_pqc_supported` (`*bool`: `nil` when not assessed, `true` when hybrid or
  pure PQC key exchange was negotiated, `false` when probed and rejected)
- `tls_supported_versions` and `tls_negotiated_groups`
- Leaf and chain cryptographic metadata: `leaf_public_key_algorithm`,
  `leaf_public_key_bits`, `leaf_public_key_curve`, `leaf_signature_algorithm`,
  `chain_signature_algorithms`, and `cert_lifetime_days`.

All three TLS-capable probes (`probe.TLS`, `probe.StartTLS`, and `probe.HTTP`
for HTTPS) SHALL populate these fields from `tls.ConnectionState`. When
`ProbeCrypto` is enabled on `probe.TLSOptions` or `probe.Profile`, Vantage
SHALL perform at most two additional bounded, scope-enforced handshakes to
establish PQC hybrid group acceptance and TLS 1.3 versus TLS 1.2 capability.

### R2 - Bounded non-authenticating SSH KEXINIT probe

`observation.ServiceLayerSSH` (`"ssh"`) SHALL perform a bounded RFC 4253
banner and `SSH_MSG_KEXINIT` exchange without authenticating or negotiating
user sessions. It SHALL record `ssh_kex_algorithms`, `ssh_host_key_algorithms`,
`ssh_encryption_algorithms`, `ssh_mac_algorithms`, and `ssh_pqc_supported`
(true when offering hybrid PQC key exchange such as `mlkem768x25519-sha256`,
`mlkem1024nistp384-sha384`, or `sntrup761x25519-sha512@openssh.com`).

### R3 - Shared deterministic PQC taxonomy and policy profiles

`pkg/pqc` SHALL classify observed primitives deterministically across:
- `QuantumStatus`: `pqc_pure`, `pqc_hybrid`, `quantum_vulnerable_kex`,
  `quantum_vulnerable_sig`, `symmetric_quantum_weak`, `symmetric_quantum_safe`,
  `classically_broken`, `unknown`
- `PolicyProfile`: `nist-ir-8547`, `cnsa-2.0`, `ncsc-uk`
- `ThreatCategory`: `hndl_kex`, `signature_migration`, `symmetric_grover`,
  `classical_broken`, `crypto_agility`, `pqc_ready`.

### R4 - Deterministic rules, DNS/DKIM crypto observations and CBOM output

- `SURF-CRYPTO-001` through `SURF-CRYPTO-010` SHALL be registered in the
  finding catalogue with RFC/NIST/CNSA citations and remediation guidance.
- DNSSEC and DKIM crypto observations SHALL feed into `observation.Crypto`.
- `report.Render` SHALL support CycloneDX 1.6 CBOM (`FormatCBOM`) alongside
  text, JSON, NDJSON, CSV and SARIF.
- `vantage crypto <host[:port]>` SHALL provide a standalone transport PQC
  audit CLI supporting `--policy`, `--format cbom|json|sarif|text`, and
  bounded SSH/TLS/STARTTLS probing.
