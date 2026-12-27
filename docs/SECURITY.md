# GuardAxis security posture

Current controls include tenant-scoped authorization, separate human and machine principals, Argon2 password hashing, bounded event payloads, redaction, fail-closed readiness policy, PostgreSQL RLS checks, API-key hashing, OpenBao binding controls, SIEM SSRF protections, audit hash-chain verification, and the first Rust fail-closed enforcement slice.

The existing audit chain is tamper-evident; it is not described as immutable. The signed evidence WAL, checkpoint, tombstone, and crash-recovery design remains unfinished. The Rust proxy currently refuses non-loopback binding and must not be exposed remotely.

No certification, compliance attestation, benchmark, or production-readiness claim is made by this document.

