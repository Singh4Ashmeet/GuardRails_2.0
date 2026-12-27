# GuardAxis conformance

The public Python SDK enforcement contract is owned by the Python evaluator.
The Rust core and PyO3 binding have a separate low-level conformance contract
for baseline inspection, authorization normalization, and signed policy
verification. The SDK does not route enforcement through that smaller baseline
contract, which prevents native availability from changing application
security decisions.

Versioned language-neutral vectors belong in `conformance/v1/`. `baseline.json` is the first executable vector set and `scripts/run_conformance.py` executes it through the installed PyO3 binding. The Rust core runs the same invariants in its unit suite; the standalone proxy transport is verified separately until the proxy harness is promoted into this runner.

```powershell
cd D:\GuardAxis
D:\GuardAxis\.venv\Scripts\python.exe scripts\run_conformance.py
```

Required vector groups:

- safe allow and mandatory deny;
- invalid signatures and unknown/revoked keys;
- expired, out-of-scope, and rolled-back policies;
- explicit deny overriding allow;
- missing authorization evidence failing closed;
- tool argument and size validation;
- canonical hash equivalence.

