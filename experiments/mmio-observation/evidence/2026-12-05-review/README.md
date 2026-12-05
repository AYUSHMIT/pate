# Local review-hardening validation

This 2026-12-05 record validates the audit-harness and workflow fixes described
in [REVIEW_FOLLOWUP.md](../../REVIEW_FOLLOWUP.md). It is separate from the
original complete PATE experiment and from the subsequent hosted verifier run.

| Executed check | Result |
|---|---:|
| Reference, result, access-checker, and lifecycle tests | 55 passed |
| Historical PowerPC disassemblies accepted by the hardened checker | 32 |
| Workflow shell smoke cases, including intentionally failed Cabal commands | 6 passed |
| Legacy-job repository/event guard cases | 14 passed |
| Freshly built native executions | 4,160 passed |
| Freshly built PowerPC executions under QEMU | 32 passed |
| Rebuilt PowerPC binaries identical to the original snapshot | 32/32 |
| Local PATE verification in this follow-up | Not run |

[`validation.json`](validation.json) records source hashes, platform, test
command, and archive digest. The
[`local-hardening-validation.tar.gz`](local-hardening-validation.tar.gz) archive
contains:

- `build/`: the freshly built ELF files, native libraries, configurations,
  disassemblies, ELF headers, and their manifest.
- `execution/`: the native CSV, QEMU results, reference summary, manifest,
  exclusive run claim, and completed execution summary. PATE is explicitly
  recorded as `not_run` because no verifier executable was supplied locally.
- `unit-tests/`: the full 55-test output, test metadata, fixture-build output,
  and native/QEMU runner output.
- `workflow-validation/`: the validation script, extracted workflow steps,
  Cabal stubs, captured outputs, and result summary.
- `validation.json` and `SHA256SUMS`: source provenance and checksums covering
  every other archived file.

The archive preserves executable file modes. After extracting it, run
`sha256sum --check SHA256SUMS` to verify the recorded bytes. Absolute command
paths identify the original workspace and may need adjustment for replay.

The checkout was `a399098d961a93c4cdb2521910264ccf2a7f5e25` with the review fixes
in its working tree. The source hashes identify the exact runner, checker,
tests, and workflows committed with this record. This historical metadata is
not rewritten after publication.

The complete standard PATE comparison matrix is executed by the hosted audit
on the PR's merge result. Its result and artifact are available through
[PR #1's checks](https://github.com/AYUSHMIT/pate/pull/1/checks). The
[2026-11-27 full experiment](../2026-11-27/README.md) remains the preserved
baseline; this local record does not relabel those verifier results as new runs.
