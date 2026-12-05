# Observation-audit review follow-up

The review follow-up on 2026-12-05 addresses concrete harness and CI failure
modes reported on [PR #1](https://github.com/AYUSHMIT/pate/pull/1). The firmware
fixtures, independent device model, pinned verifier, and experimental question
are unchanged. The original [2026-11-27 snapshot](evidence/2026-11-27/README.md)
is preserved byte-for-byte and continues to describe its original source
version, `a399098d961a93c4cdb2521910264ccf2a7f5e25`.

## Findings and dispositions

| Finding | Disposition and regression coverage |
|---|---|
| A Cabal failure can be hidden by a successful `tee` pipeline. | Audit commands use an explicit Bash shell with `-e` and `pipefail`. Extracted build/test steps were exercised with deliberately failing Cabal stubs and with successful stubs; exit status and captured logs are checked. |
| The actual review base is excluded by the PR branch filter. | The audit now runs for all pull-request bases, using the PR merge ref. Direct pushes to `master` and the pinned upstream baseline also run it. Feature-branch pushes are covered by the existing PR's synchronize event. |
| Verifier or build-input changes can bypass the experiment-only path filters. | The path filters are removed. A PR containing only verifier, dependency, or build configuration changes receives the same audit. |
| Checking only `github.repository` permits a fork head on upstream private runners. | Both legacy jobs require the upstream repository and either an upstream push or a PR whose head is also the upstream repository. The upstream/fork/missing-head/event combinations are checked separately. |
| An update-form `stwu` can hide a subsequent output write. | The checker retains the effective address in the updated base register. A regression reproduces the reported two-write sequence and requires its rejection. |
| Recognized memory instructions at unknown or unrelated addresses are silently ignored. | The checker accepts the two declared absolute words and explicitly bounded compiler stack-frame accesses. Unknown, unrelated, or out-of-frame memory accesses are rejected. The archived 32 fixture disassemblies remain a positive compatibility gate. |
| The process group can disappear between timeout detection and termination. | A missing process group is tolerated during cleanup, and the child is still reaped and its available output collected. |
| An interruption can leave PATE and solver descendants running. | Exceptional exits terminate and reap the process group before propagating the exception. A process-level regression exercises the interruption path. |
| Native or QEMU interruptions can leave partial evidence without a status record. | The runner writes an initial incomplete-run record before work and checkpoints the active/completed phase. Regressions interrupt early phases and verify the readable retained state. |
| Concurrent invocations can write into the same initially empty output directory. | An exclusive, persistent claim marker admits only one runner. A competing invocation fails before writing result files. |
| Replacing a JSON result can leave a truncated document on interruption. | JSON is written to a temporary file in the destination directory, then atomically replaces the destination. A failed replacement preserves the earlier readable record. |
| Three generic subprocess command-injection alerts. | Reviewed; no shell-injection path is demonstrated in these calls. They pass argument lists with shell parsing disabled. Executable selection is an intentional local CLI option, and generated input paths are separate arguments. Shell-quoting those arguments would change their literal contents. |

The subprocess disposition follows Python's documented
[argument-list and shell behavior](https://docs.python.org/3/library/subprocess.html#security-considerations).
It is specific to these local build/audit calls and is not a claim that arbitrary
executables or untrusted native libraries are safe to run.

## Validation

The [preserved local validation](evidence/2026-12-05-review/README.md) records
55 passing audit tests, all 32 historical disassembly checks, six workflow shell
smokes, and fourteen legacy-job guard cases. A fresh fixture build also passed
4,160 native executions and 32 PowerPC executions under QEMU. All 32 newly built
PowerPC binaries match the original snapshot byte-for-byte. This local run
explicitly records PATE as not run; full verifier execution is a separate
hosted gate.

The regression suite is run with:

```sh
python3 -m unittest discover -s experiments/mmio-observation/tests -v
```

The new tests cover the reported failure modes in
[`tests/test_lifecycle.py`](tests/test_lifecycle.py) and
[`tests/test_accesses.py`](tests/test_accesses.py), while retaining the original
reference and result-classification tests. The instruction-checker tests inspect
the archived disassemblies without changing or executing the old snapshot.

The [hosted workflow](../../.github/workflows/mmio-observation.yml) then rebuilds
the current fixtures and standard PATE executable, executes the four upstream
baseline tests, and runs the complete comparison matrix. Its acceptance gates
remain 4,160 native executions, 32 PowerPC executions, and all 26 expected PATE
outcomes. Current hosted results are linked through the PR's audit check and
preserved in that run's workflow artifact; the November snapshot is not relabeled
as a run of the hardened runner.

The checker remains a conservative instruction-shape check for these small,
straight-line fixtures. Its stack model allows compiler spills without treating
an arbitrary unknown address as safe. It is not a general PowerPC emulator or
a proof of decoder correctness.

## Evidence handling

Choose a fresh output directory for each run. A precreated empty directory is
supported, but an existing claim or evidence file prevents reuse. The claim
persists after completion or interruption, so a second process cannot take over
the same evidence directory.

An incomplete `summary.json` is evidence that a run did not finish; it is not a
passing result. Atomic JSON replacement preserves the last complete checkpoint
if a later write is interrupted. This provides process-interruption integrity;
it does not claim power-failure durability for the filesystem.

Changes to `build.py` require rebuilding the fixtures because the manifest also
records the build script's hash. To replay the exact historical binaries with
their historical source checks, use the original snapshot commit. To evaluate
the hardened harness, rebuild and run the current source into a new directory.
