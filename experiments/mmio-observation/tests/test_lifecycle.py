"""Regression tests for interrupted runs and exclusive evidence ownership."""

from concurrent.futures import ThreadPoolExecutor
import contextlib
import io
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run as runner


class EvidenceLifecycleTests(unittest.TestCase):
    def test_existing_empty_directory_can_be_claimed_only_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            runner.prepare_output(output)
            claim = output / "run-claim.json"
            before = claim.read_bytes()
            self.assertEqual(json.loads(before)["pid"], os.getpid())
            with self.assertRaises(ValueError):
                runner.prepare_output(output)
            self.assertEqual(claim.read_bytes(), before)

    def test_simultaneous_claims_cannot_both_pass_the_empty_check(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            barrier = threading.Barrier(2)
            real_iterdir = Path.iterdir

            def synchronized_listing(path):
                entries = list(real_iterdir(path))
                if path == output:
                    # Both callers see the same empty directory before either
                    # attempts its exclusive claim: exercise the actual race.
                    barrier.wait(timeout=5)
                return iter(entries)

            def claim():
                try:
                    runner.prepare_output(output)
                    return "claimed"
                except ValueError:
                    return "rejected"

            with patch.object(Path, "iterdir", synchronized_listing), ThreadPoolExecutor(2) as workers:
                futures = [workers.submit(claim) for _ in range(2)]
                results = [future.result(timeout=5) for future in futures]
            self.assertCountEqual(results, ["claimed", "rejected"])
            self.assertEqual([path.name for path in output.iterdir()], ["run-claim.json"])
            self.assertEqual(json.loads((output / "run-claim.json").read_text())["pid"], os.getpid())

    def test_json_replacement_uses_complete_file_in_same_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "summary.json"
            before = '{"run_status":"in_progress"}\n'
            path.write_text(before)
            value = {"run_status": "completed", "native": {"failed": 0}}
            real_replace = os.replace

            def inspect_replace(source, destination):
                self.assertEqual(Path(source).parent, path.parent)
                self.assertEqual(Path(destination), path)
                self.assertEqual(path.read_text(), before)
                self.assertEqual(json.loads(Path(source).read_text()), value)
                real_replace(source, destination)

            with patch.object(runner.os, "replace", side_effect=inspect_replace) as replace:
                runner.write_json(path, value)
            replace.assert_called_once()
            self.assertEqual(json.loads(path.read_text()), value)
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_failed_or_interrupted_json_write_preserves_previous_checkpoint(self):
        for operation, error in (("fsync", OSError("simulated write failure")),
                                 ("replace", KeyboardInterrupt())):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / "summary.json"
                before = b'{"run_status":"in_progress"}\n'
                path.write_bytes(before)
                with patch.object(runner.os, operation, side_effect=error):
                    with self.assertRaises(type(error)):
                        runner.write_json(path, {"run_status": "completed"})
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(list(path.parent.iterdir()), [path])


class ProcessLifecycleTests(unittest.TestCase):
    def test_timeout_exit_race_still_collects_output(self):
        process = Mock(pid=12345, returncode=0)
        process.communicate.side_effect = [subprocess.TimeoutExpired(["fixture"], 1),
                                           ("Equivalent\n", "final diagnostic\n")]
        with patch.object(runner.subprocess, "Popen", return_value=process), \
                patch.object(runner.os, "killpg", side_effect=ProcessLookupError) as kill:
            result = runner.run_process(["fixture"], timeout=1)
        kill.assert_called_once_with(process.pid, signal.SIGKILL)
        self.assertEqual(process.communicate.call_count, 2)
        self.assertTrue(result["timed_out"])
        self.assertFalse(result["setup_error"])
        self.assertEqual(result["stdout"], "Equivalent\n")
        self.assertEqual(result["stderr"], "final diagnostic\n")
        self.assertEqual(result["returncode"], 0)

    def test_communication_failure_still_reaps_and_preserves_original_error(self):
        original = RuntimeError("initial communication failure")
        process = Mock(pid=12345)
        process.communicate.side_effect = [original, UnicodeError("cannot decode cleanup output")]
        with patch.object(runner.subprocess, "Popen", return_value=process), \
                patch.object(runner.os, "killpg") as kill:
            with self.assertRaises(RuntimeError) as caught:
                runner.run_process(["fixture"], timeout=1)
        self.assertIs(caught.exception, original)
        kill.assert_called_once_with(process.pid, signal.SIGKILL)
        process.wait.assert_called_once_with()

    @unittest.skipUnless(os.name == "posix" and Path("/proc").is_dir(), "requires Linux process inspection")
    def test_interrupt_and_exception_kill_real_child_group_and_reap_child(self):
        command = [sys.executable, "-c", "\n".join((
            "import subprocess, sys, time",
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'],",
            "                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)",
            "print(child.pid, flush=True)",
            "time.sleep(30)",
        ))]
        real_popen = subprocess.Popen

        for error in (KeyboardInterrupt(), RuntimeError("interrupted communication")):
            with self.subTest(error=type(error).__name__):
                record = {}

                def spawn(*args, **kwargs):
                    process = real_popen(*args, **kwargs)
                    record["process"] = process
                    communicate = process.communicate

                    def interrupted_once(*communicate_args, **communicate_kwargs):
                        if "grandchild" not in record:
                            ready, _, _ = select.select([process.stdout], [], [], 5)
                            if not ready:
                                raise AssertionError("child did not report its descendant")
                            record["grandchild"] = int(process.stdout.readline())
                            raise error
                        return communicate(*communicate_args, **communicate_kwargs)

                    process.communicate = interrupted_once
                    return process

                try:
                    with patch.object(runner.subprocess, "Popen", side_effect=spawn):
                        with self.assertRaises(type(error)) as caught:
                            runner.run_process(command, timeout=5)
                    self.assertIs(caught.exception, error)
                    process = record["process"]
                    self.assertEqual(process.returncode, -signal.SIGKILL)
                    with self.assertRaises(ChildProcessError):
                        os.waitpid(process.pid, os.WNOHANG)
                    # A killed orphan can briefly remain a zombie until init
                    # reaps it; it must no longer be executing or sleeping.
                    for _ in range(50):
                        try:
                            state = Path(f"/proc/{record['grandchild']}/stat").read_text().split(") ", 1)[1][0]
                        except FileNotFoundError:
                            state = "gone"
                        if state in ("gone", "Z", "X"):
                            break
                        time.sleep(0.01)
                    self.assertIn(state, ("gone", "Z", "X"))
                finally:
                    if "process" in record:
                        try:
                            os.killpg(record["process"].pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        record["process"].wait(timeout=5)


class SummaryLifecycleTests(unittest.TestCase):
    @contextlib.contextmanager
    def invocation(self, directory, with_pate=True):
        build_dir, output = directory / "build", directory / "results"
        build_dir.mkdir()
        (build_dir / "manifest.json").write_text(json.dumps({
            "upstream_commit": "fixture-upstream", "sources": {}, "binaries": [], "native_libraries": [],
        }))
        argv = ["run.py", "--build-dir", str(build_dir), "--output", str(output)]
        if with_pate:
            argv.extend(["--pate", sys.executable])
        with patch.object(sys, "argv", argv), \
                patch.object(runner.shutil, "which", return_value=sys.executable), \
                patch.object(runner, "version", return_value="fixture version") as provenance, \
                patch.object(runner.reference, "summarize_corpus", return_value={}) as reference, \
                patch.object(runner, "native_checks", return_value={"failed": 0}) as native, \
                patch.object(runner, "powerpc_checks", return_value={"failed": 0}) as powerpc, \
                patch.object(runner, "pate_checks", return_value={"cases": 1, "expectations_met": 1}) as pate, \
                patch.object(runner.shutil, "copyfile", wraps=runner.shutil.copyfile) as finalization, \
                contextlib.redirect_stdout(io.StringIO()):
            yield output, {"provenance": provenance, "reference": reference, "native": native,
                           "powerpc": powerpc, "pate": pate, "finalization": finalization}

    def test_interruptions_preserve_current_phase_and_completed_results(self):
        phases = ("provenance", "reference", "native", "powerpc", "pate", "finalization")
        for phase in phases:
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                with self.invocation(Path(temporary)) as (output, stages):
                    stages[phase].side_effect = KeyboardInterrupt
                    with self.assertRaises(KeyboardInterrupt):
                        runner.main()
                summary = json.loads((output / "summary.json").read_text())
                self.assertEqual(summary["run_status"], "in_progress")
                self.assertEqual(summary["current_phase"], phase)
                for check in ("native", "powerpc", "pate"):
                    expected = ("completed" if phases.index(check) < phases.index(phase) else
                                "in_progress" if check == phase else "pending")
                    self.assertEqual(summary[check]["status"], expected)
                self.assertNotEqual(summary["pate"]["status"], "not_run")
                self.assertTrue((output / "run-claim.json").is_file())

    def test_completed_run_records_claim_and_does_not_claim_pate_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.invocation(Path(temporary), with_pate=False) as (output, stages):
                self.assertEqual(runner.main(), 0)
            stages["pate"].assert_not_called()
            summary = json.loads((output / "summary.json").read_text())
            self.assertEqual(summary["run_status"], "completed")
            self.assertIsNone(summary["current_phase"])
            self.assertEqual(summary["native"]["status"], "completed")
            self.assertEqual(summary["powerpc"]["status"], "completed")
            self.assertEqual(summary["pate"]["status"], "not_run")
            self.assertEqual(summary["evidence_sha256"]["run-claim.json"],
                             runner.sha256(output / "run-claim.json"))


if __name__ == "__main__":
    unittest.main()
