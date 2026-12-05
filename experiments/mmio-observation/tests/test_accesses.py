"""Fail-closed memory inspection, including the archived compiler output."""

import json
from pathlib import Path
import sys
import tarfile
import unittest


HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import build  # noqa: E402


def listing(instructions):
    """Supply mnemonic input to the shape checker, not executable machine code."""
    return "00010000 <audit_entry>:\n" + "\n".join(
        f" {0x10000 + 4 * index:x}:  00 00 00 00  {instruction}"
        for index, instruction in enumerate(instructions)
    )


READS = ["lis r9,4099", "lwz r3,0(r9)", "lwz r4,0(r9)"]
OUTPUT = ["lis r10,4100", "stw r3,-4096(r10)"]


class UpdateAddressTests(unittest.TestCase):
    def test_updated_base_exposes_the_second_output_store(self):
        instructions = READS + [
            "ori r9,r9,61436",  # output address minus four
            "stwu r3,4(r9)",  # writes output and moves r9 to output
            "stw r4,0(r9)",   # must also count as an output store
            "blr",
        ]
        with self.assertRaisesRegex(ValueError, "Expected two state loads before one output store"):
            build.inspect_accesses(listing(instructions))

    def test_single_output_update_store_is_supported(self):
        instructions = READS + ["ori r9,r9,61436", "stwu r3,4(r9)", "blr"]
        result = build.inspect_accesses(listing(instructions))
        self.assertEqual(result["output_stores"], 1)
        self.assertEqual(result["accesses"][-1]["instruction"], "stwu")
        self.assertEqual(result["accesses"][-1]["address"], build.OUTPUT_ADDRESS)

    def test_subsequent_reads_use_updated_state_address(self):
        instructions = [
            "lis r9,4099", "addi r9,r9,-4", "li r3,1", "stwu r3,4(r9)",
            "lwz r3,0(r9)", "lwz r4,0(r9)",
        ] + OUTPUT + ["blr"]
        result = build.inspect_accesses(listing(instructions))
        self.assertEqual([event["address"] for event in result["accesses"]],
                         [build.STATE_ADDRESS] * 3 + [build.OUTPUT_ADDRESS])


class UnexpectedMemoryTests(unittest.TestCase):
    def test_resolved_stray_accesses_are_not_silently_ignored(self):
        for operation in ("lwz r6,0(r12)", "stw r6,0(r12)", "stwu r6,4(r12)"):
            with self.subTest(operation=operation):
                instructions = READS + ["lis r12,8192", operation] + OUTPUT + ["blr"]
                with self.assertRaisesRegex(ValueError, "Unexpected absolute memory address"):
                    build.inspect_accesses(listing(instructions))

    def test_unresolved_accesses_are_not_silently_ignored(self):
        for operation in ("lwz r6,0(r12)", "stw r6,0(r12)", "stwu r6,4(r12)"):
            with self.subTest(operation=operation):
                instructions = READS + [operation] + OUTPUT + ["blr"]
                with self.assertRaisesRegex(ValueError, "Unresolved memory address"):
                    build.inspect_accesses(listing(instructions))

    def test_neighboring_and_partial_word_accesses_are_rejected(self):
        for operation in ("lwz r6,4(r9)", "stw r6,4(r9)", "lwz r6,1(r9)"):
            with self.subTest(operation=operation):
                with self.assertRaisesRegex(ValueError, "Unexpected absolute memory address"):
                    build.inspect_accesses(listing(READS + [operation] + OUTPUT + ["blr"]))

    def test_loaded_data_cannot_be_assumed_to_be_a_safe_address(self):
        instructions = READS + ["mr r12,r3", "lwz r6,0(r12)"] + OUTPUT + ["blr"]
        with self.assertRaisesRegex(ValueError, "Unresolved memory address"):
            build.inspect_accesses(listing(instructions))

    def test_unmodeled_memory_effect_is_rejected(self):
        # dcbz writes a cache block but does not begin with 'l' or 'st'.
        instructions = READS + ["dcbz r0,r9"] + OUTPUT + ["blr"]
        with self.assertRaisesRegex(ValueError, "Unrecognized instruction"):
            build.inspect_accesses(listing(instructions))


class BoundedStackTests(unittest.TestCase):
    prologue = ["stwu r1,-48(r1)", "stw r31,44(r1)", "mr r31,r1"]
    epilogue = ["addi r11,r31,48", "lwz r31,-4(r11)", "mr r1,r11", "blr"]

    def test_frame_aliases_and_word_spills_are_supported(self):
        instructions = self.prologue + READS + [
            "stw r3,8(r31)", "addi r12,r31,8", "lwz r3,0(r12)",
        ] + OUTPUT + self.epilogue
        result = build.inspect_accesses(listing(instructions))
        self.assertEqual((result["state_loads"], result["output_stores"]), (2, 1))
        self.assertEqual([event["address"] for event in result["accesses"]],
                         [build.STATE_ADDRESS, build.STATE_ADDRESS, build.OUTPUT_ADDRESS])

    def test_back_chain_can_restore_the_stack_pointer(self):
        instructions = ["stwu r1,-48(r1)"] + READS + OUTPUT + ["lwz r1,0(r1)", "blr"]
        result = build.inspect_accesses(listing(instructions))
        self.assertEqual(result["output_stores"], 1)

    def test_stack_access_requires_an_allocated_frame(self):
        for operation in ("lwz r6,0(r1)", "stw r6,-4(r1)"):
            with self.subTest(operation=operation):
                with self.assertRaisesRegex(ValueError, "Stack access outside allocated frame"):
                    build.inspect_accesses(listing(READS + [operation] + OUTPUT + ["blr"]))

    def test_frame_bounds_and_word_alignment_are_enforced(self):
        for operation in ("lwz r6,-4(r31)", "stw r6,48(r31)", "lwz r6,1(r31)"):
            with self.subTest(operation=operation):
                instructions = self.prologue + READS + [operation] + OUTPUT + self.epilogue
                with self.assertRaisesRegex(ValueError, "Stack access outside allocated frame|Unaligned stack access"):
                    build.inspect_accesses(listing(instructions))

    def test_frame_pointer_register_name_is_not_a_memory_exemption(self):
        for overwrite, reason in (("mr r31,r12", "Unresolved memory address"),
                                  ("lis r31,8192", "Unexpected absolute memory address")):
            with self.subTest(overwrite=overwrite):
                instructions = self.prologue + READS + [overwrite, "lwz r6,8(r31)"] + OUTPUT + self.epilogue
                with self.assertRaisesRegex(ValueError, reason):
                    build.inspect_accesses(listing(instructions))

    def test_stale_frame_alias_is_rejected_after_stack_restore(self):
        instructions = self.prologue + READS + OUTPUT + [
            "addi r1,r1,48", "lwz r6,8(r31)", "blr",
        ]
        with self.assertRaisesRegex(ValueError, "Stack access outside allocated frame"):
            build.inspect_accesses(listing(instructions))

    def test_spilled_absolute_pointer_keeps_observed_access_visible(self):
        instructions = self.prologue + READS + [
            "lis r10,4100", "addi r10,r10,-4096", "stw r10,8(r31)",
            "stw r3,0(r10)", "lwz r12,8(r31)", "stw r4,0(r12)",
        ] + self.epilogue
        with self.assertRaisesRegex(ValueError, "Expected two state loads before one output store"):
            build.inspect_accesses(listing(instructions))

    def test_unrestored_or_invalid_stack_frame_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unrestored stack pointer"):
            build.inspect_accesses(listing(["stwu r1,-48(r1)"] + READS + OUTPUT + ["blr"]))
        for allocation in ("stwu r1,-4(r1)", "stwu r1,16(r1)", "stwu r3,-48(r1)"):
            with self.subTest(allocation=allocation):
                with self.assertRaisesRegex(ValueError, "Unsupported stack frame allocation"):
                    build.inspect_accesses(listing([allocation] + READS + OUTPUT + ["blr"]))


class ArchivedFixtureCompatibilityTests(unittest.TestCase):
    def test_all_32_archived_powerpc_fixtures_remain_accepted(self):
        # Read the committed archive in place. No extraction, modification,
        # compiler, or regeneration of the historical evidence is needed.
        archive_path = HERE / "evidence/2026-11-27/build-artifacts.tar.gz"
        with tarfile.open(archive_path, "r:gz") as archive:
            manifest = json.load(archive.extractfile("build/manifest.json"))
            self.assertEqual(len(manifest["binaries"]), 32)
            disassemblies = [member for member in archive.getmembers()
                            if member.isfile() and member.name.endswith(".dis")]
            self.assertEqual(len(disassemblies), 32)
            for item in manifest["binaries"]:
                with self.subTest(binary=item["path"]):
                    name = "build/" + str(Path(item["path"]).with_suffix(".dis"))
                    disassembly = archive.extractfile(name).read().decode("utf-8")
                    result = build.inspect_accesses(disassembly)
                    self.assertEqual((result["state_loads"], result["output_stores"]), (2, 1))
                    self.assertEqual(result["accesses"], item["access_check"]["accesses"])
                    self.assertEqual(result["instructions_checked"], item["access_check"]["instructions_checked"])


if __name__ == "__main__":
    unittest.main()
