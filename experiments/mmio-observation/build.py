#!/usr/bin/env python3
"""Build auditable PowerPC32 fixtures and native differential-check libraries."""

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
UPSTREAM = "284879d8bb3865e0f96e430995b944af2fbf21a0"
MODELS = ("ram", "read_to_clear")
VARIANTS = ("original", "equivalent", "second_read", "xor1")
STATE_ADDRESS = 0x10030000
OUTPUT_ADDRESS = 0x1003F000


@dataclass(frozen=True)
class _StackAddress:
    """An offset from the entry stack pointer, not a concrete data address."""

    offset: int


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def command(args, cwd=REPO):
    result = subprocess.run([str(a) for a in args], cwd=cwd, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        raise RuntimeError(f"Command failed ({result.returncode}): {args!r}\n"
                           f"{result.stdout}\n{result.stderr}")
    return result.stdout


def resolve_tool(name):
    path = shutil.which(name)
    if not path:
        raise RuntimeError(f"Required tool is unavailable: {name}")
    return str(Path(path).resolve())


def symbols(nm, binary):
    result = {}
    for line in command([nm, "-n", binary]).splitlines():
        fields = line.split()
        if len(fields) == 3 and re.fullmatch(r"[0-9a-fA-F]+", fields[0]):
            result[fields[2]] = int(fields[0], 16)
    return result


def inspect_accesses(disassembly, entry="audit_entry"):
    """Check the narrowly supported, straight-line PPC32 fixture instructions.

    Every memory operand must resolve to a declared data word or a word wholly
    inside one allocated stack frame. The abstract entry stack is separate from
    the two absolute data words. A frame starts with ``stwu r1,-N(r1)`` (positive
    N, 16-byte alignment, signed D-form displacement); ``mr``/``addi`` aliases
    and known values spilled to its slots are tracked. The entry stack pointer
    must be restored before return. Caller-frame accesses, unresolved pointers,
    other absolute addresses, and unmodeled instructions are rejected.

    This is a fixture-shape check, not a general PowerPC emulator. Preserve the
    complete disassembly for manual inspection.
    """
    registers = {"r1": _StackAddress(0)}
    stack_low = None
    stack_active = False
    stack_slots = {}
    events = []
    active = False
    instructions = 0
    returned = False

    def register(name):
        match = re.fullmatch(r"r?([0-9]|[12][0-9]|3[01])", name)
        if not match:
            raise ValueError(f"Unrecognized general-purpose register: {name}")
        return "r" + match.group(1)

    def set_register(name, value, line):
        nonlocal stack_active
        if name == "r1":
            if value == _StackAddress(0):
                stack_active = False
            elif stack_low is not None and value == _StackAddress(stack_low):
                stack_active = True
            else:
                raise ValueError(f"Unsupported stack pointer change: {line}")
        if value is None:
            registers.pop(name, None)
        else:
            registers[name] = value

    for line in disassembly.splitlines():
        label = re.match(r"^[0-9a-fA-F]+ <([^>]+)>:$", line.strip())
        if label:
            if active:
                break
            active = label.group(1) == entry
            continue
        if not active:
            continue
        match = re.match(r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+){4}\s*(\S+)\s*(.*)$", line)
        if not match:
            if line.strip():
                raise ValueError(f"Unrecognized disassembly line in fixture: {line}")
            continue
        pc, op, operands = match.groups()
        args = [x.strip() for x in operands.split("#", 1)[0].split(",")]
        instructions += 1
        if op == "blr":
            if registers.get("r1") != _StackAddress(0) or stack_active:
                raise ValueError(f"Unrestored stack pointer at return: {line}")
            returned = True
            break
        if op.startswith("b") and op not in ("bctrl",):
            raise ValueError(f"Unexpected branch in straight-line fixture: {line}")
        if op in ("bctrl", "bl", "bcl"):
            raise ValueError(f"Unexpected call in straight-line fixture: {line}")
        if op in ("nop", "mflr", "mtlr", "mtctr"):
            if op == "mflr":
                set_register(register(args[0]), None, line)
            continue
        if op in ("lis", "li"):
            value = (int(args[1], 0) << (16 if op == "lis" else 0)) & 0xFFFFFFFF
            set_register(register(args[0]), value, line)
            continue
        if op in ("addi", "addis", "ori", "oris"):
            rd, ra, immediate = args
            rd, ra = register(rd), register(ra)
            value = 0 if ra == "r0" and op.startswith("add") else registers.get(ra)
            imm = int(immediate, 0) << (16 if op in ("addis", "oris") else 0)
            if value is None:
                result = None
            elif isinstance(value, _StackAddress):
                # Bitwise changes to an unknown absolute SP cannot establish a
                # new stack offset; adding a literal offset can.
                result = (_StackAddress(value.offset + imm) if op.startswith("add")
                          else value if imm == 0 else None)
            else:
                result = ((value | imm) if op.startswith("or") else value + imm) & 0xFFFFFFFF
            set_register(rd, result, line)
            continue
        if op == "mr":
            set_register(register(args[0]), registers.get(register(args[1])), line)
            continue
        if op in ("xori", "xoris"):
            rd, ra, immediate = args
            value = registers.get(register(ra))
            imm = int(immediate, 0) << (16 if op == "xoris" else 0)
            result = ((value ^ imm) & 0xFFFFFFFF if isinstance(value, int)
                      else value if imm == 0 else None)
            set_register(register(rd), result, line)
            continue
        if op in ("lwz", "stw", "stwu"):
            address = re.fullmatch(r"(-?(?:0x[0-9a-fA-F]+|[0-9]+))\((r?[0-9]+)\)", args[1])
            if not address:
                raise ValueError(f"Unrecognized load/store address: {line}")
            displacement, base = address.groups()
            displacement = int(displacement, 0)
            base = register(base)
            source_or_destination = register(args[0])
            if op == "stwu" and base == "r0":
                raise ValueError(f"Invalid zero-base update instruction: {line}")
            value = 0 if base == "r0" else registers.get(base)
            if value is None:
                raise ValueError(f"Unresolved memory address: {line}")
            effective = (_StackAddress(value.offset + displacement) if isinstance(value, _StackAddress)
                         else (value + displacement) & 0xFFFFFFFF)
            if op == "stwu" and base == "r1" and value == _StackAddress(0):
                if (source_or_destination != "r1" or stack_low is not None
                        or not -32768 <= displacement <= -16 or displacement % 16):
                    raise ValueError(f"Unsupported stack frame allocation: {line}")
                stack_low = displacement
                stack_active = True
            if isinstance(effective, _StackAddress):
                offset = effective.offset
                if not stack_active or stack_low is None or not stack_low <= offset <= -4:
                    raise ValueError(f"Stack access outside allocated frame: {line}")
                if offset % 4:
                    raise ValueError(f"Unaligned stack access: {line}")
                if op == "lwz":
                    loaded = stack_slots.get(offset)
                else:
                    # Capture the old source value before an update-form store
                    # changes its base (including the stack back chain).
                    stack_slots[offset] = registers.get(source_or_destination)
            else:
                if effective not in (STATE_ADDRESS, OUTPUT_ADDRESS):
                    raise ValueError(f"Unexpected absolute memory address 0x{effective:08x}: {line}")
                events.append({"pc": int(pc, 16), "instruction": op,
                               "address": effective, "width_bits": 32})
                loaded = None
            if op == "lwz":
                set_register(source_or_destination, loaded, line)
            if op == "stwu":
                set_register(base, effective, line)
            continue
        # A mnemonic prefix alone does not identify every memory effect (e.g.
        # dcbz). Fail closed outside the supported instruction set.
        if op.startswith(("l", "st")):
            raise ValueError(f"Unrecognized memory instruction: {line}")
        raise ValueError(f"Unrecognized instruction in fixture: {line}")
    loads = [e for e in events if e["instruction"] == "lwz" and e["address"] == STATE_ADDRESS]
    writes = [e for e in events if e["instruction"] in ("stw", "stwu") and e["address"] == OUTPUT_ADDRESS]
    if not returned or len(loads) != 2 or len(writes) != 1 or not all(e["pc"] < writes[0]["pc"] for e in loads):
        raise ValueError(f"Expected two state loads before one output store; observed {events!r}")
    return {"entry": entry, "instructions_checked": instructions,
            "state_loads": len(loads), "output_stores": len(writes), "accesses": events,
            "method": "straight-line constant-address and bounded-stack instruction check"}


def build(output, cc, objdump, nm, readelf, host_cc):
    output.mkdir(parents=True, exist_ok=True)
    src = HERE / "fixtures/device.c"
    linker = HERE / "fixtures/link.ld"
    launcher = HERE / "fixtures/linux-entry.S"
    tools = {"cc": cc, "objdump": objdump, "nm": nm, "readelf": readelf, "host_cc": host_cc}
    manifest = {"schema_version": 1, "upstream_commit": UPSTREAM,
                "checkout_commit": command(["git", "rev-parse", "HEAD"]).strip(),
                "tools": {name: {"path": tool, "version": command([tool, "--version"]).splitlines()[0]}
                          for name, tool in tools.items()},
                "sources": {str(p.relative_to(REPO)): digest(p) for p in (src, linker, launcher, Path(__file__))},
                "binaries": [], "native_libraries": []}
    for model_index, model in enumerate(MODELS):
        config = output / f"{model}.toml"
        regions = [{"start-address": OUTPUT_ADDRESS, "length": 4}]
        if model == "ram":
            regions.insert(0, {"start-address": STATE_ADDRESS, "length": 4})
        config.write_text("observable-memory = [\n" + ",\n".join(
            f"  {{ start-address = 0x{r['start-address']:x}, length = {r['length']} }}" for r in regions) + "\n]\n")
        for optimization in (0, 2):
            for variant_index, variant in enumerate(VARIANTS):
                defines = [f"-DAUDIT_MODEL={model_index}", f"-DAUDIT_VARIANT={variant_index}"]
                library = output / f"{model}-o{optimization}-{variant}.so"
                native_command = [host_cc, "-std=c11", f"-O{optimization}", "-Wall", "-Wextra", "-Werror",
                                  "-fPIC", "-shared", "-DAUDIT_HOST=1", *defines, src, "-o", library]
                command(native_command)
                manifest["native_libraries"].append({"model": model, "variant": variant,
                    "optimization": optimization, "path": library.name, "sha256": digest(library),
                    "command": [str(x) for x in native_command]})
                for seed in (0, 1):
                    stem = f"{model}-o{optimization}-s{seed}-{variant}"
                    binary = output / f"{stem}.elf"
                    compile_command = [cc, "-std=c11", f"-O{optimization}", "-g", "-Wall", "-Wextra", "-Werror",
                        "-m32", "-mcpu=powerpc", "-msdata=none", "-ffreestanding", "-fno-stack-protector",
                        "-fno-pic", "-fno-pie", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                        "-nostdlib", "-static", "-no-pie", "-Wl,--build-id=none", "-Wl,-e,_start",
                        *defines, f"-DAUDIT_SEED={seed}u", src, launcher, linker, "-o", binary]
                    command(compile_command)
                    syms = symbols(nm, binary)
                    if syms.get("audit_state") != STATE_ADDRESS or syms.get("audit_output") != OUTPUT_ADDRESS:
                        raise ValueError(f"Unexpected symbol layout for {binary}: {syms}")
                    header = command([readelf, "-h", binary])
                    if not ("ELF32" in header and "PowerPC" in header and "big endian" in header):
                        raise ValueError(f"Wrong architecture: {header}")
                    disassembly = command([objdump, "-d", binary])
                    dis_path = output / f"{stem}.dis"
                    header_path = output / f"{stem}.elf-header.txt"
                    dis_path.write_text(disassembly)
                    header_path.write_text(header)
                    access_check = inspect_accesses(disassembly)
                    manifest["binaries"].append({"model": model, "variant": variant, "seed": seed,
                        "optimization": optimization, "path": binary.name, "sha256": digest(binary),
                        "config": config.name, "config_sha256": digest(config),
                        "disassembly": dis_path.name, "disassembly_sha256": digest(dis_path),
                        "elf_header": header_path.name, "elf_header_sha256": digest(header_path),
                        "symbols": {k: syms[k] for k in ("audit_entry", "audit_state", "audit_output")},
                        "command": [str(x) for x in compile_command], "access_check": access_check})
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=HERE / "build")
    parser.add_argument("--cc", default="powerpc-linux-gnu-gcc")
    parser.add_argument("--objdump", default="powerpc-linux-gnu-objdump")
    parser.add_argument("--nm", default="powerpc-linux-gnu-nm")
    parser.add_argument("--readelf", default="powerpc-linux-gnu-readelf")
    parser.add_argument("--host-cc", default="gcc")
    args = parser.parse_args()
    manifest = build(args.output.resolve(), *(resolve_tool(getattr(args, k)) for k in
                     ("cc", "objdump", "nm", "readelf", "host_cc")))
    print(f"Built and inspected {len(manifest['binaries'])} PowerPC32 binaries and "
          f"{len(manifest['native_libraries'])} native libraries.")


if __name__ == "__main__":
    main()
