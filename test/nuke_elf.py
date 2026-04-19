#!/usr/bin/env python3
"""Zero selected ELF functions/sections by name.

Examples:
  python3 nuke_elf.py enclave.so --function enclave_entry --dry-run
  python3 nuke_elf.py enclave.so --section .text --output enclave.nuked.so
  python3 nuke_elf.py enclave.so --function sgx_add --inplace
"""

from __future__ import annotations

import argparse
import dataclasses
import pathlib
import re
import shutil
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


@dataclasses.dataclass(frozen=True)
class Section:
    idx: int
    name: str
    addr: int
    off: int
    size: int


@dataclasses.dataclass(frozen=True)
class Symbol:
    value: int
    size: int
    stype: str
    ndx: str
    name: str


def run_readelf(binary: pathlib.Path, args: Sequence[str]) -> str:
    cmd = ["readelf", *args, str(binary)]
    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT)
    except FileNotFoundError:
        raise RuntimeError("readelf is not installed. Install binutils first.")
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"readelf failed: {exc.output.strip()}")
    return out


def parse_sections(binary: pathlib.Path) -> Dict[int, Section]:
    txt = run_readelf(binary, ["-W", "-S"])
    sections: Dict[int, Section] = {}

    rx = re.compile(
        r"^\s*\[(\d+)\]\s+(\S+)\s+\S+\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\b"
    )
    for line in txt.splitlines():
        m = rx.match(line)
        if not m:
            continue
        idx = int(m.group(1), 10)
        sections[idx] = Section(
            idx=idx,
            name=m.group(2),
            addr=int(m.group(3), 16),
            off=int(m.group(4), 16),
            size=int(m.group(5), 16),
        )

    if not sections:
        raise RuntimeError("No section headers parsed from readelf output")
    return sections


def parse_symbols(binary: pathlib.Path) -> List[Symbol]:
    txt = run_readelf(binary, ["-W", "-s"])
    symbols: List[Symbol] = []

    rx = re.compile(
        r"^\s*\d+:\s+([0-9a-fA-F]+)\s+(\d+)\s+(\S+)\s+\S+\s+\S+\s+(\S+)\s+(.+)$"
    )
    for line in txt.splitlines():
        m = rx.match(line)
        if not m:
            continue
        name = m.group(5).strip()
        if not name:
            continue
        symbols.append(
            Symbol(
                value=int(m.group(1), 16),
                size=int(m.group(2), 10),
                stype=m.group(3),
                ndx=m.group(4),
                name=name,
            )
        )

    if not symbols:
        raise RuntimeError("No symbols parsed from readelf output")
    return symbols


def select_function_symbols(symbols: Iterable[Symbol], names: Sequence[str]) -> Dict[str, Symbol]:
    by_name: Dict[str, List[Symbol]] = {}
    for sym in symbols:
        if sym.stype not in {"FUNC", "NOTYPE"}:
            continue
        if sym.ndx in {"UND", "ABS"}:
            continue
        by_name.setdefault(sym.name, []).append(sym)

    selected: Dict[str, Symbol] = {}
    for name in names:
        matches = by_name.get(name, [])
        if not matches:
            raise RuntimeError(f"Function symbol not found: {name}")

        # Prefer true FUNC, then larger explicit size.
        matches.sort(key=lambda s: (s.stype == "FUNC", s.size), reverse=True)
        selected[name] = matches[0]
    return selected


def select_function_symbols_exact(symbols: Iterable[Symbol], specs: Sequence[str]) -> Dict[str, Symbol]:
    selected: Dict[str, Symbol] = {}
    for spec in specs:
        if "@" not in spec:
            raise RuntimeError(f"Invalid --function-exact value '{spec}', expected NAME@0xADDR")
        name, addr_text = spec.rsplit("@", 1)
        name = name.strip()
        addr_text = addr_text.strip().lower()
        if not name:
            raise RuntimeError(f"Invalid --function-exact value '{spec}', empty name")

        if addr_text.startswith("0x"):
            addr = int(addr_text, 16)
        else:
            addr = int(addr_text, 10)

        matches = [
            s
            for s in symbols
            if s.name == name
            and s.value == addr
            and s.stype in {"FUNC", "NOTYPE"}
            and s.ndx not in {"UND", "ABS"}
        ]
        if not matches:
            raise RuntimeError(f"Function symbol not found for --function-exact: {spec}")

        # Prefer FUNC and larger explicit size.
        matches.sort(key=lambda s: (s.stype == "FUNC", s.size), reverse=True)
        selected[spec] = matches[0]
    return selected


def symbol_range(sym: Symbol, symbols: Sequence[Symbol], sections: Dict[int, Section]) -> Tuple[int, int]:
    if not sym.ndx.isdigit():
        raise RuntimeError(f"Symbol {sym.name} has non-numeric section index: {sym.ndx}")

    sec_idx = int(sym.ndx, 10)
    sec = sections.get(sec_idx)
    if sec is None:
        raise RuntimeError(f"Section index {sec_idx} for symbol {sym.name} not found")

    if sym.value < sec.addr or sym.value >= sec.addr + sec.size:
        raise RuntimeError(
            f"Symbol {sym.name} address 0x{sym.value:x} is outside section {sec.name}"
        )

    size = sym.size
    if size == 0:
        higher = [
            s.value
            for s in symbols
            if s.ndx == sym.ndx and s.value > sym.value and s.name and s.name != sym.name
        ]
        if higher:
            size = min(higher) - sym.value
        else:
            size = sec.addr + sec.size - sym.value

    if size <= 0:
        raise RuntimeError(f"Could not infer non-zero size for symbol: {sym.name}")

    start = sec.off + (sym.value - sec.addr)
    end = start + size
    sec_end = sec.off + sec.size
    if end > sec_end:
        end = sec_end

    if start >= end:
        raise RuntimeError(f"Invalid byte range for symbol {sym.name}: 0x{start:x}-0x{end:x}")

    return start, end


def section_range_by_name(sections: Dict[int, Section], name: str) -> Tuple[int, int]:
    matches = [s for s in sections.values() if s.name == name]
    if not matches:
        raise RuntimeError(f"Section not found: {name}")

    sec = matches[0]
    if sec.size == 0:
        raise RuntimeError(f"Section {name} has zero size")
    return sec.off, sec.off + sec.size


def merge_ranges(ranges: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    if not ranges:
        return []
    ranges = sorted(ranges)
    merged = [ranges[0]]
    for start, end in ranges[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            merged[-1] = (last_start, max(last_end, end))
        else:
            merged.append((start, end))
    return merged


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Zero function/section bytes in an ELF file")
    p.add_argument("binary", type=pathlib.Path, help="Input ELF binary (e.g., enclave.so)")
    p.add_argument("--function", action="append", default=[], help="Function symbol name to zero")
    p.add_argument(
        "--function-exact",
        action="append",
        default=[],
        help="Exact function symbol in NAME@0xADDR form (supports duplicate names)",
    )
    p.add_argument("--section", action="append", default=[], help="Section name to zero (e.g., .text)")
    p.add_argument("--output", type=pathlib.Path, help="Write patched binary to this file")
    p.add_argument("--inplace", action="store_true", help="Patch input binary in place")
    p.add_argument("--dry-run", action="store_true", help="Show planned patches without writing")
    p.add_argument(
        "--list-functions",
        action="store_true",
        help="List available FUNC/NOTYPE symbols and exit",
    )
    return p.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    binary: pathlib.Path = args.binary

    if not binary.is_file():
        print(f"error: file not found: {binary}", file=sys.stderr)
        return 2

    if not (args.function or args.function_exact or args.section or args.list_functions):
        print(
            "error: specify at least one --function/--function-exact/--section, or use --list-functions",
            file=sys.stderr,
        )
        return 2

    if args.inplace and args.output:
        print("error: use either --inplace or --output, not both", file=sys.stderr)
        return 2

    if not args.inplace and args.output is None and not args.dry_run and not args.list_functions:
        print("error: choose --inplace or --output (or --dry-run)", file=sys.stderr)
        return 2

    try:
        sections = parse_sections(binary)
        symbols = parse_symbols(binary)
    except RuntimeError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1

    if args.list_functions:
        seen = set()
        for sym in symbols:
            if sym.stype not in {"FUNC", "NOTYPE"} or sym.ndx in {"UND", "ABS"}:
                continue
            if sym.name in seen:
                continue
            seen.add(sym.name)
            print(sym.name)
        return 0

    ranges: List[Tuple[int, int]] = []
    try:
        selected = select_function_symbols(symbols, args.function)
        for name, sym in selected.items():
            start, end = symbol_range(sym, symbols, sections)
            print(
                f"function {name}: va=0x{sym.value:x} size={end-start} bytes file_off=0x{start:x}-0x{end:x}"
            )
            ranges.append((start, end))

        selected_exact = select_function_symbols_exact(symbols, args.function_exact)
        for spec, sym in selected_exact.items():
            start, end = symbol_range(sym, symbols, sections)
            print(
                f"function-exact {spec}: va=0x{sym.value:x} size={end-start} bytes file_off=0x{start:x}-0x{end:x}"
            )
            ranges.append((start, end))

        for sec_name in args.section:
            start, end = section_range_by_name(sections, sec_name)
            print(f"section {sec_name}: size={end-start} bytes file_off=0x{start:x}-0x{end:x}")
            ranges.append((start, end))
    except RuntimeError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1

    merged = merge_ranges(ranges)
    total = sum(end - start for start, end in merged)

    print(f"planned ranges: {len(merged)}, total bytes to zero: {total}")
    if args.dry_run:
        return 0

    out_path = binary if args.inplace else args.output
    assert out_path is not None
    if out_path != binary:
        shutil.copyfile(binary, out_path)

    with out_path.open("r+b") as f:
        for start, end in merged:
            f.seek(start)
            f.write(b"\x00" * (end - start))

    print(f"patched: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
