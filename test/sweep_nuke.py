#!/usr/bin/env python3
"""Sweep SGX enclave functions by zeroing one function at a time and testing runtime behavior.

Workflow per function:
1) python3 nuke_elf.py enclave.so --function <name> --output enclave.nuked.so
2) sgx_sign sign -key private-key.pem -enclave enclave.nuked.so -out enclave.signed.so -config enclave.config.xml
3) timeout 5s ./app

Classification:
- free_to_delete: app output starts with expected exception handler lines
- critical: otherwise (including patch/sign/run failures)
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import json
import pathlib
import re
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


@dataclasses.dataclass(frozen=True)
class SymbolInfo:
    name: str
    ndx: int
    section_name: str
    value: int
    size: int


@dataclasses.dataclass
class CaseResult:
    name: str
    value: int
    section: str
    status: str
    reason: str
    app_exit: Optional[int]
    app_output_head: List[str]


def run_cmd(cmd: Sequence[str], cwd: pathlib.Path) -> Tuple[int, str]:
    proc = subprocess.run(
        list(cmd),
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )
    return proc.returncode, proc.stdout


def parse_sections(readelf_sections: str) -> Dict[int, str]:
    rx = re.compile(r"^\s*\[(\d+)\]\s+(\S+)\s+")
    out: Dict[int, str] = {}
    for line in readelf_sections.splitlines():
        m = rx.match(line)
        if not m:
            continue
        out[int(m.group(1), 10)] = m.group(2)
    return out


def parse_function_symbols(readelf_symbols: str, sections: Dict[int, str]) -> List[SymbolInfo]:
    rx = re.compile(
        r"^\s*\d+:\s+([0-9a-fA-F]+)\s+(\d+)\s+(\S+)\s+\S+\s+\S+\s+(\S+)\s+(.+)$"
    )
    symbols: List[SymbolInfo] = []
    for line in readelf_symbols.splitlines():
        m = rx.match(line)
        if not m:
            continue
        stype = m.group(3)
        ndx = m.group(4)
        name = m.group(5).strip()

        if stype != "FUNC":
            continue
        if not ndx.isdigit():
            continue
        if not name or name.startswith("."):
            continue

        ndx_i = int(ndx, 10)
        section_name = sections.get(ndx_i, f"<idx:{ndx_i}>")
        symbols.append(
            SymbolInfo(
                name=name,
                ndx=ndx_i,
                section_name=section_name,
                value=int(m.group(1), 16),
                size=int(m.group(2), 10),
            )
        )
    return symbols


def contains_expected_in_order(output: str, expected1: str, expected2: str) -> bool:
    lines = [ln.rstrip("\n") for ln in output.splitlines() if ln.strip()]
    idx1 = -1
    for i, line in enumerate(lines):
        if line == expected1:
            idx1 = i
            break
    if idx1 < 0:
        return False

    for line in lines[idx1 + 1 :]:
        if line == expected2:
            return True
    return False


def head_lines(text: str, n: int = 8) -> List[str]:
    return text.splitlines()[:n]


def classify_one(
    workdir: pathlib.Path,
    nuke_script: pathlib.Path,
    binary: str,
    function_name: str,
    signer: str,
    key_file: str,
    config_file: str,
    signed_output: str,
    expected1: str,
    expected2: str,
    app_timeout: str,
) -> Tuple[str, str, Optional[int], List[str]]:
    rc, out = run_cmd(
        [
            "python3",
            str(nuke_script),
            binary,
            "--function-exact",
            function_name,
            "--output",
            "enclave.nuked.so",
        ],
        cwd=workdir,
    )
    if rc != 0:
        return "critical", f"patch_failed(rc={rc})", None, head_lines(out)

    rc, out = run_cmd(
        [
            signer,
            "sign",
            "-key",
            key_file,
            "-enclave",
            "enclave.nuked.so",
            "-out",
            signed_output,
            "-config",
            config_file,
        ],
        cwd=workdir,
    )
    if rc != 0:
        return "critical", f"sign_failed(rc={rc})", None, head_lines(out)

    # Force line-buffered stdout/stderr so expected lines are visible in captured output.
    rc, out = run_cmd(["timeout", "-k", "1s", app_timeout, "stdbuf", "-oL", "-eL", "./app"], cwd=workdir)
    if contains_expected_in_order(out, expected1, expected2):
        return "free_to_delete", "expected_exception_handler_output", rc, head_lines(out)

    if rc == 124:
        return "critical", "timeout", rc, head_lines(out)
    return "critical", "missing_expected_output", rc, head_lines(out)


def write_markdown_report(path: pathlib.Path, results: List[CaseResult]) -> None:
    by_section: Dict[str, List[CaseResult]] = collections.defaultdict(list)
    for r in results:
        by_section[r.section].append(r)

    lines: List[str] = []
    lines.append("# SGX Function Nuke Sweep Report")
    lines.append("")
    lines.append(f"Total tested functions: {len(results)}")
    lines.append("")

    for section in sorted(by_section.keys()):
        items = by_section[section]
        free = [r for r in items if r.status == "free_to_delete"]
        critical = [r for r in items if r.status == "critical"]

        lines.append(f"## Section {section}")
        lines.append(f"free_to_delete: {len(free)}")
        lines.append(f"critical: {len(critical)}")
        lines.append("")

        lines.append("### free_to_delete")
        if free:
            for r in sorted(free, key=lambda x: x.name):
                lines.append(f"- {r.name}")
        else:
            lines.append("- (none)")
        lines.append("")

        lines.append("### critical")
        if critical:
            for r in sorted(critical, key=lambda x: x.name):
                lines.append(f"- {r.name} ({r.reason}, app_exit={r.app_exit})")
        else:
            lines.append("- (none)")
        lines.append("")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Sweep one-function-at-a-time SGX nuke tests")
    p.add_argument("--workdir", type=pathlib.Path, default=pathlib.Path("."))
    p.add_argument("--binary", default="enclave.so")
    p.add_argument("--nuke-script", type=pathlib.Path, default=pathlib.Path("nuke_elf.py"))
    p.add_argument("--signer", default="/data1/work/sgxsdk/bin/x64/sgx_sign")
    p.add_argument("--key", default="private-key.pem")
    p.add_argument("--config", default="enclave.config.xml")
    p.add_argument("--signed-output", default="enclave.signed.so")
    p.add_argument("--expected-line-1", default="Exception handler registered successfully.")
    p.add_argument("--expected-line-2", default="Exception occurred in enclave:")
    p.add_argument("--timeout", default="5s", help="timeout value for app command, e.g. 5s")
    p.add_argument("--limit", type=int, default=0, help="test only first N functions (0=all)")
    p.add_argument("--name-filter", default="", help="regex filter for function names")
    p.add_argument("--section-filter", default="", help="regex filter for section names")
    p.add_argument("--report", default="nuke_report.md")
    p.add_argument("--json", default="nuke_report.json")
    return p.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    workdir = args.workdir.resolve()

    if not workdir.is_dir():
        print(f"error: workdir does not exist: {workdir}", file=sys.stderr)
        return 2

    nuke_script = (workdir / args.nuke_script).resolve() if not args.nuke_script.is_absolute() else args.nuke_script
    if not nuke_script.is_file():
        print(f"error: nuke script not found: {nuke_script}", file=sys.stderr)
        return 2

    signer_path = pathlib.Path(args.signer)
    if not signer_path.is_file():
        print(f"error: signer not found: {signer_path}", file=sys.stderr)
        return 2

    rc, sec_out = run_cmd(["readelf", "-W", "-S", args.binary], cwd=workdir)
    if rc != 0:
        print("error: failed to read sections", file=sys.stderr)
        print(sec_out, file=sys.stderr)
        return 1
    sections = parse_sections(sec_out)

    rc, sym_out = run_cmd(["readelf", "-W", "-s", args.binary], cwd=workdir)
    if rc != 0:
        print("error: failed to read symbols", file=sys.stderr)
        print(sym_out, file=sys.stderr)
        return 1

    funcs = parse_function_symbols(sym_out, sections)
    if args.name_filter:
        rx = re.compile(args.name_filter)
        funcs = [f for f in funcs if rx.search(f.name)]
    if args.section_filter:
        rx_sec = re.compile(args.section_filter)
        funcs = [f for f in funcs if rx_sec.search(f.section_name)]

    # Keep one test per unique symbol location.
    unique_by_key: Dict[Tuple[str, int, int], SymbolInfo] = {}
    for f in funcs:
        unique_by_key[(f.name, f.ndx, f.value)] = f

    unique_funcs: List[SymbolInfo] = list(unique_by_key.values())
    unique_funcs.sort(key=lambda f: (f.section_name, f.value, f.name))
    if args.limit > 0:
        unique_funcs = unique_funcs[: args.limit]

    print(f"Testing {len(unique_funcs)} functions")

    results: List[CaseResult] = []
    for idx, f in enumerate(unique_funcs, start=1):
        spec = f"{f.name}@0x{f.value:x}"
        print(f"[{idx}/{len(unique_funcs)}] {f.section_name} :: {f.name}")
        status, reason, app_exit, app_head = classify_one(
            workdir=workdir,
            nuke_script=nuke_script,
            binary=args.binary,
            function_name=spec,
            signer=args.signer,
            key_file=args.key,
            config_file=args.config,
            signed_output=args.signed_output,
            expected1=args.expected_line_1,
            expected2=args.expected_line_2,
            app_timeout=args.timeout,
        )
        print(f"  -> {status} ({reason})")
        results.append(
            CaseResult(
                name=f.name,
                value=f.value,
                section=f.section_name,
                status=status,
                reason=reason,
                app_exit=app_exit,
                app_output_head=app_head,
            )
        )

    report_md = (workdir / args.report).resolve()
    report_json = (workdir / args.json).resolve()

    write_markdown_report(report_md, results)

    payload = {
        "summary": {
            "tested": len(results),
            "free_to_delete": sum(1 for r in results if r.status == "free_to_delete"),
            "critical": sum(1 for r in results if r.status == "critical"),
        },
        "results": [dataclasses.asdict(r) for r in results],
    }
    report_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(f"Report written: {report_md}")
    print(f"JSON written:   {report_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
