"""Unit tests for GenericBackend snapshot, --analysis-only fallback, parsed_operands, and instructions()."""

from __future__ import annotations

import json
import pickle
import stat
from pathlib import Path

import pytest
from xrefer.backend.base import Address, BackendError, BasicBlock, OperandType, XrefType
from xrefer.backend.generic import GenericBackend
from xrefer.backend.generic.backend import GenericFunction


def _write_snapshot_tool(
    tmp_path: Path,
    *,
    accept_analysis_only: bool = True,
    support_snapshot: bool = True,
    include_insn_xrefs: bool = True,
) -> Path:
    """Create a fake analyzer executable supporting configurable protocol features."""
    script = tmp_path / "snapshot_tool.py"
    argv_log = tmp_path / "argv.log"
    rpc_log = tmp_path / "rpc_cmds.log"
    script.write_text(
        f"""#!/usr/bin/env python3
import json
import sys

ACCEPT_ANALYSIS_ONLY = {accept_analysis_only!r}
SUPPORT_SNAPSHOT = {support_snapshot!r}
INCLUDE_INSN_XREFS = {include_insn_xrefs!r}
args = sys.argv[1:]

with open({str(argv_log)!r}, "a", encoding="utf-8") as af:
    af.write(json.dumps(args) + "\\n")

if "--analysis-only" in args and not ACCEPT_ANALYSIS_ONLY:
    sys.stderr.write("unknown flag: --analysis-only\\n")
    sys.exit(2)

if "--serve" not in args:
    sys.exit(2)

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    cmd = json.loads(line)
    op = cmd.get("cmd")
    with open({str(rpc_log)!r}, "a", encoding="utf-8") as rf:
        rf.write(json.dumps(cmd) + "\\n")

    if op == "quit":
        print(json.dumps({{"ok": True}}), flush=True)
        break
    if op == "info":
        print(json.dumps({{
            "ok": True,
            "format": "PE",
            "arch_name": "x86-64",
            "bits": 64,
            "image_base": "0x140000000",
            "file_size": 8192,
            "sections": [
                {{"name": ".text", "va": "0x140001000", "vsize": 0x1000, "raw_size": 0x1000, "file_offset": "0x400", "exec": True, "read": True, "write": False}},
                {{"name": ".rdata", "va": "0x140002000", "vsize": 0x1000, "raw_size": 0x1000, "file_offset": "0x1400", "exec": False, "read": True, "write": False}},
            ],
        }}), flush=True)
    elif op == "snapshot":
        if not SUPPORT_SNAPSHOT:
            print(json.dumps({{"ok": False, "error": "unsupported snapshot"}}), flush=True)
            continue
        snap_payload = {{
            "ok": True,
            "functions": [
                {{
                    "addr": "0x140001000",
                    "name": "entry_main",
                    "origin": "U",
                    "size": 0x20,
                    "name_source": "symbol",
                    "blocks": [
                        {{"start": "0x140001000", "end": "0x140001010"}},
                        {{"start": "0x140001010", "end": "0x140001020"}},
                    ],
                }},
                {{
                    "addr": "0x140001100",
                    "name": "guessed_helper",
                    "origin": "U",
                    "size": 0x10,
                    "name_source": "Heuristic",
                    "chunk_ranges": [["0x140001100", "0x140001110"], ["0x140001500", "0x140001520"]],
                    "blocks": [["0x140001100", "0x140001110"], ["0x140001500", "0x140001520"]],
                }},
            ],
        }}
        if INCLUDE_INSN_XREFS:
            snap_payload["insn_xrefs"] = [
                {{"from_insn": "0x140001004", "to": "0x140001100", "kind": "call"}},
                {{"from_insn": "0x140001004", "to": "0x140001100", "kind": "call"}},  # duplicate
                {{"from_insn": "0x140001008", "to": "0x140001100", "kind": "tailcall"}},
                {{"from_insn": "0x14000100c", "to": "0x140001010", "kind": "jump"}},
                {{"from_insn": "0x14000100e", "to": "0x140001500", "kind": "jump_indirect"}},
                {{"from_insn": "0x140001010", "to": "0x140002000", "kind": "addr_taken"}},
                {{"from_insn": "0x140001014", "to": "0x140002020", "kind": "data_offset"}},
                {{"from_insn": "0x140001018", "to": "0x140002040", "kind": "data_write"}},
                {{"from_insn": "0x14000101c", "to": "0x140002060", "kind": "data_read"}},
                {{"from_insn": "0x14000101e", "to": "0x140002080", "kind": "unknown_kind"}},
            ]
        print(json.dumps(snap_payload), flush=True)
    elif op == "list":
        print(json.dumps({{
            "ok": True,
            "functions": [
                {{
                    "addr": "0x140001000",
                    "name": "entry_main",
                    "origin": "U",
                    "size": 0x20,
                    "blocks": 2,
                }},
            ],
        }}), flush=True)
    elif op == "exports":
        print(json.dumps({{"ok": True, "exports": [{{"name": "entry_main", "va": "0x140001000"}}]}}), flush=True)
    elif op == "imports":
        print(json.dumps({{"ok": True, "imports": [{{"name": "ExitProcess", "module": "kernel32", "slot_va": "0x140002100"}}]}}), flush=True)
    elif op == "strings":
        print(json.dumps({{"ok": True, "strings": [{{"va": "0x140002000", "value": "hello", "encoding": "utf8", "xref_count": 1}}, {{"va": "0x1400020a0", "value": "unused", "encoding": "utf8", "xref_count": 0}}]}}), flush=True)
    elif op == "xrefs":
        addr = (cmd.get("addr") or "").lower()
        if addr == "0x140002000":
            print(json.dumps({{"ok": True, "addr_taken": [{{"insn_addr": "0x140001010"}}]}}), flush=True)
        else:
            print(json.dumps({{"ok": True, "callers": []}}), flush=True)
    elif op == "disasm":
        addr = (cmd.get("addr") or "").lower()
        if addr == "0x140001000":
            print(json.dumps({{
                "ok": True,
                "insns": [
                    {{"va": "0x140001000", "size": 4, "mnemonic": "sub", "operands": "rsp, 0x28", "parsed_operands": [{{"kind": "reg", "reg": "rsp"}}, {{"kind": "imm", "value": 40, "hex": "0x28"}}]}},
                    {{"va": "0x140001004", "size": 5, "mnemonic": "call", "operands": "0x140001100", "parsed_operands": []}},
                    {{"va": "0x140001009", "size": 7, "mnemonic": "lea", "operands": "rcx, [rip+0xff0]", "parsed_operands": [{{"kind": "reg", "reg": "rcx"}}, {{"kind": "mem", "base": "rip", "index": None, "offset": 0xFF0, "segment": None}}]}},
                    {{"va": "0x140001010", "size": 1, "mnemonic": "ret", "operands": ""}},
                ],
            }}), flush=True)
        elif addr == "0x140001900":
            print(json.dumps({{
                "ok": True,
                "insns": [
                    {{"va": "0x140001900", "size": 2, "mnemonic": "nop", "operands": ""}},
                    {{"va": "0x140001902", "size": 1, "mnemonic": "ret", "operands": ""}},
                ],
            }}), flush=True)
        else:
            print(json.dumps({{"ok": True, "insns": []}}), flush=True)
    else:
        print(json.dumps({{"ok": False, "error": f"unsupported {{op}}"}}), flush=True)
""",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return script


def test_analysis_only_default_fallback_and_pickle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XREFER_GENERIC_ARGS", raising=False)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00" * 0x2000)

    # 1) Rejecting --analysis-only triggers clean retry with --serve.
    tool = _write_snapshot_tool(tmp_path, accept_analysis_only=False, support_snapshot=True)
    backend = GenericBackend(binary_path=str(sample), backend_bin=str(tool))
    try:
        argv_runs = [json.loads(line) for line in (tmp_path / "argv.log").read_text(encoding="utf-8").splitlines()]
        assert argv_runs[0][:2] == ["--serve", "--analysis-only"]
        assert argv_runs[1][:1] == ["--serve"]
        assert "--analysis-only" not in argv_runs[1]
        assert backend._serve_args == ("--serve",)
        assert backend._serve_args_explicit is False

        rehydrated = pickle.loads(pickle.dumps(backend))
        assert rehydrated._serve_args == ("--serve",)
        assert rehydrated._serve_args_explicit is False
    finally:
        backend.close()

    # 2) Explicit serve_args must NOT fall back and preserves _serve_args_explicit across pickle.
    with pytest.raises(BackendError):
        GenericBackend(
            binary_path=str(sample),
            backend_bin=str(tool),
            serve_args=("--serve", "--analysis-only"),
        )

    ok_dir = tmp_path / "ok"
    ok_dir.mkdir(exist_ok=True)
    ok_tool = _write_snapshot_tool(ok_dir, accept_analysis_only=True, support_snapshot=True)
    explicit_backend = GenericBackend(
        binary_path=str(sample),
        backend_bin=str(ok_tool),
        serve_args=("--serve", "--custom"),
    )
    try:
        assert explicit_backend._serve_args == ("--serve", "--custom")
        assert explicit_backend._serve_args_explicit is True
        rehydrated_explicit = pickle.loads(pickle.dumps(explicit_backend))
        assert rehydrated_explicit._serve_args == ("--serve", "--custom")
        assert rehydrated_explicit._serve_args_explicit is True
    finally:
        explicit_backend.close()

    # 3) XREFER_GENERIC_ARGS must also count as explicit and must NOT fall back on startup error.
    monkeypatch.setenv("XREFER_GENERIC_ARGS", "--serve --analysis-only")
    with pytest.raises(BackendError):
        GenericBackend(binary_path=str(sample), backend_bin=str(tool))

    monkeypatch.setenv("XREFER_GENERIC_ARGS", "--serve --custom")
    env_backend = GenericBackend(binary_path=str(sample), backend_bin=str(ok_tool))
    try:
        assert env_backend._serve_args == ("--serve", "--custom")
        assert env_backend._serve_args_explicit is True
    finally:
        env_backend.close()


def test_snapshot_xrefs_kinds_dedup_and_blocks_chunks_name_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XREFER_GENERIC_ARGS", raising=False)
    tool = _write_snapshot_tool(tmp_path, accept_analysis_only=True, support_snapshot=True)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00" * 0x2000)

    backend = GenericBackend(binary_path=str(sample), backend_bin=str(tool))
    try:
        assert backend._xrefs_loaded is True
        assert "snapshot_xrefs_s" in backend.timings
        assert backend.timings["bulk_xref_queries"] == 0.0
        assert backend.timings["bulk_xrefs_s"] == 0.0

        # No fallback list or xrefs RPCs should have been emitted.
        cmds = [json.loads(line)["cmd"] for line in (tmp_path / "rpc_cmds.log").read_text(encoding="utf-8").splitlines()]
        assert cmds == ["info", "snapshot", "exports", "imports", "strings"]

        # Zero-xref string does not trigger extra xrefs RPC.
        assert list(backend.get_xrefs_to(Address(0x1400020A0))) == []
        cmds_after = [json.loads(line)["cmd"] for line in (tmp_path / "rpc_cmds.log").read_text(encoding="utf-8").splitlines()]
        assert cmds_after == ["info", "snapshot", "exports", "imports", "strings"]

        # Verify all kind mappings and duplicate collapse on 0x140001004 -> 0x140001100.
        to_helper = list(backend.get_xrefs_to(Address(0x140001100)))
        assert [(x.source.value, x.type) for x in to_helper] == [
            (0x140001004, XrefType.CALL),
            (0x140001008, XrefType.CALL),
        ]
        assert [x.type for x in backend.get_xrefs_to(Address(0x140001010))] == [XrefType.JUMP]
        assert [x.type for x in backend.get_xrefs_to(Address(0x140001500))] == [XrefType.JUMP]
        assert [x.type for x in backend.get_xrefs_to(Address(0x140002000))] == [XrefType.DATA_OFFSET]
        assert [x.type for x in backend.get_xrefs_to(Address(0x140002020))] == [XrefType.DATA_OFFSET]
        assert [x.type for x in backend.get_xrefs_to(Address(0x140002040))] == [XrefType.DATA_WRITE]
        assert [x.type for x in backend.get_xrefs_to(Address(0x140002060))] == [XrefType.DATA_READ]
        assert [x.type for x in backend.get_xrefs_to(Address(0x140002080))] == [XrefType.DATA_READ]

        # Verify blocks list, chunk_ranges containment, and name_source.
        fn_main = backend.get_function_at(Address(0x140001000))
        fn_helper = backend.get_function_at(Address(0x140001510))
        assert fn_main is not None and not fn_main.has_default_name
        assert list(fn_main.basic_blocks) == [
            BasicBlock(Address(0x140001000), Address(0x140001010)),
            BasicBlock(Address(0x140001010), Address(0x140001020)),
        ]
        assert fn_helper is not None and fn_helper.start.value == 0x140001100
        assert fn_helper.has_default_name is True  # Heuristic -> lowercased heuristic
        assert fn_helper.contains(Address(0x140001510)) is True
        assert fn_helper.contains(Address(0x140001300)) is False
        assert fn_helper.chunk_ranges == [(0x140001100, 0x140001110), (0x140001500, 0x140001520)]
        assert list(fn_helper.basic_blocks) == [
            BasicBlock(Address(0x140001100), Address(0x140001110)),
            BasicBlock(Address(0x140001500), Address(0x140001520)),
        ]
    finally:
        backend.close()


def test_snapshot_fallback_to_list_and_integer_blocks_synthesis(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XREFER_GENERIC_ARGS", raising=False)
    tool = _write_snapshot_tool(tmp_path, accept_analysis_only=True, support_snapshot=False)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00" * 0x2000)

    backend = GenericBackend(binary_path=str(sample), backend_bin=str(tool))
    try:
        assert backend._xrefs_loaded is False
        cmds = [json.loads(line)["cmd"] for line in (tmp_path / "rpc_cmds.log").read_text(encoding="utf-8").splitlines()]
        assert cmds[:6] == ["info", "snapshot", "exports", "imports", "strings", "list"]

        # Integer "blocks": 2 falls back to lazy block synthesis via disasm (json=True, include_text=False).
        fn_main = backend.get_function_at(Address(0x140001000))
        assert fn_main is not None
        assert fn_main._cached_blocks is None
        bbs = list(fn_main.basic_blocks)
        assert len(bbs) >= 1

        # Legacy xrefs batching still works when snapshot fell back.
        refs = list(backend.get_xrefs_to(Address(0x140002000)))
        assert [(r.source.value, r.type) for r in refs] == [(0x140001010, XrefType.DATA_OFFSET)]
        assert backend._xrefs_loaded is True

        rpc_entries = [json.loads(line) for line in (tmp_path / "rpc_cmds.log").read_text(encoding="utf-8").splitlines()]
        disasm_cmds = [c for c in rpc_entries if c.get("cmd") == "disasm"]
        assert disasm_cmds and all(c.get("json") is True and c.get("include_text") is False for c in disasm_cmds)
    finally:
        backend.close()


def test_partial_snapshot_without_insn_xrefs_falls_back_to_legacy_xrefs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XREFER_GENERIC_ARGS", raising=False)
    tool = _write_snapshot_tool(
        tmp_path,
        accept_analysis_only=True,
        support_snapshot=True,
        include_insn_xrefs=False,
    )
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00" * 0x2000)

    backend = GenericBackend(binary_path=str(sample), backend_bin=str(tool))
    try:
        # Functions came from snapshot (no list RPC), while xrefs remain lazy for legacy batching.
        assert backend._xrefs_loaded is False
        init_cmds = [json.loads(line)["cmd"] for line in (tmp_path / "rpc_cmds.log").read_text(encoding="utf-8").splitlines()]
        assert "list" not in init_cmds
        assert backend.get_function_at(Address(0x140001000)) is not None

        refs = list(backend.get_xrefs_to(Address(0x140002000)))
        assert [(r.source.value, r.type) for r in refs] == [(0x140001010, XrefType.DATA_OFFSET)]
        assert backend._xrefs_loaded is True
        all_cmds = [json.loads(line)["cmd"] for line in (tmp_path / "rpc_cmds.log").read_text(encoding="utf-8").splitlines()]
        assert "xrefs" in all_cmds
    finally:
        backend.close()


def test_parsed_operands_variants_and_fallback() -> None:
    insns = GenericBackend._parse_disasm_insns(
        {
            "insns": [
                {
                    "va": "0x140001000",
                    "size": 4,
                    "mnemonic": "add",
                    "operands": "rsp, 0x28",
                    "parsed_operands": [
                        {"kind": "reg", "reg": "rsp"},
                        {"kind": "imm", "value": 0x28, "hex": "0x28"},
                    ],
                },
                {
                    "va": "0x140001004",
                    "size": 3,
                    "mnemonic": "add",
                    "operands": "rax, -0x8",
                    "parsed_operands": [
                        {"kind": "reg", "reg": "rax"},
                        {"kind": "imm", "value": -8, "hex": "-0x8"},
                    ],
                },
                {
                    "va": "0x140001007",
                    "size": 5,
                    "mnemonic": "call",
                    "operands": "0x140001200",
                    "parsed_operands": [{"kind": "addr", "target": "0x140001200"}],
                },
                {
                    "va": "0x14000100c",
                    "size": 7,
                    "mnemonic": "lea",
                    "operands": "rcx, qword ptr [rip+0xff4]",
                    "parsed_operands": [
                        {"kind": "reg", "reg": "rcx"},
                        {"kind": "mem", "base": "rip", "index": None, "offset": 0xFF4, "segment": None},
                    ],
                },
                {
                    "va": "0x140001013",
                    "size": 6,
                    "mnemonic": "mov",
                    "operands": "eax, [0x140004000]",
                    "parsed_operands": [
                        {"kind": "reg", "reg": "eax"},
                        {"kind": "mem", "base": None, "index": None, "offset": 0x140004000, "segment": None},
                    ],
                },
                {
                    "va": "0x140001019",
                    "size": 5,
                    "mnemonic": "mov",
                    "operands": "rax, qword ptr [rsp+0x28]",
                    "parsed_operands": [
                        {"kind": "reg", "reg": "rax"},
                        {"kind": "mem", "base": "rsp", "index": None, "offset": 0x28, "segment": None},
                    ],
                },
                {
                    "va": "0x14000101e",
                    "size": 9,
                    "mnemonic": "mov",
                    "operands": "rax, qword ptr gs:[0x60]",
                    "parsed_operands": [
                        {"kind": "reg", "reg": "rax"},
                        {"kind": "mem", "base": None, "index": None, "offset": 0x60, "segment": "gs"},
                    ],
                },
                {
                    # Omitted operands string synthesizes display text cleanly.
                    "va": "0x140001027",
                    "size": 7,
                    "mnemonic": "lea",
                    "operands": "",
                    "parsed_operands": [
                        {"kind": "reg", "reg": "rdx"},
                        {"kind": "mem", "base": "pc", "index": None, "offset": 0x100, "segment": None},
                    ],
                },
                {
                    # Empty parsed_operands falls back to string operand parsing.
                    "va": "0x14000102e",
                    "size": 5,
                    "mnemonic": "call",
                    "operands": "0x140001300",
                    "parsed_operands": [],
                },
                {
                    # Omitted parsed_operands falls back to string operand parsing.
                    "va": "0x140001033",
                    "size": 7,
                    "mnemonic": "lea",
                    "operands": "rdi, [rip+0x100]",
                },
                {
                    # Mismatched operand text count triggers synthesized fallback text per parsed_operand.
                    "va": "0x14000103a",
                    "size": 4,
                    "mnemonic": "mov",
                    "operands": "rax",
                    "parsed_operands": [
                        {"kind": "reg", "reg": "rax"},
                        {"kind": "imm", "value": 16, "hex": "0x10"},
                    ],
                },
            ]
        }
    )

    assert insns[0].operands[0].type == OperandType.REGISTER
    assert insns[0].operands[0].value is None
    assert insns[0].operands[1].type == OperandType.IMMEDIATE
    assert insns[0].operands[1].value == Address(0x28)

    assert insns[1].operands[1].type == OperandType.IMMEDIATE
    assert insns[1].operands[1].value is None

    assert insns[2].operands[0].type == OperandType.IMMEDIATE
    assert insns[2].operands[0].value == Address(0x140001200)

    # 0x14000100c + 7 + 0xff4 = 0x140002007
    assert insns[3].operands[1].type == OperandType.MEMORY
    assert insns[3].operands[1].value == Address(0x140002007)

    assert insns[4].operands[1].type == OperandType.MEMORY
    assert insns[4].operands[1].value == Address(0x140004000)

    assert insns[5].operands[1].type == OperandType.MEMORY
    assert insns[5].operands[1].value is None

    assert insns[6].operands[1].type == OperandType.MEMORY
    assert insns[6].operands[1].value is None

    assert insns[7].operands[0].text == "rdx"
    assert insns[7].operands[1].text == "[pc+0x100]"
    assert insns[7].operands[1].value == Address(0x140001027 + 7 + 0x100)

    assert insns[8].operands[0].type == OperandType.IMMEDIATE
    assert insns[8].operands[0].value == Address(0x140001300)

    assert insns[9].operands[1].type == OperandType.MEMORY
    assert insns[9].operands[1].value == Address(0x140001033 + 7 + 0x100)

    assert insns[10].operands[0].type == OperandType.REGISTER
    assert insns[10].operands[0].text == "rax"
    assert insns[10].operands[1].type == OperandType.IMMEDIATE
    assert insns[10].operands[1].text == "0x10"
    assert insns[10].operands[1].value == Address(0x10)


def test_generic_function_name_source_all_variants() -> None:
    for src in ("auto", "default", "dummy", "generated", "heuristic", "Heuristic"):
        fn = GenericFunction.__new__(GenericFunction)
        fn._start = Address(0x1000)
        fn._name = "custom_name"
        fn._name_source = src.lower()
        assert fn.has_default_name is True

    fn_sym = GenericFunction.__new__(GenericFunction)
    fn_sym._start = Address(0x1000)
    fn_sym._name = "sub_1000"
    fn_sym._name_source = "symbol"
    assert fn_sym.has_default_name is False


def test_instructions_full_and_xref_sites_modes_without_name_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XREFER_GENERIC_ARGS", raising=False)
    tool = _write_snapshot_tool(tmp_path, accept_analysis_only=True, support_snapshot=True)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00" * 0x2000)

    # Full mode: exercises first-func bulk disasm, _all_disasm_loaded branch, and raw disasm RPC branch.
    full_backend = GenericBackend(binary_path=str(sample), backend_bin=str(tool), disasm_mode="full")
    try:
        fn_insns = [int(a) for a in full_backend.instructions(Address(0x140001000), Address(0x140001020))]
        assert fn_insns == [0x140001000, 0x140001004, 0x140001009, 0x140001010]

        # Non-function range after _all_disasm_loaded=True exercises the previously broken s_val/e_val bisect path.
        all_range = [int(a) for a in full_backend.instructions(Address(0x140001004), Address(0x140001011))]
        assert all_range == [0x140001004, 0x140001009, 0x140001010]

        # Non-function range before _all_disasm_loaded=True exercises raw disasm RPC path.
        full_backend._all_disasm_loaded = False
        raw_range = [int(a) for a in full_backend.instructions(Address(0x140001900), Address(0x140001910))]
        assert raw_range == [0x140001900, 0x140001902]
    finally:
        full_backend.close()

    # xref_sites mode: returns sorted xref source sites from snapshot insn_xrefs.
    sites_backend = GenericBackend(binary_path=str(sample), backend_bin=str(tool), disasm_mode="xref_sites")
    try:
        sites = [int(a) for a in sites_backend.instructions(Address(0x140001000), Address(0x140001020))]
        assert sites == [0x140001004, 0x140001008, 0x14000100C, 0x14000100E, 0x140001010, 0x140001014, 0x140001018, 0x14000101C, 0x14000101E]
    finally:
        sites_backend.close()
