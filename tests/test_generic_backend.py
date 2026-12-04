# Copyright 2024 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Unit tests for the generic stdio JSONL / CLI backend."""

from __future__ import annotations

import pickle
import stat
from pathlib import Path

import pytest
import xrefer.backend as backend_module
import xrefer.cli as climod
from xrefer.backend.base import Address, SectionType, StringEncType, XrefType
from xrefer.backend.factory import BackendManager
from xrefer.backend.generic import GenericBackend
from xrefer.backend.generic.backend import _resolve_backend_binary


def _write_fake_tool(tmp_path: Path, *, support_cli_subcommands: bool = True) -> Path:
    """Create a tiny executable speaking XRefer's generic JSONL/CLI protocol."""
    script = tmp_path / "fake_analyzer.py"
    script.write_text(
        f"""#!/usr/bin/env python3
import json, sys

SUPPORT_CLI = {support_cli_subcommands!r}
args = sys.argv[1:]

if args and args[0] == "imports" and "--json" in args:
    if not SUPPORT_CLI:
        sys.exit(2)
    print(json.dumps([
        {{"addr": "0x401030", "va": "0x401030", "slot_addr": "0x404000", "library": "dynsym", "name": "puts"}}
    ]))
    sys.exit(0)

if args and args[0] == "strings" and "--json" in args:
    if not SUPPORT_CLI:
        sys.exit(2)
    print(json.dumps([
        {{"va": "0x402000", "value": "hello", "encoding": "utf8", "xref_count": 1}},
        {{"va": "0x402010", "value": "unused", "encoding": "utf16le", "xref_count": 0}},
    ]))
    sys.exit(0)

if "--serve" in args:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        cmd = json.loads(line)
        op = cmd.get("cmd")
        if op == "quit":
            print(json.dumps({{"ok": True}}), flush=True)
            break
        if op == "info":
            print(json.dumps({{
                "ok": True,
                "format": "ELF",
                "arch_name": "x86-64",
                "bits": 64,
                "image_base": "0x400000",
                "file_size": 8192,
                "sections": [
                    {{"name": ".text", "va": "0x401000", "vsize": 512, "raw_size": 512, "file_offset": "0x1000", "exec": True, "read": True, "write": False}},
                    {{"name": ".rodata", "va": "0x402000", "vsize": 256, "raw_size": 256, "file_offset": "0x2000", "exec": False, "read": True, "write": False}},
                    {{"name": ".bss", "va": "0x404000", "vsize": 64, "raw_size": 0, "file_offset": None, "exec": False, "read": True, "write": True}},
                ],
            }}), flush=True)
        elif op == "list":
            print(json.dumps({{
                "ok": True,
                "functions": [
                    {{"addr": "0x401030", "name": "puts", "origin": "T", "size": 6}},
                    {{"addr": "0x401100", "name": "main", "origin": "U", "size": 24, "name_source": "symbol"}},
                    {{"addr": "0x401200", "name": "func_401200", "origin": "U", "size": 16}},
                ],
            }}), flush=True)
        elif op == "exports":
            print(json.dumps({{"ok": True, "exports": [{{"name": "_start", "va": "0x401000"}}]}}), flush=True)
        elif op == "imports":
            print(json.dumps({{
                "ok": True,
                "imports": [{{"name": "puts", "module": "got", "slot_va": "0x404000", "addr": "0x404000"}}]
            }}), flush=True)
        elif op == "strings":
            print(json.dumps({{
                "ok": True,
                "strings": [
                    {{"va": "0x402000", "value": "hello", "xref_count": 1}},
                    {{"va": "0x402010", "value": "unused", "xref_count": 0}},
                ],
            }}), flush=True)
        elif op == "xrefs":
            addr = (cmd.get("addr") or "").lower()
            with open({str(tmp_path / 'rpc.log')!r}, "a") as lf:
                lf.write(addr + "\\n")
            if addr == "0x404000":
                print(json.dumps({{
                    "ok": True,
                    "plt_stub": "0x401030",
                    "data_reads": [{{"insn_addr": "0x401030"}}],
                    "callers": [{{"call_site": "0x401108", "caller_addr": "0x401100"}}],
                }}), flush=True)
            elif addr == "0x401030":
                print(json.dumps({{
                    "ok": True,
                    "callers": [{{"call_site": "0x401108", "caller_addr": "0x401100"}}],
                }}), flush=True)
            elif addr == "0x402000":
                print(json.dumps({{
                    "ok": True,
                    "addr_taken": [{{"insn_addr": "0x401103"}}],
                }}), flush=True)
            elif addr == "0x401100":
                print(json.dumps({{
                    "ok": True,
                    "callers": [],
                    "data_reads": [{{"insn_addr": "0x40110c", "target_addr": "0x404020"}}],
                }}), flush=True)
            else:
                print(json.dumps({{"ok": True, "callers": []}}), flush=True)
        elif op == "disasm":
            addr = (cmd.get("addr") or "").lower()
            if addr == "0x401100":
                print(json.dumps({{
                    "ok": True,
                    "disasm": "00401100: 4883ec08 sub rsp, 0x8\\n00401103: 488d3df60e0000 lea rdi, [rip+0xef6]\\n00401108: e823ffffff call 0x401030\\n0040110c: 8b050e2f0000 mov eax, [0x404020]\\n00401112: c3 ret\\n",
                }}), flush=True)
            else:
                print(json.dumps({{"ok": True, "disasm": ""}}), flush=True)
        else:
            print(json.dumps({{"ok": False, "error": f"unsupported {{op}}"}}), flush=True)
"""
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return script


def test_resolve_backend_binary_env_and_explicit(tmp_path, monkeypatch):
    tool = _write_fake_tool(tmp_path)
    monkeypatch.delenv("XREFER_GENERIC_BIN", raising=False)
    monkeypatch.delenv("XREFER_BACKEND_BIN", raising=False)
    assert _resolve_backend_binary() is None
    assert _resolve_backend_binary(str(tool)) == str(tool.resolve())

    monkeypatch.setenv("XREFER_GENERIC_BIN", str(tool))
    assert _resolve_backend_binary() == str(tool.resolve())
    assert "generic" in climod.detect_available_backends()


def test_generic_backend_end_to_end_and_coexistence(tmp_path, monkeypatch):
    tool = _write_fake_tool(tmp_path, support_cli_subcommands=True)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00" * 0x2050)

    bm = BackendManager()
    backend = bm.create_backend("generic", binary_path=str(sample), backend_bin=str(tool))
    try:
        assert isinstance(backend, GenericBackend)
        assert backend.name == "generic"
        assert backend.image_base.value == 0x400000
        assert backend.size == 8192
        assert "ELF64" in backend.filetype()

        # Multi-backend coexistence must bind Generic classes when active_backend is generic.
        orig_backend = backend_module.Backend
        orig_active = backend_module.backend_manager.get_active_backend()
        try:
            backend_module.backend_manager.set_active_backend(backend)
            backend_module.Backend = None
            backend_module._ensure_backend_initialized()
            assert backend_module.Function.__name__ == "GenericFunction"
            assert backend_module.get_indirect_calls() == []
        finally:
            backend_module.Backend = orig_backend
            backend_module.backend_manager.set_active_backend(orig_active)

        fn_main = backend.get_function_at(Address(0x401100))
        fn_anon = backend.get_function_at(Address(0x401200))
        assert fn_main is not None and not fn_main.has_default_name
        assert fn_anon is not None and fn_anon.has_default_name

        strings = list(backend.strings())
        assert [s.content for s in strings] == ["hello", "unused"]
        assert strings[1].encoding == StringEncType.UTF16

        # Pre-populating xref_count == 0 avoids querying 0x402010 over stdio.
        assert list(backend.get_xrefs_to(Address(0x402010))) == []
        queried = (tmp_path / "rpc.log").read_text().splitlines()
        assert "0x402010" not in queried

        # Outbound DATA_READ from main -> 0x404020 is indexed when present.
        out_xrefs = list(backend.get_xrefs_to(Address(0x404020)))
        assert any(x.source.value == 0x40110C and x.type == XrefType.DATA_READ for x in out_xrefs)

        # Thunked slot skips duplicate call edge on slot; PLT stub carries call from 0x401108.
        slot_xrefs = list(backend.get_xrefs_to(Address(0x404000)))
        assert [x.type for x in slot_xrefs] == [XrefType.DATA_READ]
        plt_xrefs = list(backend.get_xrefs_to(Address(0x401030)))
        assert any(x.source.value == 0x401108 and x.type == XrefType.CALL for x in plt_xrefs)

        # Disassembly + blocks reconstruction.
        blocks = list(fn_main.basic_blocks)
        assert len(blocks) >= 1
        insns = [int(a) for a in backend.instructions(Address(0x401100), Address(0x401118))]
        assert insns == [0x401100, 0x401103, 0x401108, 0x40110C, 0x401112]

        # Section types + read_bytes on BSS vs file-backed bytes.
        bss = backend.get_section_by_name(".bss")
        assert bss is not None and bss.type == SectionType.BSS
        assert backend.read_bytes(Address(0x404000), 4) == b"\x00\x00\x00\x00"

        # Pickling strips live subprocess state cleanly.
        rehydrated = pickle.loads(pickle.dumps(backend))
        assert rehydrated._proc is None
        assert rehydrated.name == "generic"
    finally:
        backend.close()


def test_generic_backend_xref_sites_and_stdio_only_fallback(tmp_path):
    tool = _write_fake_tool(tmp_path, support_cli_subcommands=False)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00" * 0x2050)

    backend = GenericBackend(binary_path=str(sample), backend_bin=str(tool), disasm_mode="xref_sites")
    try:
        assert [s.content for s in backend.strings()] == ["hello", "unused"]
        assert [(addr.value, name, lib) for addr, name, lib in backend.get_imports()] == [(0x404000, "GLIBC.puts", "GLIBC")]
        sites = [int(a) for a in backend.instructions(Address(0x401100), Address(0x401118))]
        assert sites == [0x401103, 0x401108, 0x40110C]
    finally:
        backend.close()


def test_setup_generic_backend_errors_without_bin(monkeypatch):
    monkeypatch.delenv("XREFER_GENERIC_BIN", raising=False)
    monkeypatch.delenv("XREFER_BACKEND_BIN", raising=False)
    with pytest.raises(climod.BackendNotAvailableError):
        climod.setup_generic_backend(None)


def test_cli_accepts_generic_backend_without_env(tmp_path, monkeypatch):
    tool = _write_fake_tool(tmp_path)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00" * 64)

    monkeypatch.delenv("XREFER_GENERIC_BIN", raising=False)
    monkeypatch.delenv("XREFER_BACKEND_BIN", raising=False)
    captured = {}

    def _fake_analyze(file_path, auto_analysis, save_changes, force_analysis, **kwargs):
        captured["file_path"] = file_path
        captured.update(kwargs)
        return None

    monkeypatch.setattr(climod, "_analyze_generic", _fake_analyze)
    monkeypatch.setattr(
        climod.sys,
        "argv",
        [
            "xrefer",
            str(sample),
            "--backend",
            "generic",
            "--backend-bin",
            str(tool),
            "--backend-xref-mode",
            "xref_sites",
            "--no-llm",
            "--report-data-mode",
            "none",
        ],
    )
    climod.cli()
    assert captured["file_path"] == sample.resolve()
    assert captured["backend_bin"] == str(tool)
    assert captured["disasm_mode"] == "xref_sites"
