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

"""Unit tests for GenericBackend and call-path indexing optimizations."""

from __future__ import annotations

import stat
from pathlib import Path

from xrefer.backend.base import Address, BasicBlock, XrefType
from xrefer.backend.generic import GenericBackend
from xrefer.backend.generic.backend import GenericFunction
from xrefer.core.analyzer import XRefer


def _write_serve_test_tool(tmp_path: Path, *, support_serve_imports_strings: bool = True) -> Path:
    script = tmp_path / "perf_tool.py"
    cli_log = tmp_path / "cli_calls.log"
    script.write_text(
        f"""#!/usr/bin/env python3
import json, sys

SUPPORT_SERVE = {support_serve_imports_strings!r}
args = sys.argv[1:]

if args and args[0] in ("imports", "strings") and "--json" in args:
    with open({str(cli_log)!r}, "a") as cf:
        cf.write(args[0] + "\\n")
    if args[0] == "imports":
        print(json.dumps([{{"addr": "0x403000", "va": "0x403000", "library": "dynsym", "name": "cli_imp"}}]))
    else:
        print(json.dumps([{{"va": "0x402000", "value": "cli_str", "encoding": "utf8", "xref_count": 1}}]))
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
                "file_size": 4096,
                "sections": [
                    {{"name": ".text", "va": "0x401000", "vsize": 0x1000, "raw_size": 0x1000, "file_offset": "0x1000", "exec": True, "read": True, "write": False}},
                ],
            }}), flush=True)
        elif op == "list":
            print(json.dumps({{
                "ok": True,
                "functions": [
                    {{"addr": "0x401000", "name": "outer", "origin": "U", "size": 0x100, "chunk_ranges": [["0x401000", "0x401100"], ["0x401500", "0x401540"]]}},
                    {{"addr": "0x401050", "name": "inner_gap_fn", "origin": "U", "size": 0x20}},
                    {{"addr": "0x401200", "name": "zero_span_fn", "origin": "U", "size": 0}},
                ],
            }}), flush=True)
        elif op == "exports":
            print(json.dumps({{"ok": True, "exports": [{{"name": "outer", "va": "0x401000"}}]}}), flush=True)
        elif op == "imports":
            if SUPPORT_SERVE:
                print(json.dumps({{"ok": True, "imports": [{{"addr": "0x403000", "va": "0x403000", "library": "dynsym", "name": "serve_imp"}}]}}), flush=True)
            else:
                print(json.dumps({{"ok": False, "error": "unsupported"}}), flush=True)
        elif op == "strings":
            if SUPPORT_SERVE:
                print(json.dumps({{"ok": True, "strings": [{{"va": "0x402000", "value": "serve_str", "encoding": "utf8", "xref_count": 1}}]}}), flush=True)
            else:
                print(json.dumps({{"ok": False, "error": "unsupported"}}), flush=True)
        elif op == "xrefs":
            addr = (cmd.get("addr") or "").lower()
            if addr == "0x402000":
                print(json.dumps({{
                    "ok": True,
                    "data_reads": [
                        {{"insn_addr": "0x401010"}},
                        {{"insn_addr": "0x401010"}},  # duplicate should be ignored cleanly
                    ],
                }}), flush=True)
            elif addr == "0x401050":
                print(json.dumps({{
                    "ok": True,
                    "callers": [
                        {{"call_site": "0x401020", "caller_addr": "0x401000"}},
                        {{"call_site": "0x401020", "caller_addr": "0x401000"}},
                    ],
                }}), flush=True)
            else:
                print(json.dumps({{"ok": True, "callers": []}}), flush=True)
        elif op == "disasm":
            print(json.dumps({{"ok": True, "disasm": "00401200: c3 ret"}}), flush=True)
        else:
            print(json.dumps({{"ok": False}}), flush=True)
"""
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return script


def test_initialize_prefers_serve_imports_strings_without_extra_subprocesses(tmp_path):
    tool = _write_serve_test_tool(tmp_path, support_serve_imports_strings=True)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00" * 0x2000)

    be = GenericBackend(binary_path=str(sample), backend_bin=str(tool), disasm_mode="xref_sites")
    try:
        assert not (tmp_path / "cli_calls.log").exists()
        assert [(a.value, n) for a, n, _ in be.get_imports()] == [(0x403000, "GLIBC.serve_imp")]
        assert [s.content for s in be.strings()] == ["serve_str"]
    finally:
        be.close()


def test_initialize_falls_back_to_cli_when_serve_omits_imports_or_strings(tmp_path):
    tool = _write_serve_test_tool(tmp_path, support_serve_imports_strings=False)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00" * 0x2000)

    be = GenericBackend(binary_path=str(sample), backend_bin=str(tool), disasm_mode="xref_sites")
    try:
        cli_calls = (tmp_path / "cli_calls.log").read_text().splitlines()
        assert sorted(cli_calls) == ["imports", "strings"]
        assert [(a.value, n) for a, n, _ in be.get_imports()] == [(0x403000, "GLIBC.cli_imp")]
        assert [s.content for s in be.strings()] == ["cli_str"]
    finally:
        be.close()


def test_indexed_function_intervals_chunks_zero_span_and_xref_dedup(tmp_path):
    tool = _write_serve_test_tool(tmp_path, support_serve_imports_strings=True)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00" * 0x2000)

    be = GenericBackend(binary_path=str(sample), backend_bin=str(tool), disasm_mode="xref_sites")
    try:
        # Outer main chunk + tail chunk + overlapping inner function + zero-span + outside miss.
        assert be.get_function_at(Address(0x401008)).name == "outer"
        assert be.get_function_at(Address(0x401520)).name == "outer"
        assert be.get_function_at(Address(0x401060)).name == "inner_gap_fn"
        assert be.get_function_at(Address(0x401080)).name == "outer"
        assert be.get_function_at(Address(0x401200)).name == "zero_span_fn"
        assert be.get_function_at(Address(0x401900)) is None

        # Duplicate xref records in replies must be collapsed to one edge.
        reads = list(be.get_xrefs_to(Address(0x402000)))
        assert len(reads) == 1 and reads[0].source.value == 0x401010

        # instructions() slice updates cleanly after add_user_xref().
        before = [int(a) for a in be.instructions(Address(0x401000), Address(0x401100))]
        assert before == [0x401010, 0x401020]
        # Add both an intra-function edge (filtered when far_only=True) and an
        # inter-function edge to zero_span_fn (0x401200).
        be.add_user_xref(Address(0x401030), Address(0x401050))
        be.add_user_xref(Address(0x401030), Address(0x401200))
        be.add_user_xref(Address(0x401030), Address(0x401200))
        after = [int(a) for a in be.instructions(Address(0x401000), Address(0x401100))]
        assert after == [0x401010, 0x401020, 0x401030]
        all_from_30 = list(be.get_xrefs_from(Address(0x401030), far_only=False))
        assert [(int(x.target), x.type) for x in all_from_30] == [
            (0x401050, XrefType.CALL),
            (0x401200, XrefType.CALL),
        ]
        far_from_30 = list(be.get_xrefs_from(Address(0x401030), far_only=True))
        assert [(int(x.target), x.type) for x in far_from_30] == [(0x401200, XrefType.CALL)]

        # Early return when get_xrefs_from has no refs avoids resolving function bounds.
        assert list(be.get_xrefs_from(Address(0x401999), far_only=True)) == []
    finally:
        be.close()


def test_generic_function_chunk_ranges_fallback_for_zero_span():
    fn = GenericFunction.__new__(GenericFunction)
    fn._start = Address(0x1000)
    fn._size = 0
    fn._chunk_ranges = None
    fn._cached_blocks = [BasicBlock(Address(0x1000), Address(0x1020))]
    assert fn.chunk_ranges is None
    assert Address(0x1010) in fn
    assert Address(0x1030) not in fn


def test_generate_simple_call_paths_dedups_preds_and_matches_allowed_set():
    xr = object.__new__(XRefer)
    preds = {
        4: [2, 3, 2],  # duplicate edge list input must still yield unique paths
        2: {1, 5},
        3: {1},
        5: {9},        # dead end not reachable from initial=1
    }
    paths_full = xr.generate_simple_call_paths(1, 4, preds)
    paths_pruned = xr.generate_simple_call_paths(1, 4, preds, allowed={1, 2, 3, 4})
    assert sorted(paths_full) == [[1, 2, 4], [1, 3, 4]]
    assert sorted(paths_pruned) == [[1, 2, 4], [1, 3, 4]]
