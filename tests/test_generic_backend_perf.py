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

import json
import pathlib
import stat

from xrefer.backend import base
from xrefer.backend.generic import backend
from xrefer.core import analyzer


def _write_serve_test_tool(
    tmp_path: pathlib.Path,
    *,
    support_serve_imports_strings: bool = True,
) -> pathlib.Path:
    script = tmp_path / "perf_tool.py"
    cli_log = tmp_path / "cli_calls.log"
    script.write_text(
        f"""#!/usr/bin/env python3
import json
import sys

SUPPORT_SERVE = {support_serve_imports_strings!r}
args = sys.argv[1:]

if args and args[0] in ("imports", "strings") and "--json" in args:
    with open({str(cli_log)!r}, "a", encoding="utf-8") as log_file:
        log_file.write(args[0] + "\\n")
    if args[0] == "imports":
        print(json.dumps([
            {{"addr": "0x403000", "va": "0x403000", "library": "dynsym", "name": "cli_imp"}},
        ]))
    else:
        print(json.dumps([
            {{"va": "0x402000", "value": "cli_str", "encoding": "utf8", "xref_count": 1}},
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
                "file_size": 4096,
                "sections": [{{
                    "name": ".text",
                    "va": "0x401000",
                    "vsize": 0x1000,
                    "raw_size": 0x1000,
                    "file_offset": "0x1000",
                    "exec": True,
                    "read": True,
                    "write": False,
                }}],
            }}), flush=True)
        elif op == "list":
            print(json.dumps({{
                "ok": True,
                "functions": [
                    {{
                        "addr": "0x401000",
                        "name": "outer",
                        "origin": "U",
                        "size": 0x100,
                        "chunk_ranges": [["0x401000", "0x401100"], ["0x401500", "0x401540"]],
                    }},
                    {{"addr": "0x401050", "name": "inner_gap_fn", "origin": "U", "size": 0x20}},
                    {{"addr": "0x401200", "name": "zero_span_fn", "origin": "U", "size": 0}},
                ],
            }}), flush=True)
        elif op == "exports":
            print(
                json.dumps({{"ok": True, "exports": [{{"name": "outer", "va": "0x401000"}}]}}),
                flush=True,
            )
        elif op == "imports":
            if SUPPORT_SERVE:
                print(json.dumps({{
                    "ok": True,
                    "imports": [{{
                        "addr": "0x403000",
                        "va": "0x403000",
                        "library": "dynsym",
                        "name": "serve_imp",
                    }}],
                }}), flush=True)
            else:
                print(json.dumps({{"ok": False, "error": "unsupported"}}), flush=True)
        elif op == "strings":
            if SUPPORT_SERVE:
                print(json.dumps({{
                    "ok": True,
                    "strings": [{{
                        "va": "0x402000",
                        "value": "serve_str",
                        "encoding": "utf8",
                        "xref_count": 1,
                    }}],
                }}), flush=True)
            else:
                print(json.dumps({{"ok": False, "error": "unsupported"}}), flush=True)
        elif op == "xrefs":
            addr = (cmd.get("addr") or "").lower()
            if addr == "0x402000":
                print(json.dumps({{
                    "ok": True,
                    "data_reads": [
                        {{"insn_addr": "0x401010"}},
                        {{"insn_addr": "0x401010"}},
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
""",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return script


def test_initialize_prefers_serve_imports_strings_without_extra_subprocesses(
    tmp_path: pathlib.Path,
) -> None:
    tool = _write_serve_test_tool(tmp_path, support_serve_imports_strings=True)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00" * 0x2000)

    generic_backend = backend.GenericBackend(
        binary_path=str(sample),
        backend_bin=str(tool),
        disasm_mode="xref_sites",
    )
    try:
        assert not (tmp_path / "cli_calls.log").exists()
        assert [(addr.value, name) for addr, name, _ in generic_backend.get_imports()] == [
            (0x403000, "GLIBC.serve_imp"),
        ]
        assert [string_obj.content for string_obj in generic_backend.strings()] == ["serve_str"]
    finally:
        generic_backend.close()


def test_initialize_falls_back_to_cli_when_serve_omits_imports_or_strings(
    tmp_path: pathlib.Path,
) -> None:
    tool = _write_serve_test_tool(tmp_path, support_serve_imports_strings=False)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00" * 0x2000)

    generic_backend = backend.GenericBackend(
        binary_path=str(sample),
        backend_bin=str(tool),
        disasm_mode="xref_sites",
    )
    try:
        cli_calls = (tmp_path / "cli_calls.log").read_text(encoding="utf-8").splitlines()
        assert sorted(cli_calls) == ["imports", "strings"]
        assert [(addr.value, name) for addr, name, _ in generic_backend.get_imports()] == [
            (0x403000, "GLIBC.cli_imp"),
        ]
        assert [string_obj.content for string_obj in generic_backend.strings()] == ["cli_str"]
    finally:
        generic_backend.close()


def test_indexed_function_intervals_chunks_zero_span_and_xref_dedup(
    tmp_path: pathlib.Path,
) -> None:
    tool = _write_serve_test_tool(tmp_path, support_serve_imports_strings=True)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00" * 0x2000)

    generic_backend = backend.GenericBackend(
        binary_path=str(sample),
        backend_bin=str(tool),
        disasm_mode="xref_sites",
    )
    try:
        assert generic_backend.get_function_at(base.Address(0x401008)).name == "outer"
        assert generic_backend.get_function_at(base.Address(0x401520)).name == "outer"
        assert generic_backend.get_function_at(base.Address(0x401060)).name == "inner_gap_fn"
        assert generic_backend.get_function_at(base.Address(0x401080)).name == "outer"
        assert generic_backend.get_function_at(base.Address(0x401200)).name == "zero_span_fn"
        assert generic_backend.get_function_at(base.Address(0x401900)) is None

        # Duplicate xref records in replies must be collapsed to one edge.
        reads = list(generic_backend.get_xrefs_to(base.Address(0x402000)))
        assert len(reads) == 1
        assert reads[0].source.value == 0x401010

        # instructions() slice updates cleanly after add_user_xref().
        before = [
            int(addr)
            for addr in generic_backend.instructions(
                base.Address(0x401000),
                base.Address(0x401100),
            )
        ]
        assert before == [0x401010, 0x401020]
        generic_backend.add_user_xref(base.Address(0x401030), base.Address(0x401050))
        generic_backend.add_user_xref(base.Address(0x401030), base.Address(0x401200))
        generic_backend.add_user_xref(base.Address(0x401030), base.Address(0x401200))
        after = [
            int(addr)
            for addr in generic_backend.instructions(
                base.Address(0x401000),
                base.Address(0x401100),
            )
        ]
        assert after == [0x401010, 0x401020, 0x401030]

        all_from_30 = list(
            generic_backend.get_xrefs_from(base.Address(0x401030), far_only=False)
        )
        assert [(int(xref.target), xref.type) for xref in all_from_30] == [
            (0x401050, base.XrefType.CALL),
            (0x401200, base.XrefType.CALL),
        ]
        far_from_30 = list(
            generic_backend.get_xrefs_from(base.Address(0x401030), far_only=True)
        )
        assert [(int(xref.target), xref.type) for xref in far_from_30] == [
            (0x401200, base.XrefType.CALL),
        ]

        # Early return when get_xrefs_from has no refs avoids function lookup.
        assert list(
            generic_backend.get_xrefs_from(base.Address(0x401999), far_only=True)
        ) == []
    finally:
        generic_backend.close()


def test_generic_function_chunk_ranges_fallback_for_zero_span() -> None:
    generic_fn = backend.GenericFunction.__new__(backend.GenericFunction)
    generic_fn._start = base.Address(0x1000)
    generic_fn._size = 0
    generic_fn._chunk_ranges = None
    generic_fn._cached_blocks = [
        base.BasicBlock(base.Address(0x1000), base.Address(0x1020)),
    ]
    assert generic_fn.chunk_ranges is None
    assert base.Address(0x1010) in generic_fn
    assert base.Address(0x1030) not in generic_fn


def test_generate_simple_call_paths_dedups_preds_and_matches_allowed_set() -> None:
    xrefer_analyzer = object.__new__(analyzer.XRefer)
    preds = {
        4: [2, 3, 2],  # Duplicate edges must still yield unique paths.
        2: {1, 5},
        3: {1},
        5: {9},  # Dead end not reachable from initial=1.
    }
    paths_full = xrefer_analyzer.generate_simple_call_paths(1, 4, preds)
    paths_pruned = xrefer_analyzer.generate_simple_call_paths(
        1,
        4,
        preds,
        allowed={1, 2, 3, 4},
    )
    assert sorted(paths_full) == [[1, 2, 4], [1, 3, 4]]
    assert sorted(paths_pruned) == [[1, 2, 4], [1, 3, 4]]


def test_xrefs_requests_disable_immediate_scan_fallback(
    tmp_path: pathlib.Path,
) -> None:
    """Verify both bulk and cache-miss xrefs RPCs set fallback=False."""
    tool = tmp_path / "fallback_probe_tool.py"
    xref_log = tmp_path / "xref_requests.jsonl"
    tool.write_text(
        f"""#!/usr/bin/env python3
import json
import sys

if "--serve" in sys.argv[1:]:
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
                "format": "PE",
                "arch_name": "x86-64",
                "bits": 64,
                "image_base": "0x400000",
                "file_size": 4096,
                "sections": [],
            }}), flush=True)
        elif op == "list":
            print(json.dumps({{
                "ok": True,
                "functions": [{{"addr": "0x401000", "name": "entry", "origin": "U", "size": 16}}],
            }}), flush=True)
        elif op == "exports":
            print(json.dumps({{"ok": True, "exports": []}}), flush=True)
        elif op == "imports":
            print(json.dumps({{
                "ok": True,
                "imports": [{{"addr": "0x403000", "slot_addr": "0x403000", "library": "kernel32.dll", "name": "ExitProcess"}}],
            }}), flush=True)
        elif op == "strings":
            print(json.dumps({{
                "ok": True,
                "strings": [{{"va": "0x402000", "value": "hi", "encoding": "utf8", "xref_count": 1}}],
            }}), flush=True)
        elif op == "xrefs":
            with open({str(xref_log)!r}, "a", encoding="utf-8") as log_file:
                log_file.write(json.dumps(cmd) + "\\n")
            if cmd.get("fallback") is not False:
                raise AssertionError(f"Expected fallback=False, got {{cmd!r}}")
            print(json.dumps({{"ok": True, "callers": [], "data_reads": [], "data_writes": [], "addr_taken": []}}), flush=True)
        else:
            print(json.dumps({{"ok": False}}), flush=True)
""",
        encoding="utf-8",
    )
    tool.chmod(tool.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 0x200)

    generic_backend = backend.GenericBackend(
        binary_path=str(sample),
        backend_bin=str(tool),
        disasm_mode="xref_sites",
    )
    try:
        assert list(generic_backend.get_xrefs_to(base.Address(0x403000))) == []
        # Unindexed address triggers a lazy cache-miss _rpc("xrefs") call.
        assert list(generic_backend.get_xrefs_to(base.Address(0x409999))) == []
    finally:
        generic_backend.close()

    recorded = [json.loads(line) for line in xref_log.read_text(encoding="utf-8").splitlines()]
    addrs = {row["addr"].lower() for row in recorded}
    assert {"0x401000", "0x403000", "0x402000", "0x409999"} <= addrs
    assert all(row.get("fallback") is False for row in recorded)
