"""Generic backend implementation for XRefer driven by an external CLI / stdio JSONL tool.

Executable discovery:
    Resolved from ``--backend-bin`` (CLI) or environment variables
    ``XREFER_GENERIC_BIN`` / ``XREFER_BACKEND_BIN``. Optional daemon arguments
    default to ``--serve --analysis-only`` (with automatic fallback to
    ``--serve``) and can be overridden via ``XREFER_GENERIC_ARGS``.

Stdio JSONL protocol (``<bin> --serve [--analysis-only] <binary>``):
    Each newline-delimited JSON request receives one newline-delimited JSON
    response with ``"ok": true`` on success:

    - ``{"cmd": "info"}`` -> ``format``, ``arch``/``arch_name``, ``bits``,
      ``image_base``, ``file_size``, ``sections`` (``name``, ``va``, ``vsize``,
      ``raw_size``, ``file_offset``, ``exec``, ``read``, ``write``)
    - ``{"cmd": "snapshot", "include_blocks": true, "include_insn_xrefs": true}``
      -> ``functions`` + ``insn_xrefs`` (falls back to ``list`` + ``xrefs``)
    - ``{"cmd": "list"}`` -> ``functions`` (``addr``, ``name``, ``origin`` in
      ``{U, L, T}``, ``size``, optional ``name_source``, ``chunk_ranges``,
      ``basic_blocks``/``blocks``)
    - ``{"cmd": "exports"}`` / ``{"cmd": "imports"}`` / ``{"cmd": "strings"}``
    - ``{"cmd": "xrefs", "addr": "0x...", "fallback": false}`` -> ``callers``, ``data_reads``,
      ``data_writes``, ``addr_taken`` (plus optional ``target_addr`` / ``plt_stub``)
    - ``{"cmd": "disasm", "addr": "0x...", "count": N, "json": true, "include_text": false}``
      -> ``disasm`` or ``insns`` (with optional ``parsed_operands``)
    - ``{"cmd": "bytes", "addr": "0x...", "len": N}``, ``comment``, ``rename``, ``quit``
"""

from __future__ import annotations

import atexit
import hashlib
import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import threading
import time
import weakref
from bisect import bisect_left, bisect_right
from collections.abc import Iterator
from typing import Any

from xrefer.backend.base import Address, BackEnd, BackendError, BasicBlock, Function, FunctionType, Instruction, Operand, OperandType, Section, SectionType, String, StringEncType, Xref, XrefType

_DISASM_LINE_RE = re.compile(r"^\s*([0-9A-Fa-f]+):\s+([0-9A-Fa-f]+)\s+([A-Za-z0-9_.]+)(?:\s+(.*))?$")
_HEX_TOKEN_RE = re.compile(r"^(?:0x)?[0-9A-Fa-f]+h?$")
_MEM_BRACKET_RE = re.compile(r"\[.*\]")
_IMM_VALUE_RE = re.compile(r"0x[0-9A-Fa-f]+")
_ACTIVE_BACKENDS: weakref.WeakSet[GenericBackend] = weakref.WeakSet()
_DEFAULT_SERVE_ARGS = ("--serve", "--analysis-only")
_SNAPSHOT_XREF_KIND_MAP: dict[str, XrefType] = {
    "call": XrefType.CALL,
    "tailcall": XrefType.CALL,
    "jump": XrefType.JUMP,
    "jump_indirect": XrefType.JUMP,
    "addr_taken": XrefType.DATA_OFFSET,
    "data_offset": XrefType.DATA_OFFSET,
    "data_write": XrefType.DATA_WRITE,
    "data_read": XrefType.DATA_READ,
}


def _cleanup_all_backends() -> None:
    for backend in list(_ACTIVE_BACKENDS):
        try:
            backend.close()
        except Exception:
            pass


atexit.register(_cleanup_all_backends)


def _parse_hex(val: Any) -> int | None:
    if val is None:
        return None
    if isinstance(val, int):
        return val
    text = str(val).strip()
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        return None


def _parse_nonzero_hex(val: Any) -> int | None:
    parsed = _parse_hex(val)
    return parsed if parsed else None


def _resolve_backend_binary(explicit: str | None = None) -> str | None:
    """Resolve the external analyzer binary from explicit arg or environment."""
    candidates: list[str | None] = [
        explicit,
        os.environ.get("XREFER_GENERIC_BIN"),
        os.environ.get("XREFER_BACKEND_BIN"),
    ]
    for cand in candidates:
        if not cand:
            continue
        expanded = os.path.expanduser(cand)
        resolved = shutil.which(expanded) if os.sep not in expanded else expanded
        if resolved and os.path.isfile(resolved) and os.access(resolved, os.X_OK):
            return os.path.abspath(resolved)
    return None


def _resolve_serve_args(explicit: tuple[str, ...] | None = None) -> tuple[str, ...]:
    if explicit is not None:
        return tuple(explicit)
    env_args = os.environ.get("XREFER_GENERIC_ARGS", "").strip()
    if env_args:
        parsed = tuple(shlex.split(env_args))
        if parsed:
            return parsed
    return _DEFAULT_SERVE_ARGS


def _resolve_xref_mode(explicit: str | None = None) -> str:
    mode = (explicit or os.environ.get("XREFER_GENERIC_XREF_MODE") or "full").strip().lower()
    return mode if mode in ("full", "xref_sites") else "full"


def _infer_image_base_from_file(path: str, fmt: str, fallback_sections: list[dict[str, Any]]) -> int:
    """Fallback image base detection when `info.image_base` is omitted."""
    fmt_u = (fmt or "").upper()
    try:
        if "PE" in fmt_u:
            import pefile

            pe = pefile.PE(path, fast_load=True)
            try:
                return int(pe.OPTIONAL_HEADER.ImageBase)
            finally:
                pe.close()
        if "ELF" in fmt_u:
            from elftools.elf.elffile import ELFFile

            with open(path, "rb") as fh:
                elf = ELFFile(fh)
                load_addrs = [
                    seg["p_vaddr"] for seg in elf.iter_segments() if seg["p_type"] == "PT_LOAD"
                ]
                if load_addrs:
                    return int(min(load_addrs))
        if "MACH" in fmt_u:
            with open(path, "rb") as fh:
                data = fh.read(4096)
            if len(data) >= 32:
                magic = struct.unpack_from("<I", data, 0)[0]
                if magic in (0xFEEDFACF, 0xFEEDFACE):
                    is64 = magic == 0xFEEDFACF
                    off = 32 if is64 else 28
                    ncmds = struct.unpack_from("<I", data, 16)[0]
                    for _ in range(min(ncmds, 64)):
                        if off + 8 > len(data):
                            break
                        cmd, cmdsize = struct.unpack_from("<II", data, off)
                        if cmd == 0x19 and off + 32 <= len(data):  # LC_SEGMENT_64
                            segname = data[off + 8 : off + 24].split(b"\x00", 1)[0]
                            if segname == b"__TEXT":
                                return struct.unpack_from("<Q", data, off + 24)[0]
                        elif cmd == 0x1 and off + 28 <= len(data):  # LC_SEGMENT
                            segname = data[off + 8 : off + 24].split(b"\x00", 1)[0]
                            if segname == b"__TEXT":
                                return struct.unpack_from("<I", data, off + 24)[0]
                        off += max(cmdsize, 8)
    except Exception:
        pass

    vas = [_parse_hex(sec.get("va") or sec.get("start")) for sec in fallback_sections]
    valid_vas = [va for va in vas if va is not None]
    return min(valid_vas) & ~0xFFF if valid_vas else 0


def _split_top_level_operands(op_str: str) -> list[str]:
    if not op_str:
        return []
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in op_str:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            tok = "".join(cur).strip()
            if tok:
                parts.append(tok)
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


_PC_REL_MEM_RE = re.compile(
    r"\[\s*(?:rip|eip)(?:\s*([+-])\s*(0x[0-9a-fA-F]+|[0-9a-fA-F]+h|[0-9]+))?\s*\]",
    re.IGNORECASE,
)
_ABS_MEM_RE = re.compile(
    r"(?<![gf]s:)\[\s*(0x[0-9a-fA-F]+|[0-9a-fA-F]+h)\s*\]",
    re.IGNORECASE,
)
_HEX_BYTES_CHARS = frozenset("0123456789abcdefABCDEF")


def _parse_int_literal(num_str: str) -> int | None:
    clean = num_str.strip()
    if clean.lower().endswith("h"):
        try:
            return int(clean[:-1], 16)
        except ValueError:
            return None
    base = 16 if clean.lower().startswith("0x") else 10
    try:
        return int(clean, base)
    except ValueError:
        return None


def _parse_memory_operand_value(tok: str, insn_va: int | None, insn_size: int | None) -> Address | None:
    pc_match = _PC_REL_MEM_RE.search(tok)
    if pc_match:
        if insn_va is None or insn_size is None:
            return None
        sign = pc_match.group(1)
        num_str = pc_match.group(2)
        if not num_str:
            disp = 0
        else:
            disp_abs = _parse_int_literal(num_str)
            if disp_abs is None:
                return None
            disp = -disp_abs if sign == "-" else disp_abs
        target = insn_va + insn_size + disp
        return Address(target) if target >= 0 else None

    abs_match = _ABS_MEM_RE.search(tok)
    if abs_match:
        addr = _parse_int_literal(abs_match.group(1))
        return Address(addr) if addr is not None and addr >= 0 else None
    return None


def _parse_operand(tok: str, insn_va: int | None = None, insn_size: int | None = None) -> Operand:
    tok = tok.strip()
    if _MEM_BRACKET_RE.search(tok):
        val = _parse_memory_operand_value(tok, insn_va, insn_size)
        return Operand(OperandType.MEMORY, tok, val)
    if _HEX_TOKEN_RE.match(tok):
        clean = tok[:-1] if tok.endswith("h") else tok
        try:
            base = 16 if (tok.startswith("0x") or tok.endswith("h") or any(c in clean for c in "abcdefABCDEF")) else 10
            return Operand(OperandType.IMMEDIATE, tok, Address(int(clean, base)))
        except ValueError:
            pass
    if tok.isdigit() or (tok.startswith("-") and tok[1:].isdigit()):
        imm_val = int(tok, 10)
        return Operand(OperandType.IMMEDIATE, tok, Address(imm_val) if imm_val >= 0 else None)
    if len(tok) <= 6 and tok.isalnum():
        return Operand(OperandType.REGISTER, tok, None)
    return Operand(OperandType.OTHER, tok, None)


def _format_parsed_mem_text(op: dict[str, Any]) -> str:
    """Synthesize display text for a structured memory operand dict."""
    parts: list[str] = []
    base = op.get("base")
    if base:
        parts.append(str(base))
    index = op.get("index")
    if index:
        scale = op.get("scale")
        if scale is not None and int(scale) != 1:
            parts.append(f"{index}*{int(scale)}")
        else:
            parts.append(str(index))

    expr = "+".join(parts)
    offset = _parse_hex(op.get("offset"))
    if offset is not None:
        if expr:
            if offset > 0:
                expr = f"{expr}+0x{offset:x}"
            elif offset < 0:
                expr = f"{expr}-0x{-offset:x}"
        else:
            expr = f"0x{offset:x}" if offset >= 0 else f"-0x{-offset:x}"
    if not expr:
        expr = "0x0"

    segment = op.get("segment")
    return f"{segment}:[{expr}]" if segment else f"[{expr}]"


def _format_parsed_operand_text(op: dict[str, Any], kind: str) -> str:
    """Synthesize fallback display text for a structured parsed_operands item."""
    if kind == "reg":
        return str(op.get("reg") or "")
    if kind == "imm":
        if op.get("hex") is not None:
            return str(op["hex"])
        val = op.get("value")
        if isinstance(val, int):
            return f"0x{val:x}" if val >= 0 else f"-0x{-val:x}"
        return str(val or "")
    if kind == "addr":
        if op.get("target") is not None:
            return str(op["target"])
        if op.get("hex") is not None:
            return str(op["hex"])
        val = op.get("value")
        if isinstance(val, int):
            return f"0x{val:x}" if val >= 0 else f"-0x{-val:x}"
        return str(val or "")
    if kind == "mem":
        return _format_parsed_mem_text(op)
    return str(op.get("text") or op.get("reg") or op.get("hex") or op.get("value") or "")


def _resolve_parsed_mem_value(op: dict[str, Any], insn_va: int | None, insn_size: int | None) -> Address | None:
    """Resolve PC-relative or direct absolute memory target from a structured operand."""
    base = op.get("base")
    base_l = str(base).lower() if base is not None else None
    index = op.get("index")
    segment = op.get("segment")
    offset = _parse_hex(op.get("offset"))
    if offset is None:
        return None
    if base_l in ("rip", "eip", "pc") and index is None and segment is None:
        # Assumes x86/x64 PC-relative displacement semantics (target = next_insn + offset).
        if insn_va is not None and insn_size is not None and insn_size > 0:
            target = insn_va + insn_size + offset
            return Address(target) if target >= 0 else None
        return None
    if base is None and index is None and segment is None and offset > 0:
        return Address(offset)
    return None


def _convert_parsed_operand(op: dict[str, Any], text: str, insn_va: int | None, insn_size: int | None) -> Operand:
    """Convert a structured parsed_operands entry into a unified Operand."""
    kind = str(op.get("kind") or "").lower()
    if kind == "reg":
        return Operand(OperandType.REGISTER, text, None)
    if kind == "imm":
        raw_val = op.get("value") if op.get("value") is not None else op.get("hex")
        val = _parse_hex(raw_val)
        return Operand(OperandType.IMMEDIATE, text, Address(val) if val is not None and val >= 0 else None)
    if kind == "addr":
        raw_tgt = op.get("target") if op.get("target") is not None else (op.get("value") if op.get("value") is not None else op.get("hex"))
        tgt = _parse_hex(raw_tgt)
        return Operand(OperandType.IMMEDIATE, text, Address(tgt) if tgt is not None and tgt >= 0 else None)
    if kind == "mem":
        return Operand(OperandType.MEMORY, text, _resolve_parsed_mem_value(op, insn_va, insn_size))
    return Operand(OperandType.OTHER, text, None)


def _normalize_blocks(raw_blocks: Any) -> list[BasicBlock] | None:
    if not isinstance(raw_blocks, list) or not raw_blocks:
        return None
    parsed: list[BasicBlock] = []
    for entry in raw_blocks:
        if isinstance(entry, (list, tuple)) and len(entry) >= 2:
            b_start = _parse_hex(entry[0])
            b_end = _parse_hex(entry[1])
        elif isinstance(entry, dict):
            b_start = _parse_hex(entry.get("start"))
            b_end = _parse_hex(entry.get("end"))
        else:
            continue
        if b_start is not None and b_end is not None and b_end > b_start:
            parsed.append(BasicBlock(Address(b_start), Address(b_end)))
    return parsed or None


class GenericFunction(Function):
    """Function implementation backed by structured JSON metadata and disassembly."""

    def __init__(self, backend: GenericBackend, raw: dict[str, Any]):
        self._backend = backend
        self._start = Address(_parse_hex(raw.get("addr") or raw.get("va")) or 0)
        self._name = str(raw.get("name") or f"sub_{self._start.value:x}")
        self._display_name = str(raw.get("display_name") or self._name)
        self._origin = str(raw.get("origin") or "?")
        self._name_source = str(raw.get("name_source") or "").lower()
        self._size = int(raw.get("size") or 0)
        self._chunk_ranges = self._parse_chunk_ranges(raw.get("chunk_ranges"))
        raw_blocks = raw.get("basic_blocks") or raw.get("blocks_list")
        if raw_blocks is None and isinstance(raw.get("blocks"), list):
            raw_blocks = raw.get("blocks")
        self._cached_blocks: list[BasicBlock] | None = _normalize_blocks(raw_blocks)

    @staticmethod
    def _parse_chunk_ranges(raw_chunks: Any) -> list[tuple[int, int]] | None:
        if not isinstance(raw_chunks, list) or not raw_chunks:
            return None
        spans: list[tuple[int, int]] = []
        for item in raw_chunks:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                s = _parse_hex(item[0])
                e = _parse_hex(item[1])
            elif isinstance(item, dict):
                s = _parse_hex(item.get("start"))
                e = _parse_hex(item.get("end"))
            else:
                continue
            if s is not None and e is not None and e > s:
                spans.append((s, e))
        return spans or None

    @property
    def start(self) -> Address:
        return self._start

    @property
    def name(self) -> str:
        return self._name

    @name.setter
    def name(self, value: str) -> None:
        self._backend._rename_function(self._start, value)
        self._name = value

    @property
    def type(self) -> FunctionType:
        if self._origin == "T":
            return FunctionType.THUNK
        if self._origin == "L":
            return FunctionType.LIBRARY
        return FunctionType.NORMAL

    @property
    def is_thunk(self) -> bool:
        return self._origin == "T"

    @property
    def has_default_name(self) -> bool:
        if self._name_source in ("auto", "default", "dummy", "generated", "heuristic"):
            return True
        if self._name_source in ("symbol", "user", "pdb", "dwarf", "fid", "import", "export"):
            return False
        if super().has_default_name:
            return True
        return self._name.startswith(("sub_", "func_", "unknown"))

    @property
    def chunk_ranges(self) -> list[tuple[int, int]] | None:
        if self._chunk_ranges is not None:
            return self._chunk_ranges
        if self._size > 0:
            return [(self._start.value, self._start.value + self._size)]
        return None

    @property
    def basic_blocks(self) -> Iterator[BasicBlock]:
        if self._cached_blocks is None:
            self._cached_blocks = self._backend._compute_function_blocks(self)
        return iter(self._cached_blocks)

    def contains(self, address: Address) -> bool:
        val = int(address)
        if self._chunk_ranges is not None:
            return any(s <= val < e for s, e in self._chunk_ranges)
        if self._size > 0 and self._start.value <= val < self._start.value + self._size:
            return True
        if self._cached_blocks is not None:
            return any(bb.contains(address) for bb in self._cached_blocks)
        return False


class GenericSection(Section):
    """Section wrapper over JSON segment/section descriptors."""

    def __init__(self, sec_dict: dict[str, Any]):
        self._name = str(sec_dict.get("name") or "")
        start_val = _parse_hex(sec_dict.get("va") or sec_dict.get("start")) or 0
        vsize = int(sec_dict.get("vsize") or sec_dict.get("size") or 0)
        raw_size = int(sec_dict.get("raw_size") or 0)
        span = max(vsize, raw_size, 1) if (vsize or raw_size) else 0
        self._start = Address(start_val)
        self._end = Address(start_val + span)
        self._vsize = vsize
        self._raw_size = raw_size
        self._file_offset = _parse_hex(sec_dict.get("file_offset"))
        self._exec = bool(sec_dict.get("exec"))
        self._write = bool(sec_dict.get("write"))
        self._read = bool(sec_dict.get("read"))

    @property
    def name(self) -> str:
        return self._name

    @property
    def start(self) -> Address:
        return self._start

    @property
    def end(self) -> Address:
        return self._end

    @property
    def is_readable(self) -> bool:
        return self._read

    @property
    def type(self) -> SectionType:
        if self._exec:
            return SectionType.CODE
        if self._raw_size == 0 and (self._write or self._name == ".bss"):
            return SectionType.BSS
        if self._read or self._write:
            return SectionType.DATA
        return SectionType.UNKNOWN

    @property
    def perm(self) -> str:
        r = "r" if self._read else "-"
        w = "w" if self._write else "-"
        x = "x" if self._exec else "-"
        return f"{r}{w}{x}"


class GenericString(String):
    """String entry backed by external analyzer metadata."""

    def __init__(self, raw: dict[str, Any]):
        self._address = Address(_parse_hex(raw.get("va") or raw.get("addr")) or 0)
        self._content = str(raw.get("value") or "")
        enc = str(raw.get("encoding") or "utf8").lower()
        if "16" in enc:
            self._encoding = StringEncType.UTF16
            self._length = len(self._content) * 2
        elif "32" in enc:
            self._encoding = StringEncType.UTF32
            self._length = len(self._content) * 4
        else:
            self._encoding = StringEncType.UTF8
            self._length = len(self._content.encode("utf-8", errors="replace"))
        self._xref_count = int(raw.get("xref_count") or 0)

    @property
    def address(self) -> Address:
        return self._address

    @property
    def content(self) -> str:
        return self._content

    @property
    def length(self) -> int:
        return self._length

    @property
    def encoding(self) -> StringEncType:
        return self._encoding


class GenericXref(Xref):
    """Cross-reference edge."""

    def __init__(self, source: Address, target: Address, xref_type: XrefType):
        self._source = source
        self._target = target
        self._type = xref_type

    @property
    def source(self) -> Address:
        return self._source

    @property
    def target(self) -> Address:
        return self._target

    @property
    def type(self) -> XrefType:
        return self._type


class GenericBackend(BackEnd):
    """Tool-agnostic XRefer backend communicating over stdio JSONL + optional CLI JSON."""

    def __init__(
        self,
        binary_path: str,
        backend_bin: str | None = None,
        serve_args: tuple[str, ...] | None = None,
        disasm_mode: str | None = None,
    ):
        super().__init__()
        self._path = os.path.abspath(binary_path)
        if not os.path.isfile(self._path):
            raise BackendError(f"Binary not found: {self._path}")
        self._backend_bin = _resolve_backend_binary(backend_bin)
        if not self._backend_bin:
            raise BackendError(
                "Generic backend requires an analyzer executable via --backend-bin "
                "or XREFER_GENERIC_BIN / XREFER_BACKEND_BIN"
            )
        self._serve_args_explicit = serve_args is not None or bool(os.environ.get("XREFER_GENERIC_ARGS", "").strip())
        self._serve_args = _resolve_serve_args(serve_args)
        self._disasm_mode = _resolve_xref_mode(disasm_mode)
        self._reset_state()
        self._initialize()
        _ACTIVE_BACKENDS.add(self)

    def _reset_state(self) -> None:
        self._lock = threading.RLock()
        self._proc: subprocess.Popen[str] | None = None
        self.timings: dict[str, float] = {}

        self._info: dict[str, Any] = {}
        self._sections: list[GenericSection] = []
        self._raw_imports: list[dict[str, Any]] = []
        self._raw_strings: list[dict[str, Any]] = []
        self._exports: list[tuple[str, Address]] = []
        self._functions: dict[int, GenericFunction] = {}
        self._func_addrs: list[int] = []
        self._func_intervals: list[tuple[int, int, GenericFunction]] = []
        self._func_interval_starts: list[int] = []
        self._func_interval_max_ends: list[int] = []
        self._zero_span_funcs: list[GenericFunction] = []
        self._func_at_cache: dict[int, GenericFunction | None] = {}
        self._name_to_addr: dict[str, int] = {}
        self._addr_to_name: dict[int, str] = {}
        self._image_base: int = 0
        self._file_bytes: bytes | None = None

        self._xrefs_loaded = False
        self._xrefs_to: dict[int, list[GenericXref]] = {}
        self._xrefs_from: dict[int, list[GenericXref]] = {}
        self._edge_seen: set[tuple[int, int, XrefType]] = set()
        self._xrefs_from_sorted: list[int] | None = None
        self._xrefs_from_sorted_len: int = -1
        self._iat_slot_addrs: set[int] = set()

        self._disasm_loaded_funcs: set[int] = set()
        self._all_disasm_loaded = False
        self._insns_by_addr: dict[int, Instruction] = {}
        self._func_insn_addrs: dict[int, list[int]] = {}
        self._all_insn_addrs_sorted: list[int] = []

    def _start_serve(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            return
        cmd = [self._backend_bin, *self._serve_args, self._path]
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1024 * 1024,
        )

    def _rpc_batch(self, cmds: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not cmds:
            return []
        with self._lock:
            self._start_serve()
            assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
            proc = self._proc

            def _writer() -> None:
                chunk: list[str] = []
                try:
                    for c in cmds:
                        chunk.append(json.dumps(c) + "\n")
                        if len(chunk) >= 512:
                            proc.stdin.write("".join(chunk))
                            proc.stdin.flush()
                            chunk.clear()
                    if chunk:
                        proc.stdin.write("".join(chunk))
                        proc.stdin.flush()
                except (OSError, ValueError):
                    # Child exited or stdin closed before draining (e.g., unsupported flag fallback).
                    pass

            wt = threading.Thread(target=_writer, daemon=True)
            wt.start()
            replies: list[dict[str, Any]] = []
            for _ in range(len(cmds)):
                line = proc.stdout.readline()
                if not line:
                    raise BackendError("Generic backend JSONL session terminated unexpectedly")
                replies.append(json.loads(line))
            wt.join()
            return replies

    def _rpc(self, cmd: dict[str, Any]) -> dict[str, Any]:
        return self._rpc_batch([cmd])[0]

    def _spawn_json_subcommand(self, subcommand: str) -> subprocess.Popen[str]:
        return subprocess.Popen(
            [self._backend_bin, subcommand, self._path, "--json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    @staticmethod
    def _collect_json_list(proc: subprocess.Popen[str], list_key: str) -> list[dict[str, Any]] | None:
        out, _ = proc.communicate()
        if proc.returncode != 0 or not out.strip():
            return None
        try:
            parsed = json.loads(out)
        except json.JSONDecodeError:
            return None
        if isinstance(parsed, list):
            return parsed
        if isinstance(parsed, dict) and isinstance(parsed.get(list_key), list):
            return parsed[list_key]
        return None

    def _initialize(self) -> None:
        t0 = time.perf_counter()
        # Request snapshot/exports/imports/strings inside the single --serve
        # startup batch so we do not spawn extra subprocesses or query xrefs
        # per target when the analyzer supports snapshot. Automatically fall
        # back from --analysis-only to --serve and from snapshot to list+xrefs
        # for older tools.
        startup_cmds = [
            {"cmd": "info"},
            {"cmd": "snapshot", "include_blocks": True, "include_insn_xrefs": True},
            {"cmd": "exports"},
            {"cmd": "imports"},
            {"cmd": "strings", "min_len": 1},
        ]
        try:
            replies = self._rpc_batch(startup_cmds)
        except BackendError:
            if not self._serve_args_explicit and "--analysis-only" in self._serve_args:
                self.close()
                self._serve_args = ("--serve",)
                replies = self._rpc_batch(startup_cmds)
            else:
                raise

        self._info = replies[0]
        snap_resp = replies[1]
        raw_exports = replies[2].get("exports", [])
        imports_reply = replies[3]
        strings_reply = replies[4]

        snapshot_ok = bool(snap_resp.get("ok")) and isinstance(snap_resp.get("functions"), list)
        if snapshot_ok:
            raw_funcs = snap_resp["functions"]
        else:
            list_resp = self._rpc({"cmd": "list"})
            raw_funcs = list_resp.get("functions", [])
        t_serve = time.perf_counter() - t0

        fallback_procs: list[tuple[str, subprocess.Popen[str]]] = []

        if imports_reply.get("ok") and isinstance(imports_reply.get("imports"), list):
            self._raw_imports = imports_reply["imports"]
        else:
            fallback_procs.append(("imports", self._spawn_json_subcommand("imports")))

        if strings_reply.get("ok") and isinstance(strings_reply.get("strings"), list):
            self._raw_strings = strings_reply["strings"]
        else:
            fallback_procs.append(("strings", self._spawn_json_subcommand("strings")))

        for kind, proc in fallback_procs:
            cli_list = self._collect_json_list(proc, kind)
            if cli_list is not None:
                if kind == "imports":
                    self._raw_imports = cli_list
                elif kind == "strings":
                    self._raw_strings = cli_list

        raw_sections = self._info.get("sections", [])
        self._sections = [GenericSection(s) for s in raw_sections]
        explicit_base = _parse_hex(self._info.get("image_base"))
        self._image_base = (
            explicit_base
            if explicit_base is not None
            else _infer_image_base_from_file(self._path, str(self._info.get("format") or ""), raw_sections)
        )

        for exp in raw_exports:
            name = str(exp.get("name") or "")
            va = _parse_hex(exp.get("va") or exp.get("addr"))
            if name and va is not None:
                self._exports.append((name, Address(va)))
                self._addr_to_name.setdefault(va, name)
                self._name_to_addr.setdefault(name, va)

        for rf in raw_funcs:
            fn = GenericFunction(self, rf)
            va = fn.start.value
            self._functions[va] = fn
            self._addr_to_name[va] = fn.name
            self._name_to_addr.setdefault(fn.name, va)
            if fn._display_name and fn._display_name != fn.name:
                self._name_to_addr.setdefault(fn._display_name, va)

        self._func_addrs = sorted(self._functions.keys())
        self._rebuild_func_intervals()

        for imp in self._raw_imports:
            name = str(imp.get("name") or "")
            slot_va = _parse_nonzero_hex(imp.get("slot_addr") or imp.get("slot_va"))
            if slot_va is not None:
                self._iat_slot_addrs.add(slot_va)
                if name:
                    self._addr_to_name.setdefault(slot_va, name)
                    self._name_to_addr.setdefault(name, slot_va)
            elif name:
                imp_va = _parse_nonzero_hex(imp.get("addr") or imp.get("va"))
                if imp_va is not None:
                    self._addr_to_name.setdefault(imp_va, name)
                    self._name_to_addr.setdefault(name, imp_va)

        if snapshot_ok and isinstance(snap_resp.get("insn_xrefs"), list):
            t_xr0 = time.perf_counter()
            self._ingest_snapshot_xrefs(snap_resp["insn_xrefs"])
            self._prepopulate_empty_xrefs()
            self._xrefs_loaded = True
            self.timings["snapshot_xrefs_s"] = time.perf_counter() - t_xr0
            self.timings["bulk_xref_queries"] = 0.0
            self.timings["bulk_xrefs_s"] = 0.0

        t_init = time.perf_counter() - t0
        self.timings["serve_startup_s"] = t_serve
        self.timings["total_init_s"] = t_init

    def _prepopulate_empty_xrefs(self) -> None:
        """Seed empty xref lists for known entities to avoid per-item fallback RPCs."""
        for va in self._func_addrs:
            self._xrefs_to.setdefault(va, [])
        for imp in self._raw_imports:
            slot_va = _parse_nonzero_hex(imp.get("slot_addr") or imp.get("slot_va"))
            addr_va = _parse_nonzero_hex(imp.get("addr") or imp.get("va"))
            if slot_va is not None:
                self._xrefs_to.setdefault(slot_va, [])
            if addr_va is not None:
                self._xrefs_to.setdefault(addr_va, [])
        for st in self._raw_strings:
            st_va = _parse_hex(st.get("va") or st.get("addr"))
            if st_va is not None:
                self._xrefs_to.setdefault(st_va, [])

    def _ingest_snapshot_xrefs(self, raw_xrefs: list[dict[str, Any]]) -> None:
        """Ingest bulk instruction cross-reference edges from a snapshot response."""
        edge_seen = self._edge_seen
        for entry in raw_xrefs:
            if not isinstance(entry, dict):
                continue
            from_va = _parse_hex(entry.get("from_insn") or entry.get("insn_addr") or entry.get("va"))
            to_va = _parse_hex(entry.get("to") or entry.get("target_addr") or entry.get("target"))
            if from_va is None or to_va is None or from_va < 0 or to_va < 0:
                continue
            kind = str(entry.get("kind") or "data_read").lower()
            xtype = _SNAPSHOT_XREF_KIND_MAP.get(kind, XrefType.DATA_READ)
            edge_key = (from_va, to_va, xtype)
            if edge_key in edge_seen:
                continue
            edge_seen.add(edge_key)
            xref = GenericXref(Address(from_va), Address(to_va), xtype)
            self._xrefs_to.setdefault(to_va, []).append(xref)
            self._xrefs_from.setdefault(from_va, []).append(xref)
        self._xrefs_from_sorted_len = -1

    def _ensure_xrefs_loaded(self) -> None:
        if self._xrefs_loaded:
            return
        t0 = time.perf_counter()
        targets: list[str] = []
        seen: set[str] = set()

        def _add(va_hex: str | None) -> None:
            if va_hex and va_hex not in seen:
                seen.add(va_hex)
                targets.append(va_hex)

        for va in self._func_addrs:
            _add(f"0x{va:x}")
        for imp in self._raw_imports:
            slot_va = _parse_nonzero_hex(imp.get("slot_addr") or imp.get("slot_va"))
            addr_va = _parse_nonzero_hex(imp.get("addr") or imp.get("va"))
            if slot_va is not None:
                _add(f"0x{slot_va:x}")
            if addr_va is not None and addr_va != slot_va:
                _add(f"0x{addr_va:x}")
        for st in self._raw_strings:
            xref_cnt = st.get("xref_count")
            if xref_cnt is None or int(xref_cnt) > 0:
                _add(st.get("va") or st.get("addr"))

        cmds = [{"cmd": "xrefs", "addr": t, "fallback": False} for t in targets]
        replies = self._rpc_batch(cmds)
        for t_hex, resp in zip(targets, replies, strict=False):
            if resp.get("ok"):
                self._ingest_xref_reply(int(t_hex, 16), resp)

        # Pre-populate empty lists so later get_xrefs_to() calls on zero-xref
        # strings do not trigger thousands of round-trips.
        for t_hex in targets:
            self._xrefs_to.setdefault(int(t_hex, 16), [])
        for st in self._raw_strings:
            st_va = _parse_hex(st.get("va") or st.get("addr"))
            if st_va is not None:
                self._xrefs_to.setdefault(st_va, [])

        self._xrefs_loaded = True
        self.timings["bulk_xrefs_s"] = time.perf_counter() - t0
        self.timings["bulk_xref_queries"] = float(len(targets))

    def _ingest_xref_reply(self, target_va: int, resp: dict[str, Any]) -> None:
        target_addr = Address(target_va)
        edge_seen = self._edge_seen

        def _record(src_va: int, xtype: XrefType, dst_addr: Address = target_addr) -> None:
            dst_val = dst_addr.value
            edge_key = (src_va, dst_val, xtype)
            if edge_key in edge_seen:
                return
            edge_seen.add(edge_key)
            xref = GenericXref(Address(src_va), dst_addr, xtype)
            self._xrefs_to.setdefault(dst_val, []).append(xref)
            self._xrefs_from.setdefault(src_va, []).append(xref)

        data_reads = resp.get("data_reads") or []
        for key, xtype in (
            ("data_reads", XrefType.DATA_READ),
            ("data_writes", XrefType.DATA_WRITE),
            ("addr_taken", XrefType.DATA_OFFSET),
        ):
            for entry in resp.get(key) or ():
                insn_va = _parse_hex(entry.get("insn_addr") or entry.get("va"))
                if insn_va is None:
                    continue
                if "target_addr" in entry:
                    tgt = _parse_hex(entry.get("target_addr"))
                    if tgt is not None:
                        _record(insn_va, xtype, Address(tgt))
                else:
                    _record(insn_va, xtype)

        # Skip callers duplicated on GOT/IAT slots when an associated thunk +
        # data_reads edge already connects the thunk to the slot.
        is_thunked_slot = (target_va in self._iat_slot_addrs) and bool(resp.get("plt_stub")) and bool(data_reads)
        if not is_thunked_slot:
            for c in resp.get("callers") or ():
                site_va = _parse_hex(c.get("call_site") or c.get("va") or c.get("caller_addr"))
                if site_va is not None:
                    _record(site_va, XrefType.CALL)

    @staticmethod
    def _insn_byte_size_from_hex(hex_str: Any) -> int | None:
        if not isinstance(hex_str, str) or not hex_str:
            return None
        clean = "".join(hex_str.split())
        if len(clean) >= 2 and len(clean) % 2 == 0 and all(c in _HEX_BYTES_CHARS for c in clean):
            return len(clean) // 2
        return None

    @staticmethod
    def _parse_disasm_insns(resp: dict[str, Any]) -> list[Instruction]:
        parsed: list[Instruction] = []
        structured = resp.get("insns")
        if isinstance(structured, list):
            for idx, row in enumerate(structured):
                va = _parse_hex(row.get("va") or row.get("addr"))
                if va is None:
                    continue
                row_size = row.get("size")
                insn_size: int | None = row_size if isinstance(row_size, int) and row_size > 0 else None
                if insn_size is None:
                    insn_size = GenericBackend._insn_byte_size_from_hex(row.get("bytes"))
                if insn_size is None and idx + 1 < len(structured):
                    next_va = _parse_hex(structured[idx + 1].get("va") or structured[idx + 1].get("addr"))
                    if next_va is not None and 0 < next_va - va <= 15:
                        insn_size = next_va - va
                mnem = str(row.get("mnemonic") or "")
                op_raw = str(row.get("operands") or "")
                raw_parsed_ops = row.get("parsed_operands")
                if isinstance(raw_parsed_ops, list) and len(raw_parsed_ops) > 0:
                    split_texts = _split_top_level_operands(op_raw)
                    use_split = len(split_texts) == len(raw_parsed_ops)
                    conv_ops: list[Operand] = []
                    for op_idx, op_entry in enumerate(raw_parsed_ops):
                        if not isinstance(op_entry, dict):
                            if use_split:
                                conv_ops.append(_parse_operand(split_texts[op_idx], insn_va=va, insn_size=insn_size))
                            continue
                        kind = str(op_entry.get("kind") or "").lower()
                        op_text = split_texts[op_idx] if use_split else _format_parsed_operand_text(op_entry, kind)
                        conv_ops.append(_convert_parsed_operand(op_entry, op_text, insn_va=va, insn_size=insn_size))
                    ops = tuple(conv_ops)
                else:
                    ops = tuple(_parse_operand(tok, insn_va=va, insn_size=insn_size) for tok in _split_top_level_operands(op_raw))
                inst_text = (
                    f"{mnem} {op_raw}".strip()
                    if op_raw
                    else (f"{mnem} {', '.join(op.text for op in ops)}".strip() if ops else mnem)
                )
                parsed.append(Instruction(Address(va), mnem, ops, inst_text))
            return parsed

        text_rows: list[tuple[int, int | None, str, str]] = []
        for line in str(resp.get("disasm") or "").splitlines():
            match = _DISASM_LINE_RE.match(line)
            if not match:
                continue
            va = int(match.group(1), 16)
            insn_size = GenericBackend._insn_byte_size_from_hex(match.group(2))
            mnem = match.group(3)
            op_raw = (match.group(4) or "").split(";", 1)[0].strip()
            text_rows.append((va, insn_size, mnem, op_raw))

        for idx, (va, insn_size, mnem, op_raw) in enumerate(text_rows):
            if insn_size is None and idx + 1 < len(text_rows):
                delta = text_rows[idx + 1][0] - va
                if 0 < delta <= 15:
                    insn_size = delta
            ops = tuple(_parse_operand(tok, insn_va=va, insn_size=insn_size) for tok in _split_top_level_operands(op_raw))
            parsed.append(Instruction(Address(va), mnem, ops, f"{mnem} {op_raw}".strip()))
        return parsed

    def _parse_disasm_reply(self, func_va: int, resp: dict[str, Any]) -> list[int]:
        insns: list[int] = []
        fn = self._functions.get(func_va)
        end_bound = (func_va + fn._size) if (fn and fn._size > 0) else None
        for inst in self._parse_disasm_insns(resp):
            va = inst.address.value
            if end_bound is not None and not (func_va <= va < end_bound):
                continue
            self._insns_by_addr[va] = inst
            insns.append(va)

        insns.sort()
        self._func_insn_addrs[func_va] = insns
        self._disasm_loaded_funcs.add(func_va)
        return insns

    def _ensure_all_disasm(self) -> None:
        if self._all_disasm_loaded:
            return
        t0 = time.perf_counter()
        pending = [va for va in self._func_addrs if va not in self._disasm_loaded_funcs]
        if pending:
            cmds = [
                {
                    "cmd": "disasm",
                    "addr": f"0x{va:x}",
                    "count": max(64, min(65536, self._functions[va]._size or 256)),
                    "json": True,
                    "include_text": False,
                }
                for va in pending
            ]
            replies = self._rpc_batch(cmds)
            for va, resp in zip(pending, replies, strict=False):
                if resp.get("ok"):
                    self._parse_disasm_reply(va, resp)
        self._all_insn_addrs_sorted = sorted(self._insns_by_addr.keys())
        self._all_disasm_loaded = True
        self.timings["bulk_disasm_s"] = time.perf_counter() - t0

    def _ensure_func_disasm(self, func_va: int) -> list[int]:
        if func_va in self._disasm_loaded_funcs:
            return self._func_insn_addrs.get(func_va, [])
        fn = self._functions.get(func_va)
        cnt = max(64, min(65536, fn._size if fn and fn._size > 0 else 512))
        resp = self._rpc({"cmd": "disasm", "addr": f"0x{func_va:x}", "count": cnt, "json": True, "include_text": False})
        if resp.get("ok"):
            return self._parse_disasm_reply(func_va, resp)
        self._disasm_loaded_funcs.add(func_va)
        self._func_insn_addrs[func_va] = []
        return []

    def _compute_function_blocks(self, func: GenericFunction) -> list[BasicBlock]:
        """Reconstruct CFG basic blocks from branch targets when not provided inline."""
        insns = self._ensure_func_disasm(func.start.value)
        if not insns:
            if func._size > 0:
                return [BasicBlock(func.start, Address(func.start.value + func._size))]
            return []

        func_end = func.start.value + max(1, func._size)
        insn_set = set(insns)
        leaders: set[int] = {insns[0]}

        for idx, va in enumerate(insns):
            inst = self._insns_by_addr[va]
            mnem = inst.mnemonic.lower()
            is_cond_jcc = mnem.startswith(("j", "b.", "cb", "tb", "bneq", "beq", "bne")) and mnem not in (
                "jmp",
                "b",
                "br",
                "jr",
            )
            is_uncond_jmp = mnem in ("jmp", "b", "br", "jr")
            is_ret = mnem.startswith("ret") or mnem in ("retn", "retq", "bx")

            if is_cond_jcc or is_uncond_jmp:
                for op in inst.operands:
                    if op.value is not None and func.start.value <= op.value.value < func_end and op.value.value in insn_set:
                        leaders.add(op.value.value)
                if idx + 1 < len(insns):
                    leaders.add(insns[idx + 1])
            elif is_ret and idx + 1 < len(insns):
                leaders.add(insns[idx + 1])

        sorted_leaders = sorted(leaders)
        blocks: list[BasicBlock] = []
        for i, b_start in enumerate(sorted_leaders):
            b_end = sorted_leaders[i + 1] if i + 1 < len(sorted_leaders) else func_end
            if b_end > b_start:
                blocks.append(BasicBlock(Address(b_start), Address(b_end)))
        return blocks

    def _rename_function(self, addr: Address, new_name: str) -> None:
        resp = self._rpc({"cmd": "rename", "addr": f"0x{addr.value:x}", "name": new_name})
        if resp.get("ok"):
            self._addr_to_name[addr.value] = new_name
            self._name_to_addr[new_name] = addr.value

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        if proc.poll() is None:
            try:
                if proc.stdin:
                    proc.stdin.write('{"cmd":"quit"}\n')
                    proc.stdin.flush()
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
                proc.wait()
        for stream in (proc.stdin, proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def __getstate__(self) -> dict[str, Any]:
        # Strip live subprocess and threading state before .xrefer pickling.
        return {
            "_path": self._path,
            "_backend_bin": self._backend_bin,
            "_serve_args": self._serve_args,
            "_serve_args_explicit": self._serve_args_explicit,
            "_disasm_mode": self._disasm_mode,
        }

    def __setstate__(self, state: dict[str, Any]) -> None:
        self.__dict__.update(state)
        self._serve_args_explicit = bool(getattr(self, "_serve_args_explicit", False))
        self._reset_state()

    @property
    def name(self) -> str:
        return "generic"

    @property
    def image_base(self) -> Address:
        return Address(self._image_base)

    @property
    def size(self) -> int:
        explicit_sz = self._info.get("file_size")
        if isinstance(explicit_sz, int) and explicit_sz > 0:
            return explicit_sz
        return os.path.getsize(self._path)

    def _binary_hash_impl(self) -> str:
        h = hashlib.sha256()
        with open(self._path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def filetype(self) -> str:
        fmt = str(self._info.get("format") or "")
        arch = str(self._info.get("arch_name") or self._info.get("arch") or "")
        bits = self._info.get("bits")
        if fmt == "PE":
            return f"Portable executable for {arch} ({'PE+' if bits == 64 else 'PE'})"
        if fmt == "ELF":
            return f"ELF{bits or ''} ({arch})"
        return f"{fmt} ({arch})" if arch else fmt

    def functions(self) -> Iterator[Function]:
        return (self._functions[va] for va in self._func_addrs)

    def _rebuild_func_intervals(self) -> None:
        """Builds a sorted interval index with prefix max-ends for O(log N) lookup."""
        intervals: list[tuple[int, int, GenericFunction]] = []
        zero_span: list[GenericFunction] = []
        for va in self._func_addrs:
            fn = self._functions[va]
            ranges = fn.chunk_ranges
            if ranges:
                for start, end in ranges:
                    if end > start:
                        intervals.append((start, end, fn))
            else:
                zero_span.append(fn)
        intervals.sort(key=lambda interval: (interval[0], interval[1]))
        starts: list[int] = []
        max_ends: list[int] = []
        current_max_end = 0
        for start, end, _ in intervals:
            starts.append(start)
            if end > current_max_end:
                current_max_end = end
            max_ends.append(current_max_end)
        self._func_intervals = intervals
        self._func_interval_starts = starts
        self._func_interval_max_ends = max_ends
        self._zero_span_funcs = zero_span
        self._func_at_cache.clear()

    def get_function_at(self, address: Address) -> Function | None:
        va = int(address)
        fn = self._functions.get(va)
        if fn is not None:
            return fn
        if va in self._func_at_cache:
            return self._func_at_cache[va]
        index = bisect_right(self._func_interval_starts, va) - 1
        while index >= 0 and self._func_interval_max_ends[index] > va:
            start, end, candidate = self._func_intervals[index]
            if start <= va < end:
                self._func_at_cache[va] = candidate
                return candidate
            index -= 1
        for candidate in self._zero_span_funcs:
            if candidate.contains(address):
                self._func_at_cache[va] = candidate
                return candidate
        self._func_at_cache[va] = None
        return None

    def strings(self, min_length: int = String.MIN_LENGTH) -> Iterator[String]:
        for raw in self._raw_strings:
            val = raw.get("value")
            if isinstance(val, str) and len(val) >= min_length:
                yield GenericString(raw)

    def get_name_at(self, address: Address) -> str:
        return self._addr_to_name.get(int(address), "")

    def get_address_for_name(self, name: str) -> Address | None:
        va = self._name_to_addr.get(name)
        return Address(va) if va is not None else None

    def get_xrefs_to(self, address: Address) -> Iterator[Xref]:
        self._ensure_xrefs_loaded()
        va = int(address)
        if va not in self._xrefs_to:
            resp = self._rpc({"cmd": "xrefs", "addr": f"0x{va:x}", "fallback": False})
            if resp.get("ok"):
                self._ingest_xref_reply(va, resp)
            self._xrefs_to.setdefault(va, [])
        return iter(self._xrefs_to.get(va, ()))

    def get_xrefs_from(self, address: Address, far_only: bool = False) -> Iterator[Xref]:
        self._ensure_xrefs_loaded()
        refs = self._xrefs_from.get(int(address), ())
        if not far_only or not refs:
            return iter(refs)
        fn = self.get_function_at(address)
        if fn is None:
            return iter(refs)
        return (r for r in refs if not fn.contains(r.target))

    def read_bytes(self, address: Address, size: int) -> bytes | None:
        if size <= 0:
            return b""
        va = int(address)
        if self._info.get("was_unpacked"):
            out = bytearray()
            rem = size
            cur = va
            while rem > 0:
                chunk_len = min(rem, 4096)
                resp = self._rpc({"cmd": "bytes", "addr": f"0x{cur:x}", "len": chunk_len})
                hx = resp.get("bytes")
                if not resp.get("ok") or not hx:
                    break
                out.extend(bytes.fromhex(hx))
                got = len(hx) // 2
                if got < chunk_len:
                    break
                cur += got
                rem -= got
            return bytes(out) if out else None

        if self._file_bytes is None:
            with open(self._path, "rb") as fh:
                self._file_bytes = fh.read()

        for sec in self._sections:
            if sec.start.value <= va < sec.end.value:
                rel = va - sec.start.value
                avail = sec.end.value - va
                take = min(size, avail)
                if sec._file_offset is None or sec._raw_size <= rel:
                    return b"\x00" * take
                f_start = sec._file_offset + rel
                backed = min(take, max(0, sec._raw_size - rel), max(0, len(self._file_bytes) - f_start))
                chunk = self._file_bytes[f_start : f_start + backed]
                if len(chunk) < take:
                    chunk += b"\x00" * (take - len(chunk))
                return chunk
        return None

    def _sorted_xref_sources(self) -> list[int]:
        """Returns lazily cached sorted source addresses in ``_xrefs_from``."""
        sorted_addrs = self._xrefs_from_sorted
        if sorted_addrs is None or self._xrefs_from_sorted_len != len(self._xrefs_from):
            sorted_addrs = sorted(self._xrefs_from)
            self._xrefs_from_sorted = sorted_addrs
            self._xrefs_from_sorted_len = len(self._xrefs_from)
        return sorted_addrs

    def instructions(self, start: Address, end: Address) -> Iterator[Address]:
        start_addr = int(start)
        end_addr = int(end)
        if self._disasm_mode == "xref_sites":
            self._ensure_xrefs_loaded()
            sorted_addrs = self._sorted_xref_sources()
            low = bisect_left(sorted_addrs, start_addr)
            high = bisect_left(sorted_addrs, end_addr, low)
            return (Address(addr) for addr in sorted_addrs[low:high])
        fn = self.get_function_at(start)
        if fn is not None and len(self._disasm_loaded_funcs) == 0 and start_addr == fn.start.value:
            self._ensure_all_disasm()
        elif fn is not None:
            self._ensure_func_disasm(fn.start.value)
        if fn is not None and fn.start.value in self._func_insn_addrs:
            return (
                Address(addr)
                for addr in self._func_insn_addrs[fn.start.value]
                if start_addr <= addr < end_addr
            )
        if self._all_disasm_loaded:
            lo = bisect_right(self._all_insn_addrs_sorted, start_addr - 1)
            out: list[Address] = []
            while lo < len(self._all_insn_addrs_sorted) and self._all_insn_addrs_sorted[lo] < end_addr:
                out.append(Address(self._all_insn_addrs_sorted[lo]))
                lo += 1
            return iter(out)

        if end_addr <= start_addr:
            return iter(())
        cnt = max(16, min(4096, end_addr - start_addr))
        resp = self._rpc({"cmd": "disasm", "addr": f"0x{start_addr:x}", "count": cnt, "json": True, "include_text": False})
        if not resp.get("ok"):
            return iter(())
        out_addrs: list[Address] = []
        for inst in self._parse_disasm_insns(resp):
            va = inst.address.value
            if start_addr <= va < end_addr:
                self._insns_by_addr[va] = inst
                out_addrs.append(inst.address)
        return iter(out_addrs)

    def _get_sections_impl(self) -> Iterator[Section]:
        return iter(self._sections)

    def get_section_by_name(self, name: str) -> Section | None:
        for sec in self._sections:
            if sec.name == name:
                return sec
        return None

    def _get_raw_imports(self) -> Iterator[tuple[Address, str, str]]:
        for imp in self._raw_imports:
            name = str(imp.get("name") or "")
            if not name:
                continue
            slot_va = _parse_nonzero_hex(imp.get("slot_addr") or imp.get("slot_va"))
            imp_va = _parse_nonzero_hex(imp.get("addr") or imp.get("va"))
            target_va = slot_va if slot_va is not None else imp_va
            if target_va is None:
                continue
            lib = str(imp.get("library") or imp.get("module") or "")
            if lib.lower() in ("dynsym", "got", "plt", "external", ""):
                lib = "GLIBC" if str(self._info.get("format") or "") == "ELF" else "unknown"
            yield (Address(target_va), name, lib)

    def get_exports(self) -> Iterator[tuple[str, Address]]:
        return iter(self._exports)

    def _add_user_xref_impl(self, source: Address, target: Address) -> None:
        self._ensure_xrefs_loaded()
        src_va = int(source)
        tgt_va = int(target)
        edge_key = (src_va, tgt_va, XrefType.CALL)
        if edge_key in self._edge_seen:
            return
        self._edge_seen.add(edge_key)
        xref = GenericXref(source, target, XrefType.CALL)
        self._xrefs_to.setdefault(tgt_va, []).append(xref)
        self._xrefs_from.setdefault(src_va, []).append(xref)
        self._xrefs_from_sorted_len = -1

    def _set_comment_impl(self, address: Address, comment: str) -> None:
        self._rpc({"cmd": "comment", "addr": f"0x{int(address):x}", "comment": comment})

    def _set_function_comment_impl(self, address: Address, comment: str) -> None:
        self._rpc({"cmd": "comment", "addr": f"0x{int(address):x}", "comment": comment})

    def _path_impl(self) -> str:
        return self._path

    def _get_disassembly_impl(self, address: Address) -> Instruction:
        va = int(address)
        if va in self._insns_by_addr:
            return self._insns_by_addr[va]
        fn = self.get_function_at(address)
        if fn is not None:
            self._ensure_func_disasm(fn.start.value)
            if va in self._insns_by_addr:
                return self._insns_by_addr[va]
        resp = self._rpc({"cmd": "disasm", "addr": f"0x{va:x}", "count": 4, "json": True, "include_text": False})
        if resp.get("ok"):
            for inst in self._parse_disasm_insns(resp):
                if inst.address.value == va:
                    self._insns_by_addr[va] = inst
                    return inst
        return Instruction(Address(va), "", (), "")

    def _resolve_file_offset_impl(self, file_offset: int) -> Address | None:
        for sec in self._sections:
            if sec._file_offset is None:
                continue
            span = min(sec._raw_size, sec._vsize) if sec._vsize else sec._raw_size
            if span > 0 and sec._file_offset <= file_offset < sec._file_offset + span:
                return Address(sec.start.value + (file_offset - sec._file_offset))
        return None
