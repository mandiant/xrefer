# Copyright 2025 Google LLC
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

"""Regression tests for Windows PE64 / x64 Rust parity in GenericBackend and LangRust."""

from dataclasses import dataclass

from xrefer.backend.base import Address, BasicBlock, Instruction, Operand, OperandType, SectionType, XrefType
from xrefer.backend.generic.backend import GenericBackend, _parse_operand
from xrefer.lang.lang_rust import LangRust, RustStringParser


def test_generic_operand_pc_relative_and_stack_semantics():
    """PC-relative [rip/eip+/-disp] resolves against VA+size; [rsp+off] yields None; [0x...] preserved."""
    disasm_text = "\n".join(
        [
            "00401103: 488d3df60e0000 lea rdi, [rip+0xef6]",
            "180001000: 488d0df90f0000 lea rcx, qword ptr [rip+0xff9] ; rodata",
            "180002100: 488d0500ffffff lea rax, qword ptr [rip-0x100]",
            "1767981f1: ff1549f75000 call qword ptr [rip+0x50f749] ; -> CreateThread",
            "0040110c: 8b050e2f0000 mov eax, [0x404020]",
            "180001010: 488b442428 mov rax, qword ptr [rsp+0x28]",
            "00401000: 8b45f4 mov eax, dword ptr [ebp-0xc]",
            "180001020: 65488b042560000000 mov rax, qword ptr gs:[0x60]",
            "00401050: 8d0510000000 lea eax, [eip+0x10]",
        ]
    )
    insns = GenericBackend._parse_disasm_insns({"disasm": disasm_text})
    assert len(insns) == 9

    # 0x401103 + 7 + 0xef6 = 0x402000
    assert insns[0].operands[1].type == OperandType.MEMORY
    assert insns[0].operands[1].value == Address(0x402000)

    # 0x180001000 + 7 + 0xff9 = 0x180002000
    assert insns[1].operands[1].value == Address(0x180002000)

    # 0x180002100 + 7 - 0x100 = 0x180002007
    assert insns[2].operands[1].value == Address(0x180002007)

    # 0x1767981f1 + 6 + 0x50f749 = 0x176ca7940
    assert insns[3].operands[0].type == OperandType.MEMORY
    assert insns[3].operands[0].value == Address(0x176CA7940)

    # Direct absolute memory literal preserved
    assert insns[4].operands[1].type == OperandType.MEMORY
    assert insns[4].operands[1].value == Address(0x404020)

    # Register/stack/segment memory displacements must NOT become bogus Address objects
    assert insns[5].operands[1].type == OperandType.MEMORY
    assert insns[5].operands[1].value is None
    assert insns[6].operands[1].type == OperandType.MEMORY
    assert insns[6].operands[1].value is None
    assert insns[7].operands[1].type == OperandType.MEMORY
    assert insns[7].operands[1].value is None

    # EIP-relative
    assert insns[8].operands[1].value == Address(0x401066)

    # Bare _parse_operand without VA/size leaves [rip+disp] unresolved (None) instead of raw disp
    assert _parse_operand("[rip+0xef6]").value is None


def test_generic_structured_insns_resolve_rip_via_size_bytes_and_delta():
    """Structured disasm JSON resolves RIP-relative using size, bytes, or next-instruction delta."""
    rows = [
        {"va": "0x140001000", "mnemonic": "lea", "operands": "rcx, [rip+0x200]", "size": 7},
        {"va": "0x140001007", "mnemonic": "lea", "operands": "rdx, [rip+0x100]", "bytes": "48 8d 15 00 01 00 00"},
        {"va": "0x14000100e", "mnemonic": "lea", "operands": "r8, [rip+0x50]"},
        {"va": "0x140001015", "mnemonic": "ret", "operands": ""},
    ]
    insns = GenericBackend._parse_disasm_insns({"insns": rows})
    assert insns[0].operands[1].value == Address(0x140001207)
    assert insns[1].operands[1].value == Address(0x14000110E)
    assert insns[2].operands[1].value == Address(0x140001065)


@dataclass
class _FakeSection:
    name: str
    start: Address
    end: Address
    type: SectionType
    is_readable: bool = True
    perm: str = "r--"

    def contains(self, addr: Address) -> bool:
        return self.start <= addr < self.end

    def __contains__(self, addr: Address) -> bool:
        return self.contains(addr)


class _FakeFunc:
    def __init__(self, start: int, name: str, basic_blocks: list[BasicBlock], is_thunk: bool = False):
        self.start = Address(start)
        self.name = name
        self.basic_blocks = basic_blocks
        self.is_thunk = is_thunk

    def contains(self, addr: Address) -> bool:
        return any(bb.contains(addr) for bb in self.basic_blocks)


@dataclass
class _FakeXref:
    source: Address
    target: Address
    type: XrefType


@dataclass
class _FakeString:
    content: str


class _FakeRustBackend:
    """Minimal fake BackEnd exercising RustStringParser and LangRust paths."""

    def __init__(
        self, sections, rodata: dict[int, bytes], funcs: list[_FakeFunc], insn_map: dict[int, Instruction], xrefs_to: dict[int, list[_FakeXref]], imports: list[tuple[Address, str, str]] | None = None
    ):
        self._sections = sections
        self._rodata = rodata
        self._funcs = funcs
        self._func_by_start = {f.start.value: f for f in funcs}
        self._insn_map = insn_map
        self._xrefs_to = xrefs_to
        self._imports = imports or []
        self.address_size = 64

    @property
    def sections(self):
        return self._sections

    def functions(self):
        return iter(self._funcs)

    def get_function_at(self, addr: Address):
        return self.get_function_containing(addr)

    def get_function_containing(self, addr: Address):
        va = Address(int(addr))
        for fn in self._funcs:
            if fn.contains(va):
                return fn
        return None

    def get_section_by_address(self, addr: Address):
        va = Address(int(addr))
        for sec in self._sections:
            if sec.contains(va):
                return sec
        return None

    def get_section_by_name(self, name: str):
        for sec in self._sections:
            if sec.name == name:
                return sec
        return None

    def instructions(self, start: Address, end: Address):
        s_val = int(start)
        e_val = int(end)
        for va in sorted(self._insn_map):
            if s_val <= va < e_val:
                yield Address(va)

    def disassemble(self, addr: Address) -> Instruction:
        return self._insn_map[int(addr)]

    def read_bytes(self, addr: Address, size: int) -> bytes:
        va = int(addr)
        for base, blob in self._rodata.items():
            if base <= va < base + len(blob):
                off = va - base
                return blob[off : off + size]
        return b""

    def get_imports(self):
        return iter(self._imports)

    def imports(self):
        return iter(self._imports)

    def strings(self, min_length: int = 5):
        return iter([_FakeString("::unwrap()"), _FakeString(".cargo/registry")])

    def get_xrefs_to(self, addr: Address):
        return iter(self._xrefs_to.get(int(addr), []))


def _reg(name: str) -> Operand:
    return Operand(OperandType.REGISTER, name, None)


def _mem_ea(va: int) -> Operand:
    return Operand(OperandType.MEMORY, f"[rip+{hex(va)}]", Address(va))


def _imm(val: int) -> Operand:
    return Operand(OperandType.IMMEDIATE, hex(val), Address(val))


def test_rust_text_strings_bidirectional_window_and_call_boundary():
    """RustStringParser recovers lengths at +3 forward and -3 backward, stopping at calls."""
    text_sec = _FakeSection(".text", Address(0x180001000), Address(0x180002000), SectionType.CODE, perm="r-x")
    rdata_sec = _FakeSection(".rdata", Address(0x180010000), Address(0x180020000), SectionType.DATA, perm="r--")

    s_fwd3 = 0x180010000
    s_back3 = 0x180010020
    s_blocked = 0x180010040
    rodata = {
        s_fwd3: b"193.32.176.22:8080\x00",
        s_back3: b"whoami\x00",
        s_blocked: b"never\x00",
    }

    insns = {
        # Forward +3 pattern: lea -> xor -> mov reg, reg -> mov edx, 18
        0x180001000: Instruction(Address(0x180001000), "lea", (_reg("rcx"), _mem_ea(s_fwd3)), ""),
        0x180001007: Instruction(Address(0x180001007), "xor", (_reg("eax"), _reg("eax")), ""),
        0x180001009: Instruction(Address(0x180001009), "mov", (_reg("r8"), _reg("rax")), ""),
        0x18000100C: Instruction(Address(0x18000100C), "mov", (_reg("edx"), _imm(18)), ""),
        0x180001011: Instruction(Address(0x180001011), "call", (_imm(0x180001800),), ""),
        # Backward -3 pattern: mov r9d, 6 -> xor edx, edx -> mov rcx, rsi -> lea r8, [rip+s_back3] -> call
        0x180001020: Instruction(Address(0x180001020), "mov", (_reg("r9d"), _imm(6)), ""),
        0x180001026: Instruction(Address(0x180001026), "xor", (_reg("edx"), _reg("edx")), ""),
        0x180001028: Instruction(Address(0x180001028), "mov", (_reg("rcx"), _reg("rsi")), ""),
        0x18000102B: Instruction(Address(0x18000102B), "lea", (_reg("r8"), _mem_ea(s_back3)), ""),
        0x180001032: Instruction(Address(0x180001032), "call", (_imm(0x180001900),), ""),
        # Call boundary must block stealing length=5 from before intervening call
        0x180001040: Instruction(Address(0x180001040), "mov", (_reg("edx"), _imm(5)), ""),
        0x180001045: Instruction(Address(0x180001045), "call", (_imm(0x180001950),), ""),
        0x18000104A: Instruction(Address(0x18000104A), "lea", (_reg("r8"), _mem_ea(s_blocked)), ""),
        0x180001051: Instruction(Address(0x180001051), "call", (_imm(0x180001960),), ""),
    }
    fn = _FakeFunc(0x180001000, "sub_180001000", [BasicBlock(Address(0x180001000), Address(0x180001060))])
    backend = _FakeRustBackend([text_sec, rdata_sec], rodata, [fn], insns, {})

    parser = RustStringParser(backend)
    found = parser.get_text_strings()
    contents = {info.text for info in found.values()}
    assert "193.32.176.22:8080" in contents
    assert "whoami" in contents
    assert "never" not in contents


def _build_thread_obj_blob(base_addr: int, thread_fn_va: int) -> bytes:
    """Build 32-byte Rust thread closure vtable [drop, size, align, call_once]."""
    return b"\x00" * 24 + int(thread_fn_va).to_bytes(8, "little")


def test_lang_rust_createthread_direct_iat_and_thunk_xrefs():
    """LangRust handles both 1-hop MSVC direct IAT CreateThread calls and 2-hop PE thunks."""
    text_sec = _FakeSection(".text", Address(0x176001000), Address(0x176050000), SectionType.CODE, perm="r-x")
    rdata_sec = _FakeSection(".rdata", Address(0x176100000), Address(0x176200000), SectionType.DATA, perm="r--")
    iat_ct = 0x176200000
    vtable_va = 0x176100100
    target_fn = 0x176020000

    # Direct IAT call inside Thread::new (3+ insns, not a thunk) called by user fn
    wrapper_insns = {
        0x176002000: Instruction(Address(0x176002000), "push", (_reg("rbp"),), ""),
        0x176002001: Instruction(Address(0x176002001), "sub", (_reg("rsp"), _imm(0x30)), ""),
        0x176002005: Instruction(Address(0x176002005), "call", (_mem_ea(iat_ct),), ""),
        0x17600200B: Instruction(Address(0x17600200B), "ret", (), ""),
    }
    caller_insns = {
        0x176003000: Instruction(Address(0x176003000), "lea", (_reg("rcx"), _mem_ea(vtable_va)), ""),
        0x176003007: Instruction(Address(0x176003007), "call", (_imm(0x176002000),), ""),
    }
    wrapper_fn = _FakeFunc(0x176002000, "sub_176002000", [BasicBlock(Address(0x176002000), Address(0x176002010))])
    caller_fn = _FakeFunc(0x176003000, "sub_176003000", [BasicBlock(Address(0x176003000), Address(0x176003010))])
    # Second caller with empty BBs ensures missing caller_bb skips instead of crashing
    broken_caller = _FakeFunc(0x176004000, "sub_176004000", [])

    xrefs_to = {
        iat_ct: [_FakeXref(Address(0x176002005), Address(iat_ct), XrefType.DATA_READ)],
        0x176002000: [
            _FakeXref(Address(0x176003007), Address(0x176002000), XrefType.CALL),
            _FakeXref(Address(0x176004004), Address(0x176002000), XrefType.CALL),
        ],
    }
    backend = _FakeRustBackend(
        [text_sec, rdata_sec],
        {vtable_va: _build_thread_obj_blob(vtable_va, target_fn)},
        [wrapper_fn, caller_fn, broken_caller],
        {**wrapper_insns, **caller_insns},
        xrefs_to,
        imports=[(Address(iat_ct), "kernel32.CreateThread", "kernel32")],
    )

    rust_lang = LangRust()
    rust_lang.backend = backend
    user_xrefs = rust_lang.get_user_xrefs()
    assert wrapper_fn.name == "mw_createthread"
    assert (0x176003007, target_fn) in user_xrefs

    # Now test 2-hop thunked MinGW CreateThread pattern
    thunk_insns = {0x176001500: Instruction(Address(0x176001500), "jmp", (_mem_ea(iat_ct),), "")}
    thunk_fn = _FakeFunc(0x176001500, "j_CreateThread", [BasicBlock(Address(0x176001500), Address(0x176001506))], is_thunk=False)
    wrapper2_fn = _FakeFunc(0x176002000, "sub_176002000", [BasicBlock(Address(0x176002000), Address(0x176002010))])
    xrefs_thunk = {
        iat_ct: [_FakeXref(Address(0x176001500), Address(iat_ct), XrefType.CALL)],
        0x176001500: [_FakeXref(Address(0x176002005), Address(0x176001500), XrefType.CALL)],
        0x176002000: [_FakeXref(Address(0x176003007), Address(0x176002000), XrefType.CALL)],
    }
    backend_thunk = _FakeRustBackend(
        [text_sec, rdata_sec],
        {vtable_va: _build_thread_obj_blob(vtable_va, target_fn)},
        [thunk_fn, wrapper2_fn, caller_fn],
        {**thunk_insns, **wrapper_insns, **caller_insns},
        xrefs_thunk,
        imports=[(Address(iat_ct), "kernel32.CreateThread", "kernel32")],
    )
    rust_lang_thunk = LangRust()
    rust_lang_thunk.backend = backend_thunk
    user_xrefs_thunk = rust_lang_thunk.get_user_xrefs()
    assert wrapper2_fn.name == "mw_createthread"
    assert (0x176003007, target_fn) in user_xrefs_thunk
