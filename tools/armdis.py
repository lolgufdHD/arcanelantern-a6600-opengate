"""Minimal ARM/Thumb disassembly helper for the A6600 service libraries. Read-only static analysis.

Resolves PC-relative literal-pool loads (ldr rX,[pc,#imm]) to their target, and if that target
points into .rodata, shows the C string there. This is how the Sony service strings (/tmp/jiritsu,
/dev/nflasha6, path formats) and small immediates are recovered without a full decompiler.

Usage:
    python -I armdis.py <lib.so> <symbol-or-hex-addr> [count]
    python -I armdis.py <lib.so> --sym <substr>        list matching symbols
    python -I armdis.py <lib.so> --str <substr>        find a string and who references it
"""
import sys, struct
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN


class Lib:
    def __init__(self, path):
        self.path = path
        self.elf = ELFFile(open(path, "rb"))
        self.data = open(path, "rb").read()
        self.secs = [(s.name, s["sh_addr"], s["sh_offset"], s["sh_size"]) for s in self.elf.iter_sections()
                     if s["sh_addr"]]
        self.funcs = {}   # name -> (value, size)
        self.byaddr = {}  # value&~1 -> name
        for stn in (".symtab", ".dynsym"):
            st = self.elf.get_section_by_name(stn)
            if not st:
                continue
            for s in st.iter_symbols():
                if s["st_info"]["type"] == "STT_FUNC" and s.name and s["st_value"]:
                    self.funcs.setdefault(s.name, (s["st_value"], s["st_size"]))
                    self.byaddr.setdefault(s["st_value"] & ~1, s.name)

    def vaddr_to_off(self, va):
        for _n, addr, off, size in self.secs:
            if addr <= va < addr + size:
                return off + (va - addr)
        return None

    def read(self, va, n):
        o = self.vaddr_to_off(va)
        return self.data[o:o + n] if o is not None else None

    def cstr(self, va, maxn=200):
        o = self.vaddr_to_off(va)
        if o is None:
            return None
        end = self.data.find(b"\x00", o, o + maxn)
        if end < 0:
            return None
        try:
            return self.data[o:end].decode("ascii")
        except UnicodeDecodeError:
            return None

    def in_rodata(self, va):
        for n, addr, _o, size in self.secs:
            if n == ".rodata" and addr <= va < addr + size:
                return True
        return False


def disasm(lib, start, size, thumb=None):
    if thumb is None:
        thumb = bool(start & 1)
    base = start & ~1
    code = lib.read(base, size)
    md = Cs(CS_ARCH_ARM, (CS_MODE_THUMB if thumb else CS_MODE_ARM) | CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    out = []
    for ins in md.disasm(code, base):
        line = "%08x  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str)
        note = annotate(lib, ins)
        out.append(line + (("   ; " + note) if note else ""))
    return out


def annotate(lib, ins):
    # ldr rX,[pc,#imm]  ->  literal pool word  ->  maybe a string pointer
    if ins.mnemonic.startswith("ldr") and "[pc" in ins.op_str:
        try:
            imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
        except ValueError:
            return None
        pc = (ins.address + 4) & ~3
        word = lib.read(pc + imm, 4)
        if not word or len(word) < 4:
            return None
        val = struct.unpack("<I", word)[0]
        s = lib.cstr(val) if lib.in_rodata(val) else None
        tgt = lib.byaddr.get(val & ~1)
        extra = []
        if s is not None:
            extra.append('"%s"' % s)
        if tgt:
            extra.append("-> %s" % tgt)
        return ("=%#x " % val) + " ".join(extra) if extra else ("=%#x" % val)
    if ins.mnemonic in ("bl", "blx", "b") and ins.op_str.startswith("#"):
        tgt = int(ins.op_str[1:], 0)
        name = lib.byaddr.get(tgt & ~1)
        return "-> %s" % name if name else None
    return None


def main():
    lib = Lib(sys.argv[1])
    arg = sys.argv[2]
    if arg == "--sym":
        q = sys.argv[3]
        for n, (v, sz) in sorted(lib.funcs.items(), key=lambda kv: kv[1][0]):
            if q.lower() in n.lower():
                print("%08x %5d %s" % (v, sz, n))
        return
    if arg == "--str":
        q = sys.argv[3].encode()
        o = lib.data.find(q)
        while o >= 0:
            # map offset back to vaddr
            va = None
            for _n, addr, off, size in lib.secs:
                if off <= o < off + size:
                    va = addr + (o - off)
                    break
            print("string @ %s off %#x: %r" % (("%#x" % va) if va else "?", o, lib.cstr(va) if va else None))
            o = lib.data.find(q, o + 1)
        return
    if arg in lib.funcs:
        v, sz = lib.funcs[arg]
        size = int(sys.argv[3]) if len(sys.argv) > 3 else (sz or 256)
    else:
        v = int(arg, 16)
        size = int(sys.argv[3]) if len(sys.argv) > 3 else 256
    print("; %s  %s (%d bytes)" % (lib.path.split("/")[-1], lib.byaddr.get(v & ~1, arg), size))
    print("\n".join(disasm(lib, v, size)))


if __name__ == "__main__":
    main()
