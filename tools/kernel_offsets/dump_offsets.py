#!/usr/bin/env python3
"""Read .mystic_offsets out of the probe object and emit JSON.

Pure-python ELF64 reader: the probe object is aarch64 while the runner is
x86_64, so host objcopy cannot even recognise it.

Usage: dump_offsets.py <probe.o> [> offsets.json]
"""
import json
import struct
import sys

# Must match mystic_offsets_probe.c order.
FIELDS = [
    ("task_struct", "thread_pid"),
    ("task_struct", "group_leader"),
    ("task_struct", "mm"),
    ("task_struct", "pid"),
    ("task_struct", "tgid"),
    ("task_struct", "comm"),
    ("pid", "level"),
    ("pid", "numbers"),
    ("task_struct", "sizeof"),
    ("pid", "sizeof"),
    ("pt_regs", "regs"),
    ("pt_regs", "sp"),
    ("pt_regs", "pc"),
    ("pt_regs", "pstate"),
    ("pt_regs", "syscallno"),
]

TARGET = ".mystic_offsets"


def read_section(path, name):
    blob = open(path, "rb").read()
    if blob[:4] != b"\x7fELF":
        raise SystemExit("%s: not an ELF file" % path)
    if blob[4] != 2 or blob[5] != 1:
        raise SystemExit("%s: expected ELF64 little-endian" % path)
    (e_shoff,) = struct.unpack_from("<Q", blob, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 0x3A)

    def shdr(i):
        off = e_shoff + i * e_shentsize
        return struct.unpack_from("<IIQQQQIIQQ", blob, off)

    shstr = shdr(e_shstrndx)
    strtab = blob[shstr[4]:shstr[4] + shstr[5]]
    for i in range(e_shnum):
        sh = shdr(i)
        end = strtab.find(b"\0", sh[0])
        nm = strtab[sh[0]:end].decode()
        if nm == name:
            return blob[sh[4]:sh[4] + sh[5]]
    raise SystemExit("section %s not found in %s" % (name, path))


def main() -> int:
    obj = sys.argv[1]
    raw = read_section(obj, TARGET)

    count = len(raw) // 8
    if count != len(FIELDS):
        sys.stderr.write(
            "unexpected payload: %d values, expected %d\n" % (count, len(FIELDS))
        )
        return 1
    vals = [int.from_bytes(raw[i * 8:(i + 1) * 8], "little") for i in range(count)]

    out = {"offsets": {}, "sizes": {}}
    for (struct, field), v in zip(FIELDS, vals):
        if field == "sizeof":
            out["sizes"][struct] = v
        else:
            out["offsets"]["%s.%s" % (struct, field)] = v

    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
    for k, v in out["offsets"].items():
        sys.stderr.write("%-28s %6d\n" % (k, v))
    for k, v in out["sizes"].items():
        sys.stderr.write("%-28s %6d\n" % (k + ".sizeof", v))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
