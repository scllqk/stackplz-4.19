#!/usr/bin/env python3
"""Read .mystic_offsets out of the probe object and emit JSON.

Usage: dump_offsets.py <probe.o> [> offsets.json]
"""
import json
import subprocess
import sys
import tempfile
import os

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


def main() -> int:
    obj = sys.argv[1]
    with tempfile.TemporaryDirectory() as td:
        binpath = os.path.join(td, "off.bin")
        subprocess.run(
            ["objcopy", "-O", "binary", "--only-section=.mystic_offsets", obj, binpath],
            check=True,
        )
        raw = open(binpath, "rb").read()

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
