"""Searches the memory of a running process for byte strings: scan.py PID HEX..."""
import re
import sys

pid = int(sys.argv[1])
needles = [bytes.fromhex(item) for item in sys.argv[2:]]
found = {}
with open(f"/proc/{pid}/maps") as maps, open(f"/proc/{pid}/mem", "rb", 0) as memory:
    for line in maps:
        match = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+) \S+ \S+ \S+\s*(.*)", line)
        start, end = int(match.group(1), 16), int(match.group(2), 16)
        permissions, name = match.group(3), match.group(4)
        if "r" not in permissions or name in ("[vvar]", "[vsyscall]", "[vvar_vclock]"):
            continue
        position = start
        while position < end:
            size = min(1 << 20, end - position)
            try:
                memory.seek(position)
                data = memory.read(size)
            except OSError:
                data = b""
            for index, needle in enumerate(needles):
                if needle in data:
                    found.setdefault(index, name or "anonymous")
            position += size
print(" ".join(f"{index}:{where}" for index, where in sorted(found.items())) or "nothing")
