import struct, sys
# usage: pe-machine.py <expected-hex e.g. AA64> <files...>
want = int(sys.argv[1], 16)
bad = False
for path in sys.argv[2:]:
    with open(path, "rb") as f:
        d = f.read(4096)
    if d[:2] != b"MZ":
        sys.exit(f"{path}: not a PE file")
    off = struct.unpack_from("<I", d, 0x3C)[0]
    if d[off:off + 4] != b"PE\0\0":
        sys.exit(f"{path}: missing PE signature")
    machine = struct.unpack_from("<H", d, off + 4)[0]
    ok = machine == want
    bad |= not ok
    print(f"{path}: machine 0x{machine:04X} {'ok' if ok else 'MISMATCH, expected 0x%04X' % want}")
sys.exit(1 if bad else 0)
