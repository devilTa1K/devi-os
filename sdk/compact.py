"""Drop section metadata from the SDK linker output. Keep both load segments."""
from pathlib import Path
import struct
import sys

path = Path(sys.argv[1])
elf = bytearray(path.read_bytes())
phoff = struct.unpack_from("<Q", elf, 32)[0]
stride, count = struct.unpack_from("<HH", elf, 54)
assert stride == 56 and count == 2
end = phoff + count * stride
pages = 0
for i in range(count):
    kind, flags, off, va, _, size, memory, _ = struct.unpack_from("<II6Q", elf, phoff+i*stride)
    assert kind == 1 and flags == (5, 6)[i] and va % 4096 == 0
    pages += (memory + 4095) // 4096
    end = max(end, off + size)
assert end <= len(elf) and pages <= 16
elf[40:48] = bytes(8)
elf[58:64] = bytes(6)
path.write_bytes(elf[:end])
