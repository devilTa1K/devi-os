"""Export server-auth CA certificates, never keys, to QEMU's firmware channel."""
from pathlib import Path
import ssl
import struct


def pack(certs):
    certs=sorted(set(certs))
    if not 0<len(certs)<=256 or any(not 0<len(c)<=8192 for c in certs):
        raise ValueError("Need 1-256 CA certificates, each at most 8192 bytes")
    data=b"DTCA0001"+b"".join(struct.pack("<H",len(c))+c for c in certs)
    if len(data)>512*1024:
        raise ValueError("Trust bundle exceeds 512 KiB")
    return data


if __name__=="__main__":
    ctx=ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    roots=ctx.get_ca_certs(binary_form=True)
    Path("target/tls-roots.bin").write_bytes(pack(roots))
    print("DevilTalk TLS trust bundle:",len(roots),"CA certificates")
