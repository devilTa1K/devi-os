"""Build a pinned freestanding BearSSL with the kernel's integer-only ABI."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import urllib.request

SHA = "6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14"
NAME = "bearssl-0.6.tar.gz"


def source(out):
    archive = Path(os.environ.get("BEARSSL_ARCHIVE", Path("target")/NAME))
    if not archive.exists():
        for base in ("https://www.bearssl.org/", "https://bearssl.org/",
                     "https://distfiles.macports.org/bearssl/"):
            try:
                with urllib.request.urlopen(base+NAME, timeout=30) as request:
                    data = request.read(800000)
                if hashlib.sha256(data).hexdigest()==SHA:
                    archive.parent.mkdir(exist_ok=True,parents=True)
                    archive.write_bytes(data)
                    break
            except OSError as exc:
                print(exc, file=sys.stderr)
    if not archive.exists() or hashlib.sha256(archive.read_bytes()).hexdigest()!=SHA:
        sys.exit("Missing or invalid BearSSL 0.6 archive. Set BEARSSL_ARCHIVE to a verified local copy.")
    with tarfile.open(archive,"r:gz") as tar:
        for member in tar:
            if member.isfile() and member.name.startswith(("bearssl-0.6/src/","bearssl-0.6/inc/")):
                tar.extract(member,out)
    return out/"bearssl-0.6"


def build(out):
    clang=os.environ.get("CLANG") or shutil.which("clang")
    if not clang and Path("C:/Program Files/LLVM/bin/clang.exe").exists():
        clang="C:/Program Files/LLVM/bin/clang.exe"
    if not clang:
        sys.exit("LLVM clang required for TLS. On Windows use winget install LLVM.LLVM")
    root=source(out)
    flags=[clang,"--target=x86_64-unknown-none-elf","-std=c99","-Os","-ffreestanding",
           "-fno-stack-protector","-mno-red-zone","-mgeneral-regs-only","-fno-asynchronous-unwind-tables",
           "-fno-builtin","-ffunction-sections","-fdata-sections","-fPIC",
           "-I"+str(Path("tls/include").resolve()),"-I"+str(root/"inc"),"-I"+str(root/"src")]
    for feature in ("USE_URANDOM","USE_UNIX_TIME","USE_WIN32_TIME","USE_WIN32_RAND",
                    "RDRAND","AES_X86NI","SSE2","POWER8","USE_GETENTROPY"):
        flags.append("-DBR_"+feature+"=0")
    sources=sorted((root/"src").rglob("*.c"))+[Path("tls/client.c").resolve()]
    def compile_one(pair):
        i,path=pair
        obj=f"br{i}.o"
        subprocess.run(flags+["-c",str(path),"-o",obj],cwd=out,check=True)
        return obj
    with ThreadPoolExecutor(max_workers=4) as workers:
        objects=list(workers.map(compile_one,enumerate(sources)))
    sysroot=Path(subprocess.check_output([os.environ["RUSTC"],"--print","sysroot"],text=True).strip())
    lld=sysroot/"lib/rustlib"/os.environ["HOST"]/"bin"/("rust-lld.exe" if os.name=="nt" else "rust-lld")
    subprocess.run([str(lld),"-flavor","gnu","-r","-o","tls.o",*objects],cwd=out,check=True)


if __name__=="__main__":
    build(Path(sys.argv[1]).resolve())
