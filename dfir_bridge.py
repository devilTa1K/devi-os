"""One QEMU process, one host-approved source, one new private evidence folder."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from dfir import digest, encoded, publish, analyze, identify
from drive import analyze_drive, fingerprint, source, capture
from upgrade_files import require, V1, V2, SIZE


def file_hash(path):
    require(path.is_file() and not path.is_symlink(), "Missing evidence")
    with path.open("rb") as f:
        return fingerprint(f,path.stat().st_size)


class Desk:
    def __init__(self, path, root, **options):
        self.path, self.root, self.options = path,root,options
        root.mkdir(mode=0o700)
        self.tip, self.holder = "0"*64, "operator"
        self.events, self.entries, self.selected = [], [], 0
        self.inventory = None

    def log(self, action, output=None, **details):
        entry = dict(sequence=len(self.events)+1,utc=datetime.now(timezone.utc).isoformat(),
                     actor=self.holder,action=action,previous=self.tip,
                     source=self.inventory["sha256"],**details)
        if output:
            entry.update(output=output.name,sha256=file_hash(output))
        raw = encoded(entry)
        publish(self.root/f"{entry['sequence']:06}.json",raw)
        self.events.append(entry)
        self.tip = digest(raw)
        print("DFIR",action,"| Save custody tip separately",self.tip,file=sys.stderr,flush=True)

    def verify(self):
        tip = "0"*64
        expected = set()
        for event in self.events:
            name = f"{event['sequence']:06}.json"
            raw = encoded(event)
            path = self.root/name
            require(not path.is_symlink() and path.stat().st_size == len(raw)
                    and path.read_bytes() == raw and event["previous"] == tip, "Broken custody record")
            expected.add(name)
            if "output" in event:
                require(file_hash(self.root/event["output"]) == event["sha256"],"Evidence changed")
                expected.add(event["output"])
            tip = digest(raw)
        require(tip == self.tip and expected == {p.name for p in self.root.iterdir()},
                "Unexpected files or incomplete case")

    def native(self, target=None, candidate=None):
        with source(self.path) as (f,size,_):
            require(size==SIZE, "Unexpected DTFS size")
            image = f.read(SIZE)
            summary, data = analyze(image)
            if target:
                require(summary["image_sha256"]==self.inventory["sha256"], "Source changed")
                if candidate:
                    publish(target,data[candidate])
                else:
                    require(capture(f,size,target)==summary["image_sha256"], "Image changed")
                return
        entries = [dict(path=key,size=len(value),name_hint=key,method="Previous DTFS generation",
                        sha256=digest(value),**identify(value)) for key,value in data.items()]
        part = dict(partition=1,status="scanned",filesystem=summary["format"],candidates=entries)
        return dict(scheme="DTFS",bytes=SIZE,sha256=summary["image_sha256"],partitions=[part],history=summary)

    def execute(self, who, cmd):
        require(who == self.holder, "Custody belongs to "+self.holder)
        status = "Ready"
        if cmd == "S":
            if self.inventory is None:
                with source(self.path,self.options.get("sector")) as (f,size,_):
                    native = size == SIZE and f.read(512) in (V1,V2)
                info = self.native() if native else analyze_drive(self.path,**self.options)
                self.inventory = info
                self.entries = [(p,c) for p in info["partitions"] for c in p.get("candidates",[])]
                inventory = self.root/"inventory.json"
                publish(inventory,encoded(info))
                self.log("scan",inventory)
            status = "Inventory loaded"
        require(self.inventory is not None, "Select Scan first")
        sha = self.inventory["sha256"]
        if cmd in "NP" and self.entries:
            self.selected = (self.selected+(1 if cmd=="N" else -1))%len(self.entries)
        if cmd in "RAVTH":
            self.verify()
            with source(self.path,self.options.get("sector")) as (f,n,_):
                require(fingerprint(f,n) == sha, "Source changed since scan")
        if cmd in "RA":
            require(who=="operator", "Operator required")
            opts = dict(self.options,expected=sha)
            if cmd=="R":
                require(self.entries, "Nothing selected")
                p,c = self.entries[self.selected]
                target = self.root/f"exhibit-{len(self.events)+1:06}.bin"
                if not opts.get("raw"):
                    opts["partition"] = p["partition"]
                if self.inventory["scheme"]=="DTFS":
                    self.native(target,c["path"])
                else:
                    analyze_drive(self.path,recover=c["path"],output=target,**opts)
                require(file_hash(target) == c["sha256"], "Exhibit hash mismatch")
                self.log("recover",target,partition=p["partition"],candidate=c["path"])
            else:
                target = self.root/"acquisition.img"
                opts.pop("unlock",None)
                opts.pop("key_file",None)
                if self.inventory["scheme"]=="DTFS":
                    self.native(target)
                else:
                    analyze_drive(self.path,image=target,layout=True,**opts)
                self.log("image",target)
            status = "Verified and saved "+target.name
        elif cmd=="T":
            other = "analyst" if who=="operator" else "operator"
            self.log("transfer",to=other)
            self.holder = other
            status = "Transferred to "+other
        elif cmd=="V":
            self.log("verify")
            status = "Source, custody and exhibits verified"
        elif cmd=="H":
            target = self.root/f"report-{len(self.events)+1:06}.json"
            publish(target,encoded(dict(inventory=self.inventory,history=self.events,tip=self.tip)))
            self.log("report",target)
            status = "Saved "+target.name
        parts = self.inventory["partitions"]
        desc = f"{self.inventory['scheme']}   /   {len(parts)} volumes   /   {self.inventory['bytes']} bytes"
        if self.entries:
            p,c = self.entries[self.selected]
            title = f"{self.selected+1} of {len(self.entries)}   /   P{p['partition']} {p['filesystem']}   /   {c['path']}"
            details = f"{c['size']} bytes   /   {c['signature']}   /   {c['name_hint'] or 'Name unknown'}"
            info = [title,details,c["method"],c["sha256"]]
        else:
            info = ["No recoverable entries", " ".join(f"P{p['partition']} {p['status']}" for p in parts),
                    "See inventory.json for partition details",sha]
        return [status,desc,*info,f"{self.holder}   /   {len(self.events)} records   /   tip {self.tip[:20]}"]

    def respond(self, raw):
        match = re.fullmatch(rb"DT([0-9a-f]{8})([12])([SNPRAVTH])\n",raw)
        if not match:
            return b""
        tag,role,cmd = match.groups()
        try:
            fields = self.execute("operator" if role==b"1" else "analyst",cmd.decode())
        except FileExistsError:
            fields = ["Already exists - no overwrite"]
        except (OSError,ValueError,subprocess.CalledProcessError) as exc:
            fields = [str(exc) if isinstance(exc,ValueError) else "Host I/O or unlock failed"]
        lines = [re.sub(r"[^ -~]|[|]","?",s)[:79] for s in fields]
        return tag+b"|"+("|".join(lines)).encode()+b"\n"


def serve(desk, incoming, outgoing):
    while raw := incoming.readline(64):
        response = desk.respond(raw)
        if response:
            outgoing.write(response)
            outgoing.flush()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source",type=Path)
    parser.add_argument("--directory",type=Path,default=Path("dfir-cases"))
    parser.add_argument("--raw",action="store_true")
    parser.add_argument("--partition",type=int)
    parser.add_argument("--sector",type=int,choices=[512,4096])
    parser.add_argument("--unlock",choices=["luks","bitlk"])
    parser.add_argument("--key-file",type=Path)
    parser.add_argument("--launch",nargs=argparse.REMAINDER,required=True)
    args = parser.parse_args()
    args.directory.mkdir(exist_ok=True,mode=0o700)
    base = Path(tempfile.mkdtemp(prefix="desk-",dir=args.directory))
    opts = {k:getattr(args,k) for k in ("raw","partition","sector","unlock","key_file")}
    desk = Desk(args.source,base/"case",**opts)
    print("DFIR outputs",desk.root,file=sys.stderr,flush=True)
    with subprocess.Popen(["qemu-system-x86_64",*args.launch,"-serial","stdio",
                           "-fw_cfg","name=opt/deviltalk/dfir,string=1"],
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE) as proc:
        try:
            serve(desk,proc.stdout,proc.stdin)
        except BrokenPipeError:
            pass
        finally:
            if proc.poll() is None:
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    proc.wait()
        raise SystemExit(proc.returncode)


if __name__=="__main__":
    main()
