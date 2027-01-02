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

    @classmethod
    def verify_saved(cls, root, trusted_tip):
        require(root.is_dir() and not root.is_symlink() and
                re.fullmatch("[0-9a-f]{64}",trusted_tip), "Expected a case and a trusted tip")
        desk = cls.__new__(cls)
        desk.root, desk.tip, desk.events = root, trusted_tip, []
        for name in sorted(root.iterdir()):
            if not re.fullmatch(r"[0-9]{6}\.json",name.name):
                continue
            require(not name.is_symlink() and name.is_file() and name.stat().st_size <= 16384,
                    "Invalid record")
            event = json.loads(name.read_bytes())
            require(isinstance(event,dict) and event.get("sequence")==len(desk.events)+1
                    and isinstance(event.get("previous"),str), "Invalid sequence")
            if "output" in event:
                require(isinstance(event["output"],str) and
                        re.fullmatch(r"inventory\.json|acquisition\.img|report-[0-9]+\.json|exhibit-[0-9]+\.bin",
                                     event["output"]) and isinstance(event.get("sha256"),str),
                        "Unexpected exhibit name")
            desk.events.append(event)
        require(desk.events, "Missing custody records")
        desk.verify()
        return len(desk.events)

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
                if self.options.get("fat_id"):
                    info["cluster_map"] = {k:self.options[k] for k in ("fat_id","fat_runs","file_hash")}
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
    parser.add_argument("--fat-id")
    parser.add_argument("--fat-runs")
    parser.add_argument("--file-hash")
    parser.add_argument("--verify-tip",help="Verify a saved case directory instead of launching QEMU")
    parser.add_argument("--launch",nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.verify_tip:
        try:
            print("Verified",Desk.verify_saved(args.source,args.verify_tip),"custody records and outputs")
            return
        except (ValueError, TypeError, OSError, RecursionError) as exc:
            parser.error(str(exc))
    if not args.launch:
        parser.error("Supply --launch and the QEMU arguments")
    if args.raw and args.partition is not None:
        parser.error("Choose --raw or --partition")
    if args.fat_id or args.fat_runs or args.file_hash:
        if not (args.fat_id and args.fat_runs and args.file_hash and (args.raw or args.partition)):
            parser.error("Specify FAT candidate, runs, SHA-256 and one volume")
    for i, flag in enumerate(args.launch[:-1]):
        value = args.launch[i+1]
        if flag == "-serial" and value.startswith("file:"):
            target = Path(value[5:])
        elif flag == "-drive" and "file=" in value:
            target = Path(value.split("file=",1)[1].split(",",1)[0])
        else:
            continue
        if target.exists() and args.source.samefile(target):
            parser.error("Use an offline copy separate from all attached devices and logs")
    args.directory.mkdir(exist_ok=True,mode=0o700)
    base = Path(tempfile.mkdtemp(prefix="desk-",dir=args.directory))
    opts = {k:getattr(args,k) for k in ("raw","partition","sector","unlock","key_file","fat_id","fat_runs","file_hash")}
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
