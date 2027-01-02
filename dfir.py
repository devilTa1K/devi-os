"""Read-only DevilTalk shared image analysis and offline evidence cases."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct

from foreign_fs import LIMIT, scan
from upgrade_files import SIZE, V1, V2, parse, require


def digest(data):
    return sha256(data).hexdigest()


def encoded(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()


def read(path, limit=SIZE):
    require(not path.is_symlink() and path.is_file(), "Expected regular file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "Oversized input")
    return data


def identify(data):
    """Signature hints only. Never execute, decompress or render exhibits."""
    if not data:
        return {"signature": "empty"}
    for prefix, label in [
        (b"\x89PNG\r\n\x1a\n", "PNG"), (b"\xff\xd8\xff", "JPEG"),
        (b"GIF87a", "GIF"), (b"GIF89a", "GIF"), (b"%PDF-", "PDF"),
        (b"PK\x03\x04", "ZIP"), (b"\x7fELF", "ELF"), (b"MZ", "MZ"),
        (b"SQLite format 3\0", "SQLite"), (b"RIFF", "RIFF"),
        (b"\xd4\xc3\xb2\xa1", "PCAP"), (b"\xa1\xb2\xc3\xd4", "PCAP"),
        (b"\x4d\x3c\xb2\xa1", "PCAP"), (b"\xa1\xb2\x3c\x4d", "PCAP"),
    ]:
        if data.startswith(prefix):
            result = {"signature": label}
            if label == "PNG" and len(data) >= 33 and data[8:16] == b"\0\0\0\rIHDR":
                result["width"], result["height"] = struct.unpack(">II", data[16:24])
            if label == "GIF" and len(data) >= 10:
                result["width"], result["height"] = struct.unpack("<HH", data[6:10])
            if label == "PCAP" and len(data) >= 24:
                order = "<" if data[0] in (0xd4, 0x4d) else ">"
                result["snaplen"], result["linktype"] = struct.unpack(order+"II", data[16:24])
            return result
    return {"signature": "ASCII" if all(b in (9,10,13) or 32 <= b <= 126 for b in data) else "unknown"}


def inventory(table, data, dynamic):
    entries = {}
    for i in range(1, 64):
        row = table[i*64:i*64+64]
        if not row[0]:
            continue
        names, parent = [], i
        while parent:
            off = parent*64
            names.append(table[off+8:off+8+table[off+3]].decode("ascii"))
            parent = table[off+1]
        item = dict(inode=i, path="/" + "/".join(reversed(names)),
                    kind="file" if i in data else "directory")
        if i in data:
            lba = int.from_bytes(row[6:8], "little") if dynamic else 19+((i-1)*2+row[2])*16
            item.update(size=len(data[i]), sha256=digest(data[i]),
                        offset=lba*512 if data[i] else None, **identify(data[i]))
        entries[i] = item
    return entries


def analyze(image):
    if image[:512] not in (V1,V2):
        label, candidates = scan(image)
        for item in candidates.items_info:
            item.update(identify(candidates[item["path"]]))
        return dict(format=label, image_sha256=digest(image), snapshots=[], timeline=[],
                    candidates=candidates.items_info, recoverable=sorted(candidates),
                    scope="Deleted-file candidates only. Hashes identify recovered bytes. "
                          "Original content, names and deletion times are unverified."), candidates
    require(len(image) == SIZE, "Expected 1 MiB DT-FILES V1/V2")
    dynamic = image[:512] == V2
    trees = sorted(t for bank in (0,1) if (t := parse(image, bank, dynamic=dynamic)))
    require(trees or not any(image[1536:]), "Uncommitted data")
    if len(trees) == 2:
        require(trees[0][0]+1 == trees[1][0], "Nonconsecutive generations")
    timeline, snapshots, deleted = [], [], {}
    previous = {}
    for generation, table, payloads in trees:
        current = inventory(table, payloads, dynamic)
        snapshots.append(dict(generation=generation, entries=list(current.values())))
        if len(snapshots) == 2:
            for i in sorted(previous.keys() | current.keys()):
                before, after = previous.get(i), current.get(i)
                if before == after:
                    continue
                if not after:
                    change = "removed"
                    if before["kind"] == "file" and all(e["path"] != before["path"] for e in current.values()):
                        deleted[before["path"]] = trees[0][2][i]
                elif not before:
                    change = "added"
                elif before["path"] != after["path"]:
                    change = "path changed"
                else:
                    change = "updated"
                timeline.append(dict(generation=generation, change=change, inode=i,
                                     before=before, after=after))
        previous = current
    summary = dict(format="V2" if dynamic else "V1", image_sha256=digest(image),
                   snapshots=snapshots, timeline=timeline, recoverable=sorted(deleted),
                   scope="Adjacent retained generations only. No filesystem timestamps or cause of removal.")
    return summary, deleted


def actor(name):
    require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,48}", name),
            "Use a short analyst identifier")
    return name


def publish(path, data):
    with path.open("xb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    require(read(path, len(data)) == data, "Readback failed")


def report(summary, events):
    lines = ["DevilTalk DFIR | Investigation report", summary["scope"],
             "Shared disk " + summary["format"], "Image SHA-256 " + summary["image_sha256"],
             "", "Retained metadata and signature hints"]
    if "candidates" in summary:
        lines.extend(json.dumps(item, sort_keys=True) for item in summary["candidates"])
    for snap in summary["snapshots"]:
        lines.append("Generation " + str(snap["generation"]))
        lines.extend(json.dumps(item, sort_keys=True) for item in snap["entries"])
    if summary["snapshots"]:
        lines.extend(["", "Generation timeline"])
    for event in summary["timeline"]:
        lines.append("Generation {generation} | inode {inode} | {change} | ".format(**event)
                     + " -> ".join((item or {}).get("path", "-") for item in (event["before"],event["after"])))
    lines.extend(["Recoverable paths " + json.dumps(summary["recoverable"]),
                  "", "Custody through the preceding event (UTC, self-declared identities)"])
    lines.extend(json.dumps(e, sort_keys=True) for e in events)
    return ("\n".join(lines)+"\n").encode()


def verify(root, pin=None):
    require(root.is_dir() and not root.is_symlink(), "Expected case directory")
    summary, deleted = analyze(read(root/"image.bin", LIMIT))
    files = {p.name for p in root.iterdir()}
    expected = {"image.bin"}
    events, holder, tip = [], None, "0"*64
    while (name := f"{len(events)+1:06}.json") in files:
        raw = read(root/name, 16384)
        entry = json.loads(raw)
        require(isinstance(entry, dict) and encoded(entry) == raw and
                entry.get("previous") == tip and entry.get("image") == summary["image_sha256"]
                and entry.get("sequence") == len(events)+1, "Broken custody chain")
        who, action = actor(entry["actor"]), entry["action"]
        require(datetime.fromisoformat(entry["utc"]).tzinfo == timezone.utc, "Invalid time")
        if not events:
            require(action == "acquire", "Missing acquisition")
            holder = who
        else:
            require(holder == who, "Custodian mismatch")
            if action == "transfer":
                holder = actor(entry["to"])
            else:
                require(action in ("recover","report"), "Invalid action")
                data = deleted[entry["path"]] if action == "recover" else report(summary, events)
                output = artifact(action, len(events)+1)
                require(entry["output"] == output and digest(data) == entry["sha256"]
                        and read(root/output, len(data)) == data, "Exhibit or report changed")
                expected.add(output)
        expected.add(name)
        events.append(entry)
        tip = digest(raw)
    require(events and files == expected, "Incomplete case or unexpected files")
    require(pin is None or pin == tip, "Tip differs from external record")
    return summary, deleted, events, holder, tip


def artifact(action, seq):
    return f"exhibit-{seq:06}.bin" if action == "recover" else f"report-{seq:06}.txt"


def record(root, action, who, value=None):
    actor(who)
    if action == "acquire":
        image = read(Path(value), LIMIT)
        summary, deleted = analyze(image)
        events, tip = [], "0"*64
        root.mkdir(mode=0o700)
        publish(root/"image.bin", image)
    else:
        summary, deleted, events, holder, tip = verify(root)
        require(who == holder, "Only current custodian can record actions")
    seq = len(events)+1
    entry = dict(sequence=seq, previous=tip, actor=who, action=action,
                 utc=datetime.now(timezone.utc).isoformat(), image=summary["image_sha256"])
    if action == "acquire":
        entry["source"] = Path(value).name
    elif action == "transfer":
        entry["to"] = actor(value)
    else:
        require(action in ("recover","report"), "Unknown action")
        if action == "recover":
            require(value in deleted, "Unknown recovery path or candidate ID")
            entry["path"] = value
            data = deleted[value]
        else:
            data = report(summary, events)
        entry.update(output=artifact(action,seq), sha256=digest(data))
        publish(root/entry["output"], data)
    raw = encoded(entry)
    publish(root/f"{seq:06}.json", raw)
    return verify(root, digest(raw))[-1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action, args in {"inspect":"image", "acquire":"case actor image",
                         "recover":"case actor path", "transfer":"case actor recipient",
                         "report":"case actor", "verify":"case"}.items():
        cmd = commands.add_parser(action)
        for arg in args.split():
            cmd.add_argument(arg)
        if action == "verify":
            cmd.add_argument("--tip")
    args = parser.parse_args()
    try:
        if args.action == "inspect":
            print(json.dumps(analyze(read(Path(args.image), LIMIT))[0], indent=2))
        elif args.action == "verify":
            _, _, events, holder, tip = verify(Path(args.case), args.tip)
            print("Verified", len(events), "events | Custodian", holder, "| Tip", tip)
        else:
            value = vars(args).get({"acquire":"image","transfer":"recipient","recover":"path"}.get(args.action))
            tip = record(Path(args.case), args.action, args.actor, value)
            print("Recorded", args.action, "| Save externally | Tip", tip)
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
