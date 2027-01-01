"""Extract one SOC report from a stopped VM's home image into a new host file."""
import argparse
from hashlib import sha256
from pathlib import Path
from upgrade_files import SIZE, parse, require

TAGS = {"operator": (0, b"DT-ADMIN-V1-QEMU"), "analyst": (SIZE, b"DT-STAFF-V1-QEMU")}


def reports(image, role):
    require(len(image) == 2 * SIZE, "Expected a 2 MiB home image")
    offset, tag = TAGS[role]
    volume = image[offset:offset+SIZE]
    require(volume[:512] == tag.ljust(512, b"\0"), "Wrong volume label")
    # Validate both nonempty committed banks. Never silently export a stale
    # report from an older generation if validation fails.
    banks = [entry for i in (0, 1) if (entry := parse(volume, i))]
    require(banks, "No committed home files")
    _, table, payloads = max(banks, key=lambda row: row[0])
    result = {}
    for i, payload in payloads.items():
        row = table[i*64:i*64+64]
        if row[1] or not payload.startswith(b"DevilTalk SOC v1\n"):
            continue
        require(all(b == 10 or 32 <= b <= 126 for b in payload), "Unexpected report bytes")
        name = bytes(row[8:8+row[3]]).decode("ascii")
        result[name] = payload
    return result


def export(image, role, name, destination):
    payload = reports(image, role).get(name)
    require(payload is not None, "Report not found in selected home")
    with destination.open("xb") as output:
        output.write(payload)
    return sha256(payload).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("role", choices=TAGS)
    p.add_argument("name", nargs="?")
    p.add_argument("destination", type=Path, nargs="?")
    p.add_argument("--image", type=Path, default=Path("deviltalk-homes.img"))
    args = p.parse_args()
    if bool(args.name) != bool(args.destination):
        p.error("Supply both the report name and destination, or neither to list")
    try:
        require(args.image.is_file() and args.image.stat().st_size == 2*SIZE, "Expected a 2 MiB home image")
        image = args.image.read_bytes()
        if args.name:
            print("SHA-256", export(image, args.role, args.name, args.destination))
        else:
            for name in sorted(reports(image, args.role)):
                print(name)
    except (OSError, ValueError) as exc:
        p.error(str(exc))


if __name__ == "__main__":
    main()
