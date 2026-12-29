"""Streaming and offline DevilTalk audit monitor. Train a transition model on a trusted boot."""
import argparse
from collections import Counter
import math
from pathlib import Path
import runpy
import struct

verifier = runpy.run_path(str(Path(__file__).with_name("check-images.py")))
launches, Chain = verifier["launches"], verifier["Chain"]
NAMES = "unknown boot start denied killed grant revoke sandbox auth-fail secret-read bad-pointer exit focus reap image-1 image-2 image-3 image-4 service session files network".split()


def events(path):
    data = path.read_bytes()
    # QEMU may still be emitting the final line.
    lines = data[:data.rfind(b"\n") + 1].decode("ascii").splitlines()
    list(launches(lines))  # verify sequence, SHA-256 chain and image ordering
    result = []
    for line in lines:
        fields = line.split()
        if fields and fields[0] == "DT1":
            result.append(tuple(map(int, fields[1:6])))
    if not result or result[0][2] != 1:
        raise ValueError("Expected a complete DT1 stream starting at boot")
    return result


def symbol(row):
    kind, arg = row[2], row[4]
    # Ignore thread IDs, address values, image hashes, ticks and other high
    # cardinality fields. Keep cause codes, permissions and operations.
    return kind, arg if kind in (2, 3, 4, 12, 18, 19, 21) else 0


class Model:
    """First-order Markov model with additive smoothing and an unknown bucket."""
    def __init__(self, rows):
        states = list(map(symbol, rows))
        self.vocab = set(states)
        self.pairs = Counter(zip(states, states[1:]))
        self.totals = Counter(states[:-1])

    def score(self, before, current):
        a, b = symbol(before), symbol(current)
        p = (self.pairs[a, b] + 0.25) / (self.totals[a] + 0.25 * (len(self.vocab) + 1))
        return -math.log2(p)


def analyze(rows, model=None):
    for i, row in enumerate(rows):
        seq, tick, kind, tid, arg = row
        name = NAMES[kind] if 0 <= kind < len(NAMES) else f"kind-{kind}"
        warning = kind in (3, 4, 8, 10) or (kind == 19 and arg == 3) or (kind == 21 and arg == 5)
        score = model.score(rows[i - 1], row) if model and i else None
        if score is not None and score >= 6:
            label = "unusual"
        else:
            label = "review" if warning else ""
        yield seq, tick, f"t{tid}", name, "-" if score is None else f"{score:.2f}", label


class Live:
    """Incremental append reader. Stop on rotation instead of joining boots."""
    def __init__(self):
        self.chain = Chain()
        self.previous = None
        self.position = 0
        self.identity = None

    def poll(self, path, model=None):
        import os
        with path.open("rb") as source:
            info = os.fstat(source.fileno())
            identity = info.st_dev, info.st_ino
            if self.identity is not None and (identity != self.identity or info.st_size < self.position):
                raise ValueError("Capture rotated or truncated. Restart for the new boot.")
            self.identity = identity
            source.seek(self.position)
            while True:
                raw = source.readline(4097)
                if len(raw) > 4096:
                    raise ValueError("oversize serial line")
                if not raw.endswith(b"\n"):
                    break
                event, _ = self.chain.accept(raw.decode("ascii"))
                self.position = source.tell()
                if event is None:
                    continue
                if self.previous is None and event[2] != 1:
                    raise ValueError("Expected a BOOT event first")
                adjacent = [self.previous, event] if self.previous else [event]
                self.previous = event
                yield list(analyze(adjacent, model))[-1]


def follow(path, model):
    import time
    live = Live()
    try:
        while True:
            for event in live.poll(path, model):
                print(*event, flush=True)
            time.sleep(.25)
    except KeyboardInterrupt:
        live.chain.finish()
        print(live.chain.expected, "complete DT1 entries checked")


def gui(path, model):
    import tkinter as tk
    from tkinter import ttk
    root = tk.Tk()
    root.title("DevilTalk   /   Audit monitor")
    root.geometry("900x550")
    root.configure(bg="#101923")
    title = tk.Label(root, bg="#101923", fg="#8bf5d0", font=("Consolas", 15, "bold"))
    title.pack(anchor="w", padx=20, pady=15)
    frame = ttk.Frame(root)
    frame.pack(fill="both", expand=True, padx=20, pady=(0, 16))
    columns = ("Sequence", "Ticks", "Thread", "Event", "Bits", "Flag")
    table = ttk.Treeview(frame, columns=columns, show="headings")
    for col in columns:
        table.heading(col, text=col)
        table.column(col, width=120, anchor="center")
    table.tag_configure("review", background="#ffedcc", foreground="#4c2f07")
    table.tag_configure("unusual", background="#fcd5d8", foreground="#612126")
    scroll = ttk.Scrollbar(frame, command=table.yview)
    table.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right", fill="y")
    table.pack(fill="both", expand=True)
    previous = None

    def refresh():
        nonlocal previous
        try:
            stamp = path.stat().st_mtime_ns
            if stamp != previous:
                rows = events(path)
                data = list(analyze(rows, model))
                table.delete(*table.get_children())
                for row in reversed(data[-500:]):
                    table.insert("", "end", values=row, tags=(row[-1],))
                mode = "model + rules" if model else "rules only"
                title.config(text=f"{len(data)} live entries    /    chain consistent    /    {mode}", fg="#8bf5d0")
                previous = stamp
        except (OSError, ValueError, struct.error) as exc:
            table.delete(*table.get_children())
            title.config(text=str(exc)[:84], fg="#ffb8b8")
            previous = None
        root.after(2000, refresh)

    refresh()
    root.mainloop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path, nargs="?", default=Path("serial.log"))
    parser.add_argument("--baseline", type=Path, help="previous trusted DT1 capture")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--gui", action="store_true")
    modes.add_argument("--follow", action="store_true", help="check new serial records until Ctrl+C")
    args = parser.parse_args()
    try:
        if args.baseline and args.baseline.resolve() == args.log.resolve():
            parser.error("Use a separate baseline capture")
        trained = Model(events(args.baseline)) if args.baseline else None
        if args.follow:
            follow(args.log, trained)
        elif args.gui:
            gui(args.log, trained)
        else:
            rows = events(args.log)
            for entry in analyze(rows, trained):
                if entry[-1]:
                    print(*entry)
            print(len(rows), "DT1 entries checked;", "model + rules" if trained else "rules only")
    except (OSError, ValueError, struct.error) as exc:
        parser.error(str(exc))
