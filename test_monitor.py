import tempfile
from pathlib import Path
import unittest
from monitor import events, analyze, Model
from test_images import stream


class Monitor(unittest.TestCase):
    def test_novel_events(self):
        rows = [(i, i, 12, 20, 1) for i in range(200)]
        model = Model(rows)
        sample = rows + [(200, 200, 8, 0, 1)]
        result = list(analyze(sample, model))
        self.assertEqual(result[-2][-1], "")
        self.assertEqual(result[-1][-1], "unusual")
        self.assertEqual(list(analyze(sample))[-1][-1], "review")

    def test_log_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "serial.log"
            data = "\n".join(stream([(1, 0, 0), (19, 0, 3)])) + "\nDT1 2"
            p.write_text(data)
            self.assertEqual(len(events(p)), 2)
            p.write_text(data.replace(" 19 ", " 18 "))
            with self.assertRaises(ValueError):
                events(p)

    def test_follow_partial_and_corrupt(self):
        from monitor import Live
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "serial.log"
            first, second, third = list(stream([(1, 0, 0), (21, 0, 5), (19, 0, 3)]))
            live = Live()
            p.write_bytes((first + "\n" + second[:12]).encode())
            self.assertEqual(len(list(live.poll(p))), 1)
            self.assertEqual(list(live.poll(p)), [])
            with p.open("ab") as f:
                f.write((second[12:] + "\n").encode())
            self.assertEqual(list(live.poll(p))[0][-1], "review")
            with p.open("ab") as f:
                f.write((third.replace(" 19 ", " 18 ") + "\n").encode())
            with self.assertRaisesRegex(ValueError, "wrong hash"):
                list(live.poll(p))
            p.write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "truncated"):
                list(live.poll(p))

    def test_follow_long_capture(self):
        from monitor import Live
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "serial.log"
            p.write_text("\n".join(stream([(1, 0, 0)] + [(20, 0, n) for n in range(5000)])) + "\n")
            live = Live()
            self.assertEqual(sum(1 for _ in live.poll(p)), 5001)
            self.assertEqual(live.position, p.stat().st_size)
            self.assertEqual(list(live.poll(p)), [])
