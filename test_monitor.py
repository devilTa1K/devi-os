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
