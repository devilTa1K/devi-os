import importlib.util
import io
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dpm
import feed


class Store(unittest.TestCase):
    def test_desktop_header(self):
        for name in ("devil-code","devil-paint"):
            data = (dpm.ROOT/"store"/(name+"-2.dapp")).read_bytes()
            self.assertEqual(dpm.inspect(data), (name,2))
            self.assertEqual(dpm.HEADER.unpack_from(data)[3],3072)
            with self.assertRaises(ValueError):
                dpm.pack(name,2,data[32:],gui=True,desktop=True)

    @unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional Store sync")
    def test_feed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            shutil.copytree(dpm.ROOT/"store",root/"store")
            blob=(root/"store/release.feed").read_bytes()
            self.assertNotIn("memo",dpm.collect(root)[0])
            with patch("urllib.request.build_opener") as opener:
                opener.return_value.open.return_value=io.BytesIO(blob)
                feed.sync(feed.URL,root)
                with self.assertRaises(ValueError):
                    feed.sync("http://example.com",root)
            self.assertIn("memo",dpm.collect(root)[0])
            self.assertEqual(dpm.catalog(root)[:8],b"DTCAT002")
            with self.assertRaises(ValueError):
                feed.accept(blob[:-1]+b"!",root)
            self.assertEqual(feed.cached(root)[0],1)
            key=feed.crypto().Ed25519PrivateKey.generate()
            with self.assertRaises(ValueError):
                feed.accept(feed.publish(key,[root/"store/count-1.dapp"],2),root)
            (root/"dpm-local/release.feed").unlink()
            from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
            (root/"store/feed.pub").write_text(key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex())
            paths=[root/"store/count-1.dapp"]
            feed.accept(feed.publish(key,paths,3),root)
            with self.assertRaises(ValueError):
                feed.accept(feed.publish(key,paths,2),root)
