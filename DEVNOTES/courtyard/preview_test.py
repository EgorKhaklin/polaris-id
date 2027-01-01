# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Local checks for the device viewer. Run with POLARIS_SITE set to the published tree."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import preview


class PreviewTest(unittest.TestCase):
    def test_guide_urls_match_their_canonical_paths(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            guides = ("eu-wallet-python", "over-18-without-name", "post-quantum-signature")
            for name in (*guides, "404"):
                (root / f"{name}.html").write_text(name)
            entries, _ = preview.catalog(root)
            for name in guides:
                self.assertEqual(preview.lookup(entries, name), (root / f"{name}.html", 200))
            self.assertEqual(preview.lookup(entries, "unlisted"), (root / "404.html", 404))

    def test_only_catalogued_files_are_served(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("index.html", "404.html", "privacy.html", "contact.html", "intro.mp4"):
                (root / name).write_text(name)
            entries, revision = preview.catalog(root)
            self.assertEqual(preview.lookup(entries, ""), (root / "index.html", 200))
            self.assertEqual(preview.lookup(entries, "privacy"), (root / "privacy.html", 200))
            self.assertEqual(preview.lookup(entries, "contact"), (root / "contact.html", 200))
            self.assertEqual(preview.lookup(entries, "intro.mp4"), (root / "intro.mp4", 200))
            (root / "next.html").write_text("new")
            (root / "link.html").symlink_to("privacy.html")
            missing = (root / "404.html", 404)
            self.assertEqual(preview.lookup(entries, "next.html"), missing)
            newer, stamp = preview.catalog(root)
            self.assertNotEqual(revision, stamp)
            self.assertEqual(preview.lookup(newer, "next.html"), (root / "next.html", 200))
            self.assertEqual(preview.lookup(newer, "link.html"), missing)
            (root / "intro.mp4").unlink()
            self.assertEqual(preview.lookup(newer, "intro.mp4"), missing)
            self.assertEqual(preview.lookup(newer, "absent"), missing)

    def test_media_ranges(self):
        self.assertEqual(preview.interval("bytes=0-1", 1000), (0, 2))
        self.assertEqual(preview.interval("bytes=-48", 1000), (952, 1000))
        self.assertEqual(preview.interval("bytes=800-", 1000), (800, 1000))
        self.assertEqual(preview.interval("bytes=750-1250", 1000), (750, 1000))
        self.assertIsNone(preview.interval("bytes=-", 1000))
        self.assertIsNone(preview.interval("bytes=0-2,5-8", 1000))
        self.assertIsNone(preview.interval("bytes=" + "1" * 30 + "-", 1000))


if __name__ == "__main__":
    unittest.main()
