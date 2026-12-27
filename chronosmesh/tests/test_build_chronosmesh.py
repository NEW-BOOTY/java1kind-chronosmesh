# Copyright © 2026 Devin B. Royal. All Rights Reserved.
"""Generator tests: fresh materialization, overwrite guard, --check."""
import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GENERATOR = ROOT / "build_chronosmesh.py"


def run(*args):
    return subprocess.run([sys.executable, str(GENERATOR), *args],
                          capture_output=True, text=True)


class TestGenerator(unittest.TestCase):
    def test_fresh_force_and_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "chronosmesh"
            result = run("--out-dir", str(out))
            self.assertEqual(result.returncode, 0, result.stderr)
            for expected in (
                "proto/chronos_mesh.proto",
                "chronos-sidecar/src/main.rs",
                "verifier/merkle.go",
                "verifier/http_api_test.go",
                "billing-consumer/main.go",
                "compose.yaml",
                "Dockerfile.sidecar",
                "Dockerfile.verifier",
                "billing-consumer/Dockerfile",
                "build_chronosmesh.py",
                "MANIFEST.sha256",
            ):
                self.assertTrue((out / expected).is_file(), expected)
            # The generated generator is byte-identical to this one.
            self.assertEqual((out / "build_chronosmesh.py").read_bytes(),
                             GENERATOR.read_bytes())
            # Copyright top and bottom on source files.
            proto = (out / "proto/chronos_mesh.proto").read_text()
            self.assertTrue(proto.startswith("/* * Copyright © 2026 Devin B. Royal."))
            self.assertTrue(proto.rstrip().endswith("All Rights Reserved. */"))
            # Manifest verifies.
            self.assertEqual(run("--out-dir", str(out), "--check").returncode, 0)
            # Re-run without --force over identical tree is a no-op success.
            self.assertEqual(run("--out-dir", str(out)).returncode, 0)
            # A locally modified file blocks overwrite without --force...
            target = out / "README.md"
            target.write_text(target.read_text() + "\nlocal edit\n")
            blocked = run("--out-dir", str(out))
            self.assertNotEqual(blocked.returncode, 0)
            self.assertIn("--force", blocked.stderr + blocked.stdout)
            # ...and --check now reports the tamper.
            self.assertNotEqual(run("--out-dir", str(out), "--check").returncode, 0)
            # --force restores it.
            self.assertEqual(run("--out-dir", str(out), "--force").returncode, 0)
            self.assertEqual(run("--out-dir", str(out), "--check").returncode, 0)
            # Manifest hashes are real.
            for line in (out / "MANIFEST.sha256").read_text().splitlines():
                digest, rel = line.split("  ", 1)
                actual = hashlib.sha256((out / rel).read_bytes()).hexdigest()
                self.assertEqual(digest, actual, rel)


if __name__ == "__main__":
    unittest.main()
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
