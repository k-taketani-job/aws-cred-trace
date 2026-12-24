"""Focused tests; no Go installation or network needed for synthetic fixtures."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from package_release import create_archive, embedded_modules, license_sources, json_stream


class LicensingTests(unittest.TestCase):
    def test_nested_and_runtime_notices(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            module = root / "dep"
            package = module / "internal" / "singleflight"
            package.mkdir(parents=True)
            (module / "LICENSE").write_text("root license")
            (module / "NOTICE.txt").write_text("root notice")
            (package / "LICENSE").write_text("nested BSD license")
            goroot = root / "go"
            runtime = goroot / "src" / "runtime"
            runtime.mkdir(parents=True)
            (goroot / "LICENSE").write_text("Go license")
            (goroot / "PATENTS").write_text("Go patents")
            covered, files = license_sources([
                {"Dir": str(package), "ImportPath": "example.org/dep/internal/singleflight",
                 "Module": {"Path": "example.org/dep", "Version": "v1.2.3", "Dir": str(module)}},
                {"Dir": str(runtime), "ImportPath": "runtime", "Goroot": True},
            ], goroot, "example.org/own")
            self.assertEqual(covered, {("example.org/dep", "v1.2.3")})
            self.assertEqual(files["third-party/example.org/dep@v1.2.3/internal/singleflight/LICENSE"], b"nested BSD license")
            self.assertEqual(files["third-party/example.org/dep@v1.2.3/NOTICE.txt"], b"root notice")
            self.assertEqual(files["third-party/go/LICENSE"], b"Go license")
            self.assertEqual(files["third-party/go/PATENTS"], b"Go patents")

    def test_missing_license_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            module = Path(tmp)
            with self.assertRaisesRegex(ValueError, "no license"):
                license_sources([{"Dir": tmp, "ImportPath": "example.org/x",
                                  "Module": {"Path": "example.org/x", "Version": "v1.0.0", "Dir": tmp}}],
                                module, "example.org/own")

    def test_build_metadata(self):
        sample = "file: go1.26.12\n\tpath\texample.org/own\n\tmod\texample.org/own\t(devel)\n\tdep\texample.org/dep\tv1.0.0\th1:abc\n\tbuild\tGOOS=linux\n"
        own, deps, settings = embedded_modules(sample)
        self.assertEqual(own, "example.org/own")
        self.assertEqual(deps, {("example.org/dep", "v1.0.0")})
        self.assertEqual(settings["GOOS"], "linux")
        self.assertEqual(list(json_stream('{"a":1}\n{"b":2}\n')), [{"a": 1}, {"b": 2}])

    def test_archive_contains_exact_binary_licenses_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "tool"
            output = Path(tmp) / "tool.zip"
            binary.write_bytes(b"binary")
            with patch("package_release.Path.read_bytes", autospec=True) as read:
                read.side_effect = lambda p: b"MIT" if p == Path("LICENSE") else b"binary"
                create_archive(binary, output, {"third-party/go/LICENSE": b"BSD"}, "metadata", {("dep", "v1")})
            with zipfile.ZipFile(output) as archive:
                self.assertEqual(archive.read("LICENSE"), b"MIT")
                self.assertEqual(archive.read("tool"), b"binary")
                self.assertEqual(archive.read("third-party/go/LICENSE"), b"BSD")
                manifest = json.loads(archive.read("LICENSE-MANIFEST.json"))
                self.assertEqual(manifest["linked_modules"], [{"path": "dep", "version": "v1"}])
                self.assertIn("third-party/go/LICENSE", manifest["files"])
                self.assertEqual(archive.getinfo("tool").external_attr >> 16, 0o100755)


if __name__ == "__main__":
    unittest.main()
