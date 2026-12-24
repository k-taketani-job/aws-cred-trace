"""Focused tests; no Go installation or network needed for synthetic fixtures."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from package_release import (
    create_archive, embedded_modules, license_sources, json_stream, required_license_files,
    sha256, verify_required_licenses,
)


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
        own, deps, settings, go_version = embedded_modules(sample)
        self.assertEqual(own, "example.org/own")
        self.assertEqual(deps, {("example.org/dep", "v1.0.0")})
        self.assertEqual(settings["GOOS"], "linux")
        self.assertEqual(go_version, "go1.26.12")
        self.assertEqual(list(json_stream('{"a":1}\n{"b":2}\n')), [{"a": 1}, {"b": 2}])

    def test_reviewed_licenses_reject_missing_or_modified_files(self):
        required = list(required_license_files("go1.26.12", {("example.org/dep", "v1.0.0")}, {
            "go1.26.12": {"LICENSE": sha256(b"go")},
            "example.org/dep@v1.0.0": {"NOTICE.txt": sha256(b"notice")},
            "example.org/windows-only@v1.0.0": {"LICENSE": sha256(b"windows")},
        }))
        files = {
            "third-party/go/LICENSE": b"go",
            "third-party/go/src/runtime/LICENSE": b"subpackage license",
            "third-party/example.org/dep@v1.0.0/NOTICE.txt": b"notice",
        }
        verify_required_licenses(files, required)
        for path, _ in required:
            with self.subTest(path=path):
                missing = dict(files)
                del missing[path]
                with self.assertRaisesRegex(ValueError, "missing required license"):
                    verify_required_licenses(missing, required)
                with self.assertRaisesRegex(ValueError, "license digest mismatch"):
                    verify_required_licenses({**files, path: b"changed"}, required)

    def test_unreviewed_component_rejected(self):
        with self.assertRaisesRegex(ValueError, "unreviewed license inventory"):
            list(required_license_files("go1.26.12", {("example.org/dep", "v2.0.0")}, {
                "go1.26.12": {"LICENSE": sha256(b"go")},
            }))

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
