"""Package a Go release binary with the license texts of its dependency closure."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import zipfile

LICENSE_FILE = re.compile(r"^(LICENSE|LICENCE|NOTICE|COPYING|COPYRIGHT|PATENTS)([._-].*)?$", re.I)


def command(*args):
    return subprocess.check_output(args, text=True)


def json_stream(text):
    decoder = json.JSONDecoder()
    position = 0
    while position < len(text):
        while position < len(text) and text[position].isspace():
            position += 1
        if position < len(text):
            value, position = decoder.raw_decode(text, position)
            yield value


def license_sources(packages, goroot, own_module):
    """Return module/version coverage and exact upstream text paths.

    Inspect the package directory and every ancestor in the module (or Go root).
    This catches separately licensed subpackages and GOROOT vendor packages, not
    merely module-level license files. Never copy a file outside its root.
    """
    covered = set()
    files = {}
    for package in packages:
        directory = Path(package["Dir"]).resolve()
        mod = package.get("Module")
        if mod and mod.get("Main"):
            if mod["Path"] != own_module:
                raise ValueError("unexpected main module")
            continue
        if mod:
            if mod.get("Replace"):
                raise ValueError("replacement modules require a license review")
            name, version = mod["Path"], mod["Version"]
            root = Path(mod["Dir"]).resolve()
            covered.add((name, version))
            prefix = f"third-party/{name}@{version}"
        else:
            if not package.get("Goroot"):
                raise ValueError(f"unclassified package: {package['ImportPath']}")
            root = goroot
            prefix = "third-party/go"
        if not directory.is_relative_to(root):
            raise ValueError(f"package outside its license root: {package['ImportPath']}")
        visited = set()
        starts = [directory]
        for embedded in package.get("EmbedFiles", []):
            starts.append((directory / embedded).resolve().parent)
        found_license = False
        for start in starts:
            if not start.is_relative_to(root):
                raise ValueError("embedded file outside its license root")
            for ancestor in (start, *start.parents):
                if not ancestor.is_relative_to(root):
                    break
                if ancestor in visited:
                    continue
                visited.add(ancestor)
                for path in sorted(ancestor.iterdir()):
                    if not LICENSE_FILE.fullmatch(path.name) or not path.is_file():
                        continue
                    if not path.resolve().is_relative_to(root):
                        raise ValueError("license symlink outside its root")
                    data = path.read_bytes()
                    if not data:
                        raise ValueError("empty upstream license file")
                    if path.name.upper().startswith(("LICENSE", "LICENCE", "COPYING")):
                        found_license = True
                    archive_path = f"{prefix}/{path.relative_to(root).as_posix()}"
                    if archive_path in files and files[archive_path] != data:
                        raise ValueError("conflicting upstream license files")
                    files[archive_path] = data
        if not found_license:
            raise ValueError(f"no license found for {package['ImportPath']}")
    return covered, files


def embedded_modules(build_info):
    modules = set()
    settings = {}
    own_module = None
    for line in build_info.splitlines():
        fields = line.strip().split("\t")
        if fields[0] == "dep":
            modules.add((fields[1], fields[2]))
        elif fields[0] == "mod":
            own_module = fields[1]
        elif fields[0] == "build":
            key, _, value = fields[1].partition("=")
            settings[key] = value
        elif fields[0] == "=>":
            raise ValueError("replacement modules require a license review")
    if not own_module or not modules:
        raise ValueError("missing Go build module information")
    return own_module, modules, settings


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def create_archive(binary, output, files, build_info, linked):
    """Write and re-read the archive, validating every file before publication."""
    own_license = Path("LICENSE").read_bytes()
    if not own_license:
        raise ValueError("missing project license")
    records = {**files, "LICENSE": own_license, binary.name: binary.read_bytes()}
    records["BUILD-INFO.txt"] = build_info.encode()
    manifest = {
        "linked_modules": [{"path": name, "version": version} for name, version in sorted(linked)],
        "files": {path: sha256(data) for path, data in sorted(records.items())},
    }
    records["LICENSE-MANIFEST.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    if output.exists():
        raise ValueError("refusing to overwrite existing release archive")
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(records.items()):
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = ((0o100755 if name == binary.name else 0o100644) << 16)
            entry.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(entry, data)
    with zipfile.ZipFile(output) as archive:
        if archive.testzip() or sorted(archive.namelist()) != sorted(records):
            raise ValueError("archive integrity or file inventory mismatch")
        for name, data in records.items():
            if archive.read(name) != data:
                raise ValueError(f"archive content mismatch: {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if os.environ.get("CGO_ENABLED") != "0" or not all(os.environ.get(key) for key in ("GOOS", "GOARCH")):
        raise ValueError("use the same explicit CGO_ENABLED=0, GOOS and GOARCH as the binary build")
    build_info = command("go", "version", "-m", str(args.binary))
    own_module, linked, settings = embedded_modules(build_info)
    for key in ("GOOS", "GOARCH", "CGO_ENABLED"):
        if settings.get(key) != os.environ[key]:
            raise ValueError(f"binary build setting mismatch: {key}")
    packages = json_stream(command("go", "list", "-mod=readonly", "-deps", "-json", "."))
    covered, files = license_sources(packages, Path(command("go", "env", "GOROOT").strip()).resolve(), own_module)
    if not linked <= covered:
        raise ValueError(f"missing linked module license coverage: {sorted(linked - covered)}")
    if not any(path.startswith("third-party/go/") for path in files):
        raise ValueError("missing Go runtime license")
    create_archive(args.binary, args.output, files, build_info, linked)
    print(f"verified {args.output}: {len(linked)} linked modules, {len(files)} upstream license files")


if __name__ == "__main__":
    main()
