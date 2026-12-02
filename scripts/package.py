"""Build or verify the four release archives for one Git revision."""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
PLATFORMS = [(osname, arch) for osname in ("darwin", "linux") for arch in ("amd64", "arm64")]
STABLE = re.compile(r"v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)")
CORE = "github.com/gatework/cloudnet"
CLI = CORE + "/cli"
MODULE_TAG_PREFIXES = {CORE: "", CORE + "/providers/aliyun": "providers/aliyun/"}


def version():
    value = (ROOT / "VERSION").read_text().strip()
    if not STABLE.fullmatch(value):
        raise ValueError("VERSION must contain a stable semantic version")
    return value


def checksum(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def filename(v, system, arch):
    return f"cloudnet_{v}_{system}_{arch}.tar.gz"


def locked_modules(revision):
    """Read the CLI requirements from the release commit, including independent module versions."""
    content = subprocess.check_output(["git", "-C", ROOT, "show", revision + ":cli/go.mod"])
    with tempfile.TemporaryDirectory() as tmp:
        modfile = Path(tmp) / "go.mod"
        modfile.write_bytes(content)
        manifest = json.loads(subprocess.check_output(
            ["go", "mod", "edit", "-json", modfile], cwd=tmp, env=dict(os.environ, GOWORK="off")))
    requirements = {r["Path"]: r["Version"] for r in manifest["Require"]}
    for module in MODULE_TAG_PREFIXES:
        if module not in requirements:
            raise ValueError(f"{revision}:cli/go.mod is missing the requirement for {module}")
    return {module: requirements[module] for module in MODULE_TAG_PREFIXES}


def verify_binary(path, v, revision, system, arch, locks):
    data = json.loads(subprocess.check_output(["go", "version", "-m", "-json", path]))
    settings = {item["Key"]: item["Value"] for item in data["Settings"]}
    expected = {"GOOS": system, "GOARCH": arch, "CGO_ENABLED": "0",
                "vcs.revision": revision, "vcs.modified": "false"}
    if any(settings.get(k) != x for k, x in expected.items()):
        raise ValueError(f"incorrect build settings for {system}/{arch}")
    if (data["Path"], data["Main"]["Path"], data["Main"]["Version"]) != (CLI + "/cmd/cloudnet", CLI, v):
        raise ValueError("incorrect CLI module or version")
    if any(d.get("Replace") for d in data["Deps"]):
        raise ValueError("release binary contains a module replacement")
    built = {d["Path"]: d["Version"] for d in data["Deps"]}
    for module, required in locks.items():
        if built.get(module) != required:
            raise ValueError(f"{system}/{arch} requires {module}@{required}, found {built.get(module)}")


def verify(directory, v, revision):
    locks = locked_modules(revision)
    expected = {filename(v, s, a) for s, a in PLATFORMS}
    if {p.name for p in directory.iterdir()} != expected | {"SHA256SUMS"}:
        raise ValueError("unexpected release file set")
    manifest = "".join(f"{checksum(directory / n)}  {n}\n" for n in sorted(expected))
    if (directory / "SHA256SUMS").read_bytes() != manifest.encode():
        raise ValueError("release checksums differ")
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "cloudnet"
        for system, arch in PLATFORMS:
            with tarfile.open(directory / filename(v, system, arch), "r:gz") as archive:
                members = archive.getmembers()
                if len(members) != 1 or members[0].name != "cloudnet" or not members[0].isfile() or members[0].mode != 0o755:
                    raise ValueError("expected one executable named cloudnet")
                with archive.extractfile(members[0]) as src, binary.open("wb") as dest:
                    shutil.copyfileobj(src, dest)
            verify_binary(binary, v, revision, system, arch, locks)


def build(directory, v, revision):
    locks = locked_modules(revision)
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        source = work / "src"
        subprocess.run(["git", "clone", "--quiet", "--no-tags", "--no-checkout", ROOT, source], check=True)
        subprocess.run(["git", "-C", source, "checkout", "--quiet", "--detach", revision], check=True)
        # Main CI runs before the release tag exists. This clone-only tag gives
        # Go the exact module version that a later go install will record.
        subprocess.run(["git", "-C", source, "tag", "cli/" + v, revision], check=True)
        if (source / "VERSION").read_text().strip() != v:
            raise ValueError("VERSION differs from the committed release candidate")
        binary = work / "cloudnet"
        for system, arch in PLATFORMS:
            env = dict(os.environ, GOOS=system, GOARCH=arch, CGO_ENABLED="0",
                       GOWORK="off", GOFLAGS="-mod=readonly", GOTOOLCHAIN="local")
            subprocess.run(["go", "build", "-trimpath", "-buildvcs=true", "-ldflags=-s -w",
                            "-o", binary, "./cmd/cloudnet"], cwd=source / "cli", env=env, check=True)
            verify_binary(binary, v, revision, system, arch, locks)
            with (directory / filename(v, system, arch)).open("wb") as dst:
                with gzip.GzipFile(filename="", mode="wb", fileobj=dst, mtime=0) as gz:
                    with tarfile.open(fileobj=gz, mode="w") as archive, binary.open("rb") as src:
                        info = tarfile.TarInfo("cloudnet")
                        info.mode, info.size = 0o755, binary.stat().st_size
                        archive.addfile(info, src)
        names = sorted(filename(v, s, a) for s, a in PLATFORMS)
        (directory / "SHA256SUMS").write_text("".join(f"{checksum(directory / n)}  {n}\n" for n in names))
    verify(directory, v, revision)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", type=Path, metavar="DIRECTORY")
    args = parser.parse_args()
    sha = subprocess.check_output(["git", "-C", ROOT, "rev-parse", "HEAD"], text=True).strip()
    if args.verify:
        verify(args.verify, version(), sha)
    else:
        build(DIST, version(), sha)
