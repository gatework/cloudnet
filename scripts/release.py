"""Publish the immutable, tested CLI archives produced by main-branch CI."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from package import MODULE_TAG_PREFIXES, ROOT, STABLE, checksum, locked_modules, verify, version


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True).strip()


def published_commit(repo, tag):
    obj = json.loads(gh("api", f"repos/{repo}/git/ref/tags/{tag}"))["object"]
    # A lightweight tag names a commit directly. Annotated tags name tag objects.
    while obj["type"] == "tag":
        obj = json.loads(gh("api", f"repos/{repo}/git/tags/{obj['sha']}"))["object"]
    if obj["type"] != "commit":
        raise ValueError(f"published tag {tag} does not identify a commit")
    return obj["sha"]


def verify_module_tags(repo, revision):
    for module, required in locked_modules(revision).items():
        tag = MODULE_TAG_PREFIXES[module] + required
        commit = published_commit(repo, tag)
        # Full checkout history lets us verify provenance without fetching or changing refs.
        result = subprocess.run(["git", "-C", ROOT, "merge-base", "--is-ancestor", commit, revision])
        if result.returncode == 1:
            raise ValueError(f"published dependency tag {tag} is outside the CLI commit's history")
        result.check_returncode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-only", action="store_true", help="verify main CI assets without publishing")
    args = parser.parse_args()
    repo = os.environ["GITHUB_REPOSITORY"]
    v = version()
    tag = "cli/" + v
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    verify_module_tags(repo, sha)
    if not args.verify_only:
        if os.environ["RELEASE_TAG"] != tag:
            raise ValueError("CLI tag must match VERSION")
        if published_commit(repo, tag) != sha:
            raise ValueError("checkout differs from the release tag")

    runs = json.loads(gh("run", "list", "--repo", repo, "--workflow", "ci.yml", "--branch", "main",
                         "--commit", sha, "--status", "success", "--limit", "100",
                         "--json", "databaseId,event,headBranch,headSha,url"))
    run = next((r for r in runs if r["headSha"] == sha and r["headBranch"] == "main" and
                r["event"] in ("push", "workflow_dispatch")), None)
    if not run:
        raise ValueError("no successful main CI for this commit; rerun main CI first")

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "candidate"
        gh("run", "download", str(run["databaseId"]), "--repo", repo, "--name", "cloudnet-" + sha, "--dir", path)
        verify(path, v, sha)
        if args.verify_only:
            print(f"Verified {v} archives for {sha} from {run['url']}")
            return
        # Listing includes drafts. Authentication or API failures propagate.
        pages = json.loads(gh("api", "--paginate", "--slurp", f"repos/{repo}/releases?per_page=100"))
        releases = [release for page in pages for release in page]
        existing = next((r for r in releases if r["tag_name"] == tag), None)
        if existing is None:
            changes = (ROOT / "CHANGELOG.md").read_text().split("## " + v + "\n", 1)[1].split("\n## ", 1)[0].strip()
            notes = Path(tmp) / "notes.md"
            notes.write_text(changes + f"\n\n[Verified CI run]({run['url']}) · Commit `{sha}`\n")
            gh("release", "create", tag, "--repo", repo, "--verify-tag", "--draft",
               "--title", "cloudnet " + v, "--notes-file", notes)
        metadata = json.loads(gh("release", "view", tag, "--repo", repo, "--json", "isDraft,assets"))
        expected = {p.name for p in path.iterdir()}
        for asset in metadata["assets"]:
            name = asset["name"]
            if name not in expected or asset["digest"] != "sha256:" + checksum(path / name):
                raise ValueError("existing release asset differs from CI: " + name)
        missing = expected - {a["name"] for a in metadata["assets"]}
        if missing:
            if not metadata["isDraft"]:
                raise ValueError("published release is missing assets")
            gh("release", "upload", tag, "--repo", repo, *(path / n for n in sorted(missing)))
        downloaded = Path(tmp) / "downloaded"
        gh("release", "download", tag, "--repo", repo, "--dir", downloaded)
        verify(downloaded, v, sha)
        if (downloaded / "SHA256SUMS").read_bytes() != (path / "SHA256SUMS").read_bytes():
            raise ValueError("release download differs from main CI")
        if metadata["isDraft"]:
            newer = [r["tag_name"].removeprefix("cli/") for r in releases if not r["draft"] and not r["prerelease"]]
            number = lambda value: tuple(map(int, STABLE.fullmatch(value).groups()))
            latest = not any(STABLE.fullmatch(n) and number(n) > number(v) for n in newer)
            gh("release", "edit", tag, "--repo", repo, "--draft=false", "--latest=" + str(latest).lower())
        published = json.loads(gh("release", "view", tag, "--repo", repo, "--json", "isDraft,isPrerelease,url"))
        if published["isDraft"] or published["isPrerelease"]:
            raise ValueError("stable release publication was not confirmed")
        print(published["url"])


if __name__ == "__main__":
    main()
