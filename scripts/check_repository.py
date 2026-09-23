#!/usr/bin/env python3
"""Check public boundaries and blob sizes in the Git index, not the workspace.

The staged .gitignore files are the publication policy. A file force-added past
that policy is an error, including private data, weights, local configuration,
and generated outputs. Reviewed bundle/results exceptions use the same policy
as normal Git operations. Untracked files and unstaged edits are never read.

This is not a content/secret scanner; CI runs a separate secret-scanning tool.
"""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile


DEFAULT_MAX_BYTES = 10 * 1024 * 1024
REGULAR_MODES = {b"100644", b"100755"}


class CheckError(ValueError):
    """The index cannot be checked completely and safely."""


def git(root, *args, input=None, env=None, allowed=(0,)):
    result = subprocess.run(
        ["git", "-C", os.fspath(root), *args],
        input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        check=False,
    )
    if result.returncode not in allowed:
        message = result.stderr.decode("utf-8", errors="replace").strip()
        raise CheckError(f"git {args[0]} failed: {message or result.returncode}")
    return result.stdout


def index_entries(root):
    """Return (mode, object ID, path) tuples using NUL-safe index output."""
    index_path = Path(os.fsdecode(git(root, "rev-parse", "--git-path", "index").removesuffix(b"\n")))
    if not index_path.is_absolute():
        index_path = root / index_path
    if not index_path.is_file():
        raise CheckError("Git index is missing; check a checkout with indexed files")

    entries = []
    conflicts = set()
    for record in git(root, "ls-files", "--stage", "-z").split(b"\0"):
        if not record:
            continue
        metadata, path_bytes = record.split(b"\t", 1)
        mode, oid, stage = metadata.split()
        path = os.fsdecode(path_bytes)
        if stage != b"0":
            conflicts.add(path)
        else:
            entries.append((mode, oid, path))
    if conflicts:
        raise CheckError("Unmerged index paths: " + ", ".join(repr(path) for path in sorted(conflicts)))
    if not entries:
        raise CheckError("Git index is empty; refusing a vacuous repository check")
    if not any(path == ".gitignore" for _, _, path in entries):
        raise CheckError("The root .gitignore publication policy must be indexed")
    return entries


def blob_sizes(root, entries):
    object_ids = list(dict.fromkeys(oid for _, oid, _ in entries))
    output = git(
        root, "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)",
        input=b"\n".join(object_ids) + b"\n",
    ).splitlines()
    if len(output) != len(object_ids):
        raise CheckError("Could not inspect every indexed object")
    sizes = {}
    for oid, line in zip(object_ids, output):
        fields = line.split()
        if len(fields) != 3 or fields[0] != oid or fields[1] != b"blob":
            raise CheckError(f"Missing or non-blob indexed object: {oid.decode('ascii')}")
        sizes[oid] = int(fields[2])
    return sizes


def ignored_index_paths(root, entries):
    """Evaluate only indexed ignore rules; disregard local/global exclusions.

    Materialize just .gitignore blobs in a disposable repository, never the
    indexed data/model files or anything from the surrounding dirty workspace.
    """
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    with tempfile.TemporaryDirectory(prefix="nta-boundaries-") as directory:
        isolated = Path(directory)
        git(isolated, "init", "--quiet", "--template=", env=env)
        for _, oid, path in entries:
            if Path(path).name != ".gitignore":
                continue
            destination = isolated / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(git(root, "cat-file", "blob", oid.decode("ascii")))
        output = git(
            isolated, "-c", f"core.excludesFile={os.devnull}",
            "check-ignore", "--no-index", "--stdin", "-z",
            input=b"\0".join(os.fsencode(path) for _, _, path in entries) + b"\0",
            env=env, allowed=(0, 1),
        )
        return [os.fsdecode(path) for path in output.split(b"\0") if path]


def check_repository(root, max_bytes=DEFAULT_MAX_BYTES):
    """Return indexed-file count and violations; raise on incomplete checks."""
    if max_bytes <= 0:
        raise CheckError("Maximum blob size must be positive")
    root = Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel").removesuffix(b"\n")))
    entries = index_entries(root)
    unsupported = [path for mode, _, path in entries if mode not in REGULAR_MODES]
    if unsupported:
        raise CheckError(
            "Only regular indexed files are supported (no symlinks/submodules): "
            + ", ".join(repr(path) for path in unsupported)
        )
    sizes = blob_sizes(root, entries)
    errors = [
        f"{path!r}: indexed blob is {sizes[oid]:,} bytes; limit is {max_bytes:,}"
        for _, oid, path in entries if sizes[oid] > max_bytes
    ]
    # Avoid materializing an unexpectedly huge policy file in the temporary tree.
    if any(Path(path).name == ".gitignore" and sizes[oid] > max_bytes for _, oid, path in entries):
        return len(entries), errors
    errors.extend(
        f"{path!r}: excluded by indexed .gitignore publication policy"
        for path in ignored_index_paths(root, entries)
    )
    return len(entries), errors


def positive_bytes(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer number of bytes") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer number of bytes")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--max-bytes", type=positive_bytes, default=DEFAULT_MAX_BYTES,
                        help="maximum size per indexed blob (default: 10485760, or 10 MiB)")
    args = parser.parse_args(argv)
    try:
        count, errors = check_repository(args.repo_root, args.max_bytes)
    except (CheckError, OSError) as exc:
        print(f"Repository check failed: {exc}", file=sys.stderr)
        return 1
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(f"Repository hygiene OK: {count} indexed files; {args.max_bytes:,}-byte blob limit.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
