#!/usr/bin/env python3
"""
Resolves DRAKVUF commits to main heights and main heights to commits.

The main height is what a DRAKVUF engine reports in its version header
(tklengyel/drakvuf#1930): the number of commits in the history of the
merge-base of the built commit with main (git rev-list --count). Along the
first-parent history of main it grows with every commit, so there each height
belongs to exactly one commit. DRAKVUF Sandbox pins the minimum engine
(MINIMUM_DRAKVUF_MAIN_HEIGHT, MINIMUM_DRAKVUF_COMMIT_HASH) and standard feature
flags (min_height, min_commit) with such pairs, in drakrun/lib/drakvuf_compat.py.

Commands:
  height <commit>          main height that DRAKVUF built from <commit> reports
  commit <height>          first-parent main commit with this main height
  check <height> <commit>  <commit> (full hash) is on the first-parent history
                           of main and has this main height
  check-sandbox            "check" for the minimum DRAKVUF engine and every
                           standard feature flag of this DRAKVUF Sandbox tree (CI)

The DRAKVUF repository is --repo (a clone with the main branch: origin/main,
else main; or --main-ref). Without --repo, the history of tklengyel/drakvuf main
is cloned to a temporary directory (commits only, no trees or blobs). Missing
objects are never fetched implicitly (GIT_NO_LAZY_FETCH=1).

Exit status: 0 on success, 1 when a check fails or a value can't be resolved,
2 on usage errors.
"""

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple

DRAKVUF_URL = "https://github.com/tklengyel/drakvuf.git"
SANDBOX_ROOT = Path(__file__).resolve().parent.parent


class ResolveError(Exception):
    pass


class MainHistory:
    def __init__(self, repo: str, main_ref: Optional[str] = None):
        self.repo = repo
        refs = [main_ref] if main_ref else ["origin/main", "main"]
        for ref in refs:
            commit = self._try_rev_parse(ref)
            if commit is not None:
                self.main_ref = ref
                self.main = commit
                break
        else:
            raise ResolveError(
                f"No main branch ({' or '.join(refs)}) in the repository {repo}"
            )
        self._first_parent: Optional[List[str]] = None
        self._first_parent_set: Optional[set] = None
        self._heights = {}

    def _git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        env = dict(os.environ, GIT_NO_LAZY_FETCH="1")
        proc = subprocess.run(
            ["git", "-C", self.repo, *args],
            capture_output=True,
            text=True,
            env=env,
        )
        if check and proc.returncode != 0:
            raise ResolveError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
        return proc

    def _try_rev_parse(self, rev: str) -> Optional[str]:
        proc = self._git(
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            rev + "^{commit}",
            check=False,
        )
        out = proc.stdout.strip()
        return out if proc.returncode == 0 and out else None

    def rev_parse(self, rev: str) -> str:
        commit = self._try_rev_parse(rev)
        if commit is None:
            raise ResolveError(
                f"{rev} is not a commit in the repository {self.repo} "
                "(fetch it first if it is not on main)"
            )
        return commit

    def count(self, commit: str) -> int:
        if commit not in self._heights:
            out = self._git("rev-list", "--count", commit).stdout
            self._heights[commit] = int(out.strip())
        return self._heights[commit]

    def first_parent(self) -> List[str]:
        """First-parent history of main, oldest first."""
        if self._first_parent is None:
            out = self._git("rev-list", "--first-parent", "--reverse", self.main).stdout
            self._first_parent = out.split()
            self._first_parent_set = set(self._first_parent)
        return self._first_parent

    def is_first_parent(self, commit: str) -> bool:
        self.first_parent()
        return commit in self._first_parent_set

    def height(self, rev: str) -> Tuple[str, int, str]:
        """(full hash, main height, where the commit is relative to main)."""
        commit = self.rev_parse(rev)
        proc = self._git("merge-base", commit, self.main, check=False)
        merge_base = proc.stdout.strip()
        if proc.returncode != 0 or not merge_base:
            raise ResolveError(f"{commit} has no common history with {self.main_ref}")
        if self.is_first_parent(commit):
            where = f"on the first-parent history of {self.main_ref}"
        elif merge_base == commit:
            where = (
                f"on {self.main_ref}, but merged from a branch (not first-parent): "
                "a newer engine of the same height does not have to contain it"
            )
        else:
            where = f"not on {self.main_ref}, merge-base with it is {merge_base}"
        return commit, self.count(merge_base), where

    def commit(self, height: int) -> str:
        """First-parent main commit with this main height."""
        history = self.first_parent()
        # Heights grow strictly along the first-parent history: binary search
        # for the first commit with a main height >= height
        index, end = 0, len(history)
        while index < end:
            middle = (index + end) // 2
            if self.count(history[middle]) < height:
                index = middle + 1
            else:
                end = middle
        if index < len(history) and self.count(history[index]) == height:
            return history[index]
        tip_height = self.count(history[-1])
        if height > tip_height:
            raise ResolveError(
                f"Main height {height} is above the tip of {self.main_ref}: "
                f"{history[-1]} has {tip_height}"
            )
        lower = history[index - 1] if index > 0 else None
        upper = history[index]
        raise ResolveError(
            f"No first-parent commit of {self.main_ref} has main height {height} "
            "(a merge adds more than one commit): "
            + (f"{lower} has {self.count(lower)}, " if lower else "")
            + f"{upper} has {self.count(upper)}"
        )

    def check(self, height: int, commit: str) -> List[str]:
        """Errors that make (height, commit) not a valid pinned pair."""
        full = self._try_rev_parse(commit)
        if full is None:
            return [f"{commit} is not a commit in the repository {self.repo}"]
        if full != commit:
            return [f"{commit} must be given as the full commit hash ({full})"]
        if not self.is_first_parent(full):
            return [
                f"{full} is not on the first-parent history of {self.main_ref} "
                "(use the commit that merged it into main)"
            ]
        actual = self.count(full)
        if actual != height:
            return [
                f"main height is {height}, but the main height of {full} is {actual}"
            ]
        return []


def sandbox_pairs(warnings: List[str]) -> List[Tuple[str, int, str]]:
    """(name, height, commit) pairs pinned in this DRAKVUF Sandbox tree."""
    sys.path.insert(0, str(SANDBOX_ROOT))
    from drakrun.lib import drakvuf_compat, feature_flags

    minimum_height = drakvuf_compat.MINIMUM_DRAKVUF_MAIN_HEIGHT
    pairs = [
        (
            "MINIMUM_DRAKVUF_MAIN_HEIGHT/MINIMUM_DRAKVUF_COMMIT_HASH",
            minimum_height,
            drakvuf_compat.MINIMUM_DRAKVUF_COMMIT_HASH,
        )
    ]
    for definition in drakvuf_compat.FLAGS:
        if isinstance(definition, feature_flags.StandardFeatureFlag):
            name = f"Feature flag {definition.flag.value}"
            pairs.append((name, definition.min_height, definition.min_commit))
            if definition.min_height <= minimum_height:
                warnings.append(
                    f"{name}: min_height {definition.min_height} is not above "
                    f"MINIMUM_DRAKVUF_MAIN_HEIGHT {minimum_height}, so the flag "
                    "is always active and can be removed"
                )
    return pairs


def report(kind: str, message: str) -> None:
    # Annotations in GitHub Actions, plain messages elsewhere
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::{kind}::{message}")
    else:
        print(f"{kind}: {message}", file=sys.stderr)


def run(args: argparse.Namespace, repo: str) -> int:
    history = MainHistory(repo, args.main_ref)
    if args.command == "height":
        commit, height, where = history.height(args.commit)
        print(height)
        print(f"{commit}: main height {height}, {where}", file=sys.stderr)
        return 0
    if args.command == "commit":
        print(history.commit(args.height))
        return 0
    if args.command == "check":
        errors = history.check(args.height, args.commit)
        for error in errors:
            report("error", error)
        if not errors:
            print(f"OK: main height of {args.commit} is {args.height}")
        return 1 if errors else 0
    # check-sandbox
    errors: List[str] = []
    warnings: List[str] = []
    for name, height, commit in sandbox_pairs(warnings):
        pair_errors = history.check(height, commit)
        errors.extend(f"{name}: {error}" for error in pair_errors)
        if not pair_errors:
            print(f"OK: {name}: main height of {commit} is {height}")
    for warning in warnings:
        report("warning", warning)
    for error in errors:
        report("error", error)
    return 1 if errors else 0


def positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--repo", help="DRAKVUF repository with the main branch")
    parser.add_argument(
        "--main-ref", help="main branch ref (default: origin/main, else main)"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    height = commands.add_parser("height", help="commit -> main height")
    height.add_argument("commit")
    commit = commands.add_parser("commit", help="main height -> commit")
    commit.add_argument("height", type=positive_int)
    check = commands.add_parser("check", help="check a (height, commit) pair")
    check.add_argument("height", type=positive_int)
    check.add_argument("commit")
    commands.add_parser("check-sandbox", help="check the pairs pinned in this tree")
    args = parser.parse_args(argv)

    try:
        if args.repo:
            return run(args, args.repo)
        with tempfile.TemporaryDirectory(prefix="drakvuf-main-") as tmp:
            repo = os.path.join(tmp, "drakvuf.git")
            print(f"Cloning the main history of {DRAKVUF_URL}...", file=sys.stderr)
            clone = subprocess.run(
                [
                    "git",
                    "clone",
                    "--quiet",
                    "--bare",
                    "--filter=tree:0",
                    "--single-branch",
                    "--branch",
                    "main",
                    DRAKVUF_URL,
                    repo,
                ],
            )
            if clone.returncode != 0:
                report("error", f"Could not clone {DRAKVUF_URL}")
                return 1
            return run(args, repo)
    except ResolveError as e:
        report("error", str(e))
        return 1


if __name__ == "__main__":
    sys.exit(main())
