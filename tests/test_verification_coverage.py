"""Every Rust root in the repository has a registered formatting, lint and test gate.

CI runs only what `.engineering/tests.yaml` registers. A crate that is missing there is checked by nobody
(the RDP worker once failed `cargo fmt --check` in CI because the local gate never covered it), so the registry
itself is checked. A Rust root is a Cargo.toml that is not a member of a workspace above it. Each root needs a
scenario that runs on pull requests and executes, on that root, `cargo fmt --check`,
`cargo clippy ... -- -D warnings` and `cargo test`.
"""

import os
import posixpath
import re
import tomllib
import unittest
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / ".engineering" / "tests.yaml"
SKIPPED_DIRECTORIES = {".git", "node_modules", "target", ".local"}
REQUIRED = {"fmt", "clippy", "test"}


def rust_roots(repo=REPO):
    manifests = []
    for base, directories, files in os.walk(repo):
        directories[:] = [name for name in directories if name not in SKIPPED_DIRECTORIES]
        if "Cargo.toml" in files:
            manifests.append(Path(base).relative_to(repo).as_posix())
    workspaces = [
        directory
        for directory in manifests
        if "workspace" in tomllib.loads((repo / directory / "Cargo.toml").read_text(encoding="utf-8"))
    ]
    return sorted(
        directory
        for directory in manifests
        if not any(
            workspace != directory and (directory + "/").startswith(workspace + "/")
            for workspace in workspaces
        )
    )


def gates(command):
    """Yield (directory, kind) for each cargo gate in a registered command, following `cd` across `&&` segments."""
    cwd = "."
    for segment in re.split(r"&&|\|\||;|\n", command):
        words = segment.replace("(", " ").replace(")", " ").replace("'", " ").replace('"', " ").split()
        if not words:
            continue
        if words[0] == "cd" and len(words) > 1:
            cwd = posixpath.normpath(posixpath.join(cwd, words[1]))
            continue
        if "cargo" not in words:
            continue
        rest = [word for word in words[words.index("cargo") + 1 :] if not word.startswith("+")]
        if not rest:
            continue
        directory = cwd
        if "--manifest-path" in rest:
            manifest = rest[rest.index("--manifest-path") + 1]
            directory = posixpath.dirname(posixpath.normpath(posixpath.join(cwd, manifest)))
        if rest[0] == "fmt" and "--check" in rest:
            yield directory, "fmt"
        elif rest[0] == "clippy" and "--" in rest and _denies_warnings(rest[rest.index("--") + 1 :]):
            yield directory, "clippy"
        elif rest[0] == "test":
            yield directory, "test"


def _denies_warnings(options):
    return "-Dwarnings" in options or any(
        first == "-D" and second == "warnings" for first, second in zip(options, options[1:])
    )


def owner(roots, directory):
    return next((root for root in roots if directory == root or directory.startswith(root + "/")), None)


class GateParser(unittest.TestCase):
    def test_a_cd_prefix_and_the_three_gates_are_attributed_to_that_directory(self):
        command = "cd poc/a && cargo build --locked && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked"
        self.assertEqual(
            set(gates(command)), {("poc/a", "fmt"), ("poc/a", "clippy"), ("poc/a", "test")}
        )

    def test_relative_cd_and_manifest_path_resolve_against_the_current_directory(self):
        self.assertEqual(set(gates("cd poc/x && cd ../y && cargo test --locked")), {("poc/y", "test")})
        self.assertEqual(
            set(gates("cargo fmt --check --manifest-path poc/z/Cargo.toml")), {("poc/z", "fmt")}
        )

    def test_a_gate_that_cannot_fail_is_not_counted(self):
        self.assertEqual(set(gates("cd poc/a && cargo fmt && cargo clippy --locked")), set())
        self.assertEqual(set(gates("cd poc/a && cargo clippy --locked -- -W clippy::all")), set())
        self.assertEqual(set(gates("cd poc/a && cargo build --locked && cargo run --example e")), set())


class VerificationCoverage(unittest.TestCase):
    def test_every_rust_root_is_formatted_linted_and_tested_by_a_pull_request_scenario(self):
        roots = rust_roots()
        self.assertTrue(roots, "no Rust root found")
        covered = {root: set() for root in roots}
        for scenario in yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))["scenarios"]:
            if "pr" not in scenario.get("triggers", []):
                continue
            for directory, kind in gates(scenario["command"]):
                root = owner(roots, directory)
                if root:
                    covered[root].add(kind)
        missing = {root: sorted(REQUIRED - kinds) for root, kinds in covered.items() if REQUIRED - kinds}
        self.assertEqual(
            missing,
            {},
            "Rust roots without a gate in .engineering/tests.yaml "
            "(fmt = `cargo fmt --check`, clippy = `cargo clippy ... -- -D warnings`, test = `cargo test`)",
        )


if __name__ == "__main__":
    unittest.main()
