"""Every Rust root in the repository has a registered formatting, lint and test gate.

CI runs only what `.engineering/tests.yaml` registers. A crate that is missing there is checked by nobody
(the RDP worker once failed `cargo fmt --check` in CI because the local gate never covered it), so the registry
itself is checked. A Rust root is a Cargo.toml that is not a member of a workspace above it. Each root needs a
scenario that runs on pull requests and executes, on that root, `cargo fmt --check`,
`cargo clippy ... -- -D warnings` and `cargo test`.
"""

import fnmatch
import os
import posixpath
import re
import subprocess
import sys
import tempfile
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
    workspaces = {}
    for directory in manifests:
        workspace = tomllib.loads((repo / directory / "Cargo.toml").read_text(encoding="utf-8")).get("workspace")
        if workspace is not None:
            workspaces[directory] = workspace
    return sorted(
        directory
        for directory in manifests
        if not any(_member(workspace, workspaces[workspace], directory) for workspace in workspaces)
    )


def _member(workspace, declared, directory):
    """Lying below a workspace makes no crate a member of it: `members` does, and `exclude` takes it out again."""
    inside = posixpath.relpath(directory, workspace)
    if directory == workspace or inside.startswith(".."):
        return False
    named = lambda patterns: any(fnmatch.fnmatchcase(inside, posixpath.normpath(p)) and inside.count("/") == p.strip("/").count("/") for p in patterns)
    return named(declared.get("members", [])) and not named(declared.get("exclude", []))


def gates(command):
    """Yield (directory, kind) for each cargo gate in a registered command, following `cd` across `&&` segments."""
    cwd = "."
    # What comes after `||` is only run when the part before it failed, and hides that it did: neither is a gate.
    parts = re.split(r"(&&|\|\||;|\n)", re.sub(r"(?m)(^|\s)#.*$", "", command))
    for at in range(0, len(parts), 2):
        words = parts[at].replace("(", " ").replace(")", " ").replace("'", " ").replace('"', " ").split()
        if not words or "||" in (parts[at - 1] if at else "", parts[at + 1] if at + 1 < len(parts) else ""):
            continue
        if words[0] == "cd" and len(words) > 1:
            cwd = posixpath.normpath(posixpath.join(cwd, words[1]))
            continue
        # `echo cargo test` runs no test. What may stand before the command are the settings it runs with.
        while words[1:] and (words[0] in ("env", "bash", "-lc", "-c", "timeout", "nice") or re.fullmatch(r"\w+=.*|\d+m?", words[0])):
            words = words[1:]
        if words[0] != "cargo":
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


    def test_a_command_that_is_only_named_or_whose_failure_is_swallowed_is_not_counted(self):
        self.assertEqual(set(gates("cd poc/a && echo cargo test && cargo test --locked || true")), set())
        self.assertEqual(set(gates("cd poc/a\n# cargo test --locked\ncargo fmt --check")), {("poc/a", "fmt")})
        self.assertEqual(set(gates("cd poc/a && RUST_LOG=off cargo test")), {("poc/a", "test")})

    def test_a_crate_below_a_workspace_that_does_not_name_it_is_a_root_of_its_own(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            for name, body in {
                "ws": '[workspace]\nmembers = ["crates/*"]\nexclude = ["crates/left"]',
                "ws/crates/one": "[package]",
                "ws/crates/left": "[package]",
                "ws/tool": "[package]",
            }.items():
                (repo / name).mkdir(parents=True, exist_ok=True)
                (repo / name / "Cargo.toml").write_text(body)
            self.assertEqual(rust_roots(repo), ["ws", "ws/crates/left", "ws/tool"])


class Registration(unittest.TestCase):
    """The node tests are looked after by poc/mcp/test_registration.test.mjs. This is for the scripts that test the deploy scripts:
    they stood in the repository and were run by nobody but their author."""

    # They need a built Core and more of the machine; docs/TEST_PLAN.md names them as a maintainer's check.
    BY_HAND = {"poc/reach-core/deploy/test-native-history-real.sh", "poc/reach-core/release/test-install-real.sh"}

    def test_every_shell_test_is_run_for_a_pull_request(self):
        commands = "\n".join(
            scenario["command"]
            for scenario in yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))["scenarios"]
            if "pr" in scenario["triggers"]
        )
        there = {path.relative_to(REPO).as_posix() for path in (REPO / "poc").glob("*/*/test-*.sh")}
        self.assertTrue(there)
        self.assertEqual({path for path in there - self.BY_HAND if f"bash {Path(path).parent.name}/{Path(path).name}" not in commands}, set())


class Selection(unittest.TestCase):
    def test_no_check_runs_only_for_files_the_shared_selector_can_miss(self):
        """tools/affected_test_selection.py is the Engineering System's and lists no deleted file. A scenario that is only there for
        affected files would not run for a pull request that deletes one of them."""
        only = [
            scenario["id"]
            for scenario in yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))["scenarios"]
            if "affected" in scenario["triggers"] and "pr" not in scenario["triggers"]
        ]
        self.assertEqual(only, [])

    def test_a_pull_request_that_only_deletes_runs_every_check_of_a_pull_request(self):
        run = lambda *words, **more: subprocess.run(words, check=True, capture_output=True, text=True, **more).stdout
        with tempfile.TemporaryDirectory() as temp:
            git = ("git", "-C", temp, "-c", "user.name=t", "-c", "user.email=t@example.com")
            run("git", "init", "-q", temp)
            (Path(temp) / "gone.rs").write_text("x")
            run(*git, "add", ".")
            run(*git, "commit", "-qm", "one")
            run(*git, "rm", "-q", "gone.rs")
            run(*git, "commit", "-qm", "two")
            (Path(temp) / "tests.yaml").write_text(
                "paths: []\nscenarios:\n- {id: ALWAYS, triggers: [pr, affected], domains: [a], command: echo RAN}\n"
            )
            out = run(sys.executable, "-B", str(REPO / "tools/affected_test_selection.py"), "--manifest", "tests.yaml", "--base", "HEAD^", "--trigger", "pr", cwd=temp)
        self.assertIn("RAN", out)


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
