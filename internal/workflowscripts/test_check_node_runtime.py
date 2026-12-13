"""check_node_runtime.sh rejects unsupported Node runtimes and fails closed."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parent / "check_node_runtime.sh"

_FAKE_GH = """#!/usr/bin/env python3
import json
import os
import sys

fixtures = json.loads(os.environ.get("FAKE_GH_FIXTURES", "{}"))
log = os.environ.get("FAKE_GH_LOG")
for arg in sys.argv[1:]:
    if arg.startswith("repos/"):
        path = arg.split("?", 1)[0]
        if log:
            with open(log, "a", encoding="utf-8") as fh:
                fh.write(path + "\\n")
        body = fixtures.get(path)
        if body is not None:
            sys.stdout.write(body)
            sys.exit(0)
sys.exit(1)
"""


def _manifest(using: str) -> str:
    return f"name: fixture\nruns:\n  using: {using}\n  main: index.js\n"


def _composite(*uses: str, shell: bool = False) -> str:
    steps = "\n".join(f"    - uses: {use}" for use in uses)
    if shell:
        if steps:
            steps += "\n"
        steps += "    - run: echo ok\n      shell: bash"
    return f"name: fixture\nruns:\n  using: composite\n  steps:\n{steps}\n"


def _workflow(*uses: str) -> str:
    if uses:
        steps = "\n".join(f"      - uses: {use}" for use in uses)
    else:
        steps = "      - run: echo ok"
    return f"name: fixture\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n{steps}\n"


@unittest.skipUnless(shutil.which("yq"), "yq not on PATH")
class CheckNodeRuntimeTest(unittest.TestCase):
    def _run(
        self,
        files: dict[str, str] | None = None,
        fixtures: dict[str, str] | None = None,
        find_fails: bool = False,
        repository: str = "acme/project",
        gh_log: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, text in (files or {}).items():
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            bindir = root / "bin"
            bindir.mkdir()
            fake_gh = bindir / "gh"
            fake_gh.write_text(_FAKE_GH, encoding="utf-8")
            fake_gh.chmod(0o755)
            if find_fails:
                fake_find = bindir / "find"
                fake_find.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
                fake_find.chmod(0o755)
            env = os.environ.copy()
            env["PATH"] = f"{bindir}{os.pathsep}{env.get('PATH', '')}"
            env["GITHUB_REPOSITORY"] = repository
            env["FAKE_GH_FIXTURES"] = json.dumps(fixtures or {})
            log_path = root / "gh.log"
            if gh_log:
                env["FAKE_GH_LOG"] = str(log_path)
            proc = subprocess.run(
                ["bash", str(_SCRIPT)],
                cwd=root,
                env=env,
                check=False,
                capture_output=True,
                text=True,
            )
            if gh_log:
                proc.gh_log = log_path.read_text(encoding="utf-8") if log_path.exists() else ""
            return proc

    def test_node20_remote_action_fails(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/action@v1")},
            fixtures={"repos/acme/action/contents/action.yml": _manifest("node20")},
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(
            "::error file=.github/workflows/x.yml::Action acme/action@v1 uses unsupported Node runtime node20",
            proc.stdout,
        )

    def test_node24_remote_action_passes(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/action@v1")},
            fixtures={"repos/acme/action/contents/action.yml": _manifest("node24")},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("::error", proc.stdout)
        self.assertNotIn("::warning", proc.stdout)

    def test_non_composite_manifest_with_non_list_steps_passes(self) -> None:
        manifests = {
            "scalar": "name: fixture\nruns:\n  using: node24\n  steps: weird\n",
            "map": "name: fixture\nruns:\n  using: node24\n  steps:\n    foo: bar\n",
        }
        for label, manifest in manifests.items():
            with self.subTest(steps=label):
                proc = self._run(
                    files={".github/workflows/x.yml": _workflow("acme/action@v1")},
                    fixtures={"repos/acme/action/contents/action.yml": manifest},
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertNotIn("::error", proc.stdout)
                self.assertNotIn("::warning", proc.stdout)


        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/action@v1")},
            fixtures={"repos/acme/action/contents/action.yml": "runs: [unclosed\n"},
        )
        self.assertNotEqual(proc.returncode, 0, proc.stdout)

    def test_unparseable_nested_manifest_fails(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/composite@v1")},
            fixtures={
                "repos/acme/composite/contents/action.yml": _composite("acme/bad@v1"),
                "repos/acme/bad/contents/action.yml": "runs: [unclosed\n",
            },
        )
        self.assertNotEqual(proc.returncode, 0, proc.stdout)

    def test_local_action_nesting_remote_composite_reports_local_file(self) -> None:
        proc = self._run(
            files={
                ".github/actions/foo/action.yml": _composite("acme/composite@v1"),
            },
            fixtures={
                "repos/acme/composite/contents/action.yml": _composite("acme/old@v1"),
                "repos/acme/old/contents/action.yml": _manifest("node20"),
            },
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(
            "::error file=.github/actions/foo/action.yml::Action acme/old@v1 uses unsupported Node runtime "
            "node20 (via acme/composite@v1 -> acme/old@v1)",
            proc.stdout,
        )

    def test_node16_local_action_fails(self) -> None:
        proc = self._run(
            files={".github/actions/foo/action.yml": _manifest("node16")},
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(
            "::error file=.github/actions/foo/action.yml::"
            "Action .github/actions/foo/action.yml uses unsupported Node runtime node16",
            proc.stdout,
        )

    def test_chia_network_actions_repository_is_skipped(self) -> None:
        files = {".github/workflows/x.yml": _workflow("acme/action@v1")}
        fixtures = {"repos/acme/action/contents/action.yml": _manifest("node20")}
        for repository in ("Chia-Network/actions", "chia-network/actions"):
            with self.subTest(repository=repository):
                proc = self._run(files=files, fixtures=fixtures, repository=repository)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertNotIn("::error", proc.stdout)
                self.assertIn("::notice::Node runtime check skipped", proc.stdout)
        for repository in ("Chia-Network/actions-fork", "octocat/actions"):
            with self.subTest(repository=repository):
                proc = self._run(files=files, fixtures=fixtures, repository=repository)
                self.assertEqual(proc.returncode, 1, proc.stderr)

    def test_reusable_local_and_docker_refs_are_ignored(self) -> None:
        proc = self._run(
            files={
                ".github/workflows/x.yml": _workflow(
                    "acme/repo/.github/workflows/reusable.yml@v1",
                    "./.github/actions/foo",
                    "docker://alpine:3",
                )
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("::warning", proc.stdout)
        self.assertNotIn("::error", proc.stdout)

    def test_unresolvable_ref_warns_and_passes(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/missing@v1")},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(
            "::warning::Unable to resolve acme/missing@v1 used in .github/workflows/x.yml",
            proc.stdout,
        )

    def test_invalid_yaml_workflow_fails(self) -> None:
        proc = self._run(
            files={".github/workflows/bad.yml": "name: bad\njobs: [\n"},
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(proc.stderr)

    def test_missing_actions_directory_passes(self) -> None:
        proc = self._run(files={".github/workflows/x.yml": _workflow()})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("::error", proc.stdout)
        self.assertNotIn("::warning", proc.stdout)

    def test_find_failure_fails_the_job(self) -> None:
        proc = self._run(
            files={".github/actions/foo/action.yml": _manifest("node24")},
            find_fails=True,
        )
        self.assertNotEqual(proc.returncode, 0)

    def test_workflow_path_with_space_reports_full_path(self) -> None:
        proc = self._run(
            files={".github/workflows/my flow.yml": _workflow("acme/action@v1")},
            fixtures={"repos/acme/action/contents/action.yml": _manifest("node20")},
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(
            "::error file=.github/workflows/my flow.yml::Action acme/action@v1 uses unsupported Node runtime node20",
            proc.stdout,
        )

    def test_non_step_uses_keys_are_ignored(self) -> None:
        workflow = (
            "name: fixture\n"
            "on: push\n"
            "jobs:\n"
            "  test:\n"
            "    runs-on: ubuntu-latest\n"
            "    env:\n"
            "      uses: acme/env@v1\n"
            "    steps:\n"
            "      - run: echo ok\n"
            "        env:\n"
            "          uses: acme/stepenv@v1\n"
            "        with:\n"
            "          uses: acme/with@v1\n"
        )
        proc = self._run(
            files={".github/workflows/x.yml": workflow},
            fixtures={
                "repos/acme/env/contents/action.yml": _manifest("node20"),
                "repos/acme/stepenv/contents/action.yml": _manifest("node20"),
                "repos/acme/with/contents/action.yml": _manifest("node20"),
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("::warning", proc.stdout)
        self.assertNotIn("::error", proc.stdout)

    def test_composite_remote_nesting_node20_fails(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/composite@v1")},
            fixtures={
                "repos/acme/composite/contents/action.yml": _composite("acme/old@v1"),
                "repos/acme/old/contents/action.yml": _manifest("node20"),
            },
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(
            "::error file=.github/workflows/x.yml::Action acme/old@v1 uses unsupported Node runtime node20 "
            "(via acme/composite@v1 -> acme/old@v1)",
            proc.stdout,
        )

    def test_composite_referenced_by_two_workflows_reports_each_and_fetches_once(self) -> None:
        proc = self._run(
            files={
                ".github/workflows/a.yml": _workflow("acme/composite@v1"),
                ".github/workflows/b.yml": _workflow("acme/composite@v1"),
            },
            fixtures={
                "repos/acme/composite/contents/action.yml": _composite("acme/old@v1"),
                "repos/acme/old/contents/action.yml": _manifest("node20"),
            },
            gh_log=True,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        errors = [line for line in proc.stdout.splitlines() if line.startswith("::error")]
        self.assertEqual(len(errors), 2, proc.stdout)
        for name in ("a.yml", "b.yml"):
            self.assertEqual(
                sum(1 for line in errors if line.startswith(f"::error file=.github/workflows/{name}::")),
                1,
                proc.stdout,
            )
        self.assertEqual(
            proc.gh_log.splitlines().count("repos/acme/old/contents/action.yml"),
            1,
            proc.gh_log,
        )

    def test_composite_duplicate_child_reports_once_per_workflow(self) -> None:
        proc = self._run(
            files={
                ".github/workflows/a.yml": _workflow("acme/composite@v1"),
                ".github/workflows/b.yml": _workflow("acme/composite@v1"),
            },
            fixtures={
                "repos/acme/composite/contents/action.yml": _composite("acme/old@v1", "acme/old@v1"),
                "repos/acme/old/contents/action.yml": _manifest("node20"),
            },
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        errors = [line for line in proc.stdout.splitlines() if line.startswith("::error")]
        self.assertEqual(len(errors), 2, proc.stdout)
        for name in ("a.yml", "b.yml"):
            self.assertEqual(
                sum(1 for line in errors if line.startswith(f"::error file=.github/workflows/{name}::")),
                1,
                proc.stdout,
            )

    def test_composite_diamond_reports_child_once_and_fetches_once(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/top@v1")},
            fixtures={
                "repos/acme/top/contents/action.yml": _composite("acme/b@v1", "acme/c@v1"),
                "repos/acme/b/contents/action.yml": _composite("acme/d@v1"),
                "repos/acme/c/contents/action.yml": _composite("acme/d@v1"),
                "repos/acme/d/contents/action.yml": _manifest("node20"),
            },
            gh_log=True,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        errors = [
            line
            for line in proc.stdout.splitlines()
            if line.startswith("::error") and "Action acme/d@v1 " in line
        ]
        self.assertEqual(len(errors), 1, proc.stdout)
        self.assertEqual(
            proc.gh_log.splitlines().count("repos/acme/d/contents/action.yml"),
            1,
            proc.gh_log,
        )

    def test_composite_reexpands_shallower_node_cut_off_by_depth(self) -> None:
        fixtures = {
            "repos/acme/top/contents/action.yml": _composite("acme/c1@v1", "acme/x@v1"),
            "repos/acme/x/contents/action.yml": _composite("acme/old@v1"),
            "repos/acme/old/contents/action.yml": _manifest("node20"),
        }
        for i in range(1, 9):
            fixtures[f"repos/acme/c{i}/contents/action.yml"] = _composite(f"acme/c{i + 1}@v1")
        fixtures["repos/acme/c9/contents/action.yml"] = _composite("acme/x@v1")
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/top@v1")},
            fixtures=fixtures,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(
            "::error file=.github/workflows/x.yml::Action acme/old@v1 uses unsupported Node runtime node20",
            proc.stdout,
        )

    def test_composite_relative_children_are_skipped(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/repo/comp@v1")},
            fixtures={
                "repos/acme/repo/contents/comp/action.yml": _composite(
                    "./sub", "./", ".", "./a/b"
                ),
                "repos/acme/repo/contents/comp/sub/action.yml": _manifest("node20"),
                "repos/acme/repo/contents/comp/a/b/action.yml": _manifest("node20"),
                "repos/acme/repo/contents/action.yml": _manifest("node20"),
            },
            gh_log=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("::error", proc.stdout)
        self.assertNotIn("::warning", proc.stdout)
        self.assertNotIn("/comp/sub/", proc.gh_log)
        self.assertNotIn("/comp/a/b/", proc.gh_log)
        self.assertNotIn("repos/acme/repo/contents/action.yml", proc.gh_log)

    def test_composite_self_reference_resolves_to_own_repo_and_ref(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/composite@v1")},
            fixtures={
                "repos/acme/composite/contents/action.yml": _composite("$/sub"),
                "repos/acme/composite/contents/sub/action.yml": _manifest("node20"),
            },
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(
            "::error file=.github/workflows/x.yml::Action acme/composite/sub@v1 uses unsupported Node runtime "
            "node20 (via acme/composite@v1 -> acme/composite/sub@v1)",
            proc.stdout,
        )

    def test_composite_self_reference_across_repos_uses_inner_repo(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/a@v1")},
            fixtures={
                "repos/acme/a/contents/action.yml": _composite("other/b@v2"),
                "repos/other/b/contents/action.yml": _composite("$/inner"),
                "repos/other/b/contents/inner/action.yml": _manifest("node20"),
            },
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(
            "::error file=.github/workflows/x.yml::Action other/b/inner@v2 uses unsupported Node runtime node20 "
            "(via acme/a@v1 -> other/b@v2 -> other/b/inner@v2)",
            proc.stdout,
        )

    def test_composite_bare_self_reference_resolves_to_repo_root(self) -> None:
        for uses in ("$/", "$///"):
            with self.subTest(uses=uses):
                proc = self._run(
                    files={".github/workflows/x.yml": _workflow("acme/c/comp@v1")},
                    fixtures={
                        "repos/acme/c/contents/comp/action.yml": _composite(uses),
                        "repos/acme/c/contents/action.yml": _manifest("node20"),
                    },
                    gh_log=True,
                )
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(
                    "::error file=.github/workflows/x.yml::Action acme/c@v1 uses unsupported Node runtime "
                    "node20 (via acme/c/comp@v1 -> acme/c@v1)",
                    proc.stdout,
                )
                self.assertIn("repos/acme/c/contents/action.yml", proc.gh_log)

    def test_root_composite_bare_self_reference_hits_cycle_guard(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/c@v1")},
            fixtures={"repos/acme/c/contents/action.yml": _composite("$/")},
            gh_log=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Skipping circular composite reference acme/c@v1", proc.stdout)
        self.assertNotIn("::error", proc.stdout)
        self.assertEqual(
            proc.gh_log.splitlines().count("repos/acme/c/contents/action.yml"),
            1,
            proc.gh_log,
        )

    def test_trailing_slash_reference_is_canonicalized(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/repo/sub/@v1")},
            fixtures={"repos/acme/repo/contents/sub/action.yml": _manifest("node20")},
            gh_log=True,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("repos/acme/repo/contents/sub/action.yml", proc.gh_log)
        self.assertNotIn("//", proc.gh_log)

    def test_trailing_slash_nested_reference_is_canonicalized(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/composite@v1")},
            fixtures={
                "repos/acme/composite/contents/action.yml": _composite("acme/repo/sub/@v1"),
                "repos/acme/repo/contents/sub/action.yml": _manifest("node20"),
            },
            gh_log=True,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertNotIn("//", proc.gh_log)

    def test_composite_self_reference_with_trailing_slash_works(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/composite@v1")},
            fixtures={
                "repos/acme/composite/contents/action.yml": _composite("$/sub/"),
                "repos/acme/composite/contents/sub/action.yml": _manifest("node20"),
            },
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("Action acme/composite/sub@v1 uses unsupported Node runtime node20", proc.stdout)

    def test_composite_with_node24_and_shell_steps_passes(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/composite@v1")},
            fixtures={
                "repos/acme/composite/contents/action.yml": _composite("acme/new@v1", shell=True),
                "repos/acme/new/contents/action.yml": _manifest("node24"),
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("::error", proc.stdout)
        self.assertNotIn("::warning", proc.stdout)

    def test_composite_nested_composite_reports_full_chain(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/a@v1")},
            fixtures={
                "repos/acme/a/contents/action.yml": _composite("acme/b@v1"),
                "repos/acme/b/contents/action.yml": _composite("acme/old@v1"),
                "repos/acme/old/contents/action.yml": _manifest("node20"),
            },
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(
            "::error file=.github/workflows/x.yml::Action acme/old@v1 uses unsupported Node runtime node20 "
            "(via acme/a@v1 -> acme/b@v1 -> acme/old@v1)",
            proc.stdout,
        )

    def test_composite_cycle_warns_and_passes(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/a@v1")},
            fixtures={
                "repos/acme/a/contents/action.yml": _composite("acme/b@v1"),
                "repos/acme/b/contents/action.yml": _composite("acme/a@v1"),
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Skipping circular composite reference acme/a@v1", proc.stdout)
        self.assertNotIn("::error", proc.stdout)

    def test_composite_cycle_uses_canonical_keys_and_fetches_once(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/a@v1")},
            fixtures={
                "repos/acme/a/contents/action.yml": _composite("Acme/A/@v1"),
            },
            gh_log=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("circular", proc.stdout)
        self.assertNotIn("::error", proc.stdout)
        self.assertEqual(
            proc.gh_log.splitlines().count("repos/acme/a/contents/action.yml"),
            1,
            proc.gh_log,
        )

    def test_composite_max_depth_warns_and_passes(self) -> None:
        fixtures = {
            f"repos/acme/c{i}/contents/action.yml": _composite(f"acme/c{i + 1}@v1")
            for i in range(1, 12)
        }
        fixtures["repos/acme/c12/contents/action.yml"] = _composite("acme/old@v1")
        fixtures["repos/acme/old/contents/action.yml"] = _manifest("node20")
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/c1@v1")},
            fixtures=fixtures,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Composite nesting deeper than 10 levels", proc.stdout)
        self.assertNotIn("::error", proc.stdout)

    def test_composite_ignores_docker_and_reusable_workflow_steps(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/composite@v1")},
            fixtures={
                "repos/acme/composite/contents/action.yml": _composite(
                    "docker://alpine:3",
                    "acme/repo/.github/workflows/reuse.yml@v1",
                ),
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("::warning", proc.stdout)
        self.assertNotIn("::error", proc.stdout)

    def test_composite_unresolvable_nested_action_warns_and_passes(self) -> None:
        proc = self._run(
            files={".github/workflows/x.yml": _workflow("acme/composite@v1")},
            fixtures={
                "repos/acme/composite/contents/action.yml": _composite("acme/missing@v1"),
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(
            "::warning::Unable to resolve acme/missing@v1 used in acme/composite@v1",
            proc.stdout,
        )

    def test_composite_nested_node16_and_node12_are_detected(self) -> None:
        for runtime in ("node16", "node12"):
            with self.subTest(runtime=runtime):
                proc = self._run(
                    files={".github/workflows/x.yml": _workflow("acme/composite@v1")},
                    fixtures={
                        "repos/acme/composite/contents/action.yml": _composite("acme/old@v1"),
                        "repos/acme/old/contents/action.yml": _manifest(runtime),
                    },
                )
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(
                    f"Action acme/old@v1 uses unsupported Node runtime {runtime}",
                    proc.stdout,
                )


if __name__ == "__main__":
    unittest.main()
