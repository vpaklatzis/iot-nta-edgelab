"""Repository boundary checks use the index, never private workspace files."""

import contextlib
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("check_repository", ROOT / "scripts/check_repository.py")
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


class RepositoryCheckTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.git("init", "--quiet", "--template=")
        self.add(".gitignore", b"*.log\n.env\nFineTuning_RLVF/\n")

    def git(self, *args, input=None):
        return subprocess.run(
            ["git", "-C", str(self.root), *args], input=input,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env, check=True,
        ).stdout

    def write(self, path, data):
        destination = self.root / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)

    def add(self, path, data):
        self.write(path, data)
        self.git("add", "--force", "--", path)

    def check(self, max_bytes=CHECK.DEFAULT_MAX_BYTES):
        return CHECK.check_repository(self.root, max_bytes)

    def test_normal_index_ignores_untracked_private_workspace(self):
        self.add("docs/README.md", b"Public documentation\n")
        self.write("FineTuning_RLVF/private.log", b"private\n" * 1000)
        self.assertEqual(self.check(), (2, []))

    def test_size_limit_uses_staged_blob_not_modified_working_file(self):
        self.add("docs/output.txt", b"x" * 101)
        self.write("docs/output.txt", b"small\n")
        count, errors = self.check(max_bytes=100)
        self.assertEqual(count, 2)
        self.assertEqual(len(errors), 1)
        self.assertIn("101 bytes", errors[0])
        self.add("docs/output.txt", b"x" * 100)
        self.write("docs/output.txt", b"x" * 1000)
        self.assertEqual(self.check(max_bytes=100), (2, []))

    def test_policy_uses_staged_ignore_not_working_ignore(self):
        self.add("docs/server.log", b"not public\n")
        self.write(".gitignore", b"")
        self.assertIn("publication policy", self.check()[1][0])
        self.add(".gitignore", b"")
        self.write(".gitignore", b"*.log\n")
        self.assertEqual(self.check(), (2, []))

    def test_nested_indexed_ignore_rules_are_applied(self):
        self.add("docs/.gitignore", b"private.txt\n!public.txt\n")
        self.add("docs/private.txt", b"private\n")
        self.add("docs/public.txt", b"public\n")
        errors = self.check()[1]
        self.assertEqual(len(errors), 1)
        self.assertIn("docs/private.txt", errors[0])

    def test_untracked_ignore_does_not_change_index_policy(self):
        self.write("docs/.gitignore", b"*.md\n")
        self.add("docs/public.md", b"public\n")
        self.assertEqual(self.check(), (2, []))

    def test_local_git_excludes_do_not_change_publication_policy(self):
        self.write(".git/info/exclude", b"*.md\n")
        self.add("docs/public.md", b"public\n")
        self.assertEqual(self.check(), (2, []))

    def test_real_policy_allows_only_reviewed_results_and_model_bundles(self):
        self.add(".gitignore", (ROOT / ".gitignore").read_bytes())
        allowed = [
            ".env.example", "docs/results/manifest.json", "scripts/check_repository.py",
            ".github/workflows/ci.yml", "iot-dashboard/frontend/package-lock.json",
            "IoT-NTA-Edge/artifacts/gb/parity_v1/mqtt_rf.joblib",
            "IoT-NTA-Edge/artifacts/gb/robust_v2_dev/mqtt_gb.joblib",
            "IoT-NTA-Edge/artifacts/rf/robust_v2_dev/mqtt_rf.joblib",
            "IoT-NTA-Edge/artifacts/nb/robust_v2_dev/mqtt_nb.joblib",
            "IoT-NTA-Edge/results/perf_v5.json",
            "IoT-NTA-Edge/results/aggregate_coap_chaos_gb_robust_v2_dev_inloop.json",
        ]
        forbidden = [
            "FineTuning_RLVF/private.txt", "models_base/model.gguf", ".env",
            "IoT-NTA-Edge/data/test.jsonl", "IoT-NTA-Edge/artifacts/rf/robust_v3/model.joblib",
            "IoT-NTA-Edge/results/raw_predictions.json", "docs/model.safetensors",
            "docs/server.key", "docs/server.log", "docs/capture.pcap",
            "iot-dashboard/frontend/node_modules/dependency.js",
        ]
        for path in allowed + forbidden:
            self.add(path, b"fixture\n")
        count, errors = self.check()
        self.assertEqual(count, 1 + len(allowed) + len(forbidden))
        self.assertCountEqual(
            errors,
            [f"{path!r}: excluded by indexed .gitignore publication policy" for path in forbidden],
        )

    def test_tricky_filenames_are_not_split_or_interpreted_as_options(self):
        for path in ["docs/tab\tfile.txt", "docs/new\nline.txt", "-option.txt", "docs/é:è.txt"]:
            self.add(path, b"public\n")
        self.add("docs/new\nline.log", b"excluded\n")
        count, errors = self.check()
        self.assertEqual(count, 6)
        self.assertEqual(errors, ["'docs/new\\nline.log': excluded by indexed .gitignore publication policy"])

    def test_missing_index_fails_closed(self):
        (self.root / ".git/index").unlink()
        with self.assertRaisesRegex(CHECK.CheckError, "index is missing"):
            self.check()

    def test_empty_index_fails_closed(self):
        self.git("read-tree", "--empty")
        with self.assertRaisesRegex(CHECK.CheckError, "index is empty"):
            self.check()

    def test_missing_root_publication_policy_fails_closed(self):
        self.git("rm", "--cached", "--force", ".gitignore")
        self.add("README.md", b"public\n")
        with self.assertRaisesRegex(CHECK.CheckError, "publication policy must be indexed"):
            self.check()

    def test_unmerged_index_fails_closed(self):
        oid = self.git("hash-object", "-w", "--stdin", input=b"conflict\n").strip()
        self.git("update-index", "--index-info", input=b"100644 " + oid + b" 1\tconflict.txt\n")
        with self.assertRaisesRegex(CHECK.CheckError, "Unmerged index paths"):
            self.check()

    def test_missing_indexed_blob_fails_closed(self):
        self.git("update-index", "--add", "--cacheinfo", "100644", "1" * 40, "missing.txt")
        with self.assertRaisesRegex(CHECK.CheckError, "Missing or non-blob"):
            self.check()

    def test_symlinks_and_submodules_fail_closed(self):
        oid = self.git("hash-object", "-w", "--stdin", input=b"outside\n").decode().strip()
        for mode in ("120000", "160000"):
            with self.subTest(mode=mode):
                self.git("update-index", "--add", "--cacheinfo", mode, oid, "unsupported")
                with self.assertRaisesRegex(CHECK.CheckError, "no symlinks/submodules"):
                    self.check()

    def test_cli_reports_success_and_failure_without_traceback(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(CHECK.main(["--repo-root", str(self.root)]), 0)
        self.assertIn("1 indexed files", out.getvalue())
        self.add(".env", b"not public\n")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(CHECK.main(["--repo-root", str(self.root)]), 1)
        self.assertIn("publication policy", err.getvalue())
        for value in ("0", "-1", "not-a-number"):
            with self.subTest(value=value), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as exc:
                    CHECK.main(["--max-bytes", value])
                self.assertEqual(exc.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
