"""Consistency and regression checks for the compact results publication."""

import contextlib
import csv
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("export_paper_results", ROOT / "scripts/export_paper_results.py")
EXPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXPORT)


class ResultsExportTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        for path in (*EXPORT.SOURCE_PATHS, *EXPORT.REPORTS):
            destination = self.root / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, destination)

    def mutate(self, path, update):
        destination = self.root / path
        data = json.loads(destination.read_text())
        update(data)
        destination.write_text(json.dumps(data))

    def test_rejects_misaligned_replay_even_with_valid_sequence_digest(self):
        def replace_capture(data):
            alignment = data["capture_alignment"]
            alignment["captures"][0]["sha256"] = "0" * 64
            alignment["ordered_capture_sha256"][0] = "0" * 64
            sequence = "".join(value + "\n" for value in alignment["ordered_capture_sha256"])
            alignment["sequence_sha256"] = hashlib.sha256(sequence.encode("ascii")).hexdigest()
        self.mutate(EXPORT.aggregate_path("coap_chaos", "rf"), replace_capture)
        with self.assertRaisesRegex(ValueError, "cross-model capture alignment mismatch"):
            EXPORT.bundle(self.root)

    def test_rejects_rate_without_matching_numerator(self):
        self.mutate(EXPORT.aggregate_path("mqtt_dos", "rf"),
                    lambda data: data["per_class"]["MQTT DoS"].update(recall=1.0))
        with self.assertRaisesRegex(ValueError, "rate disagrees with counts"):
            EXPORT.bundle(self.root)

    def test_missing_required_source_fails_closed(self):
        (self.root / EXPORT.SOURCE_PATHS[0]).unlink()
        with self.assertRaises(FileNotFoundError):
            EXPORT.bundle(self.root)

    def test_cpu_workloads_and_unmeasured_values_remain_distinct(self):
        outputs = EXPORT.bundle(self.root)
        cpu = list(csv.DictReader(io.StringIO(outputs[EXPORT.OUT + "tables/cpu_efficiency.csv"].decode())))
        self.assertEqual([row["n_windows"] for row in cpu], ["503", "100", "100"])
        self.assertEqual(cpu[0]["peak_rss_mib"], "")
        self.assertNotEqual(cpu[0]["workload"], cpu[1]["workload"])
        resources = list(csv.DictReader(io.StringIO(outputs[EXPORT.OUT + "tables/system_resources.csv"].decode())))
        idle = next(row for row in resources if row["component"] == "coap-iot-simulator" and row["phase"] == "idle")
        self.assertEqual(idle["ram_mib_mean"], "")
        self.assertEqual(idle["is_core"], "False")
        llm = {row["phase"]: row for row in resources if row["component"] == "nta-llama-server"}
        self.assertEqual(llm["idle"]["model_vram_load_delta_gib"], "")
        self.assertEqual(llm["load"]["model_vram_load_delta_gib"], "2.19")

    def test_check_detects_export_and_source_tampering(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(EXPORT.main(["--repo-root", str(self.root)]), 0)
            args = ["--repo-root", str(self.root), "--check"]
            self.assertEqual(EXPORT.main(args), 0)
            table = self.root / EXPORT.OUT / "tables/cpu_efficiency.csv"
            original = table.read_bytes()
            table.write_bytes(original + b"tampered\n")
            self.assertEqual(EXPORT.main(args), 1)
            table.write_bytes(original)
            self.mutate(EXPORT.RESULTS + "perf_base.json", lambda data: data.update(gguf_gib=3.0))
            self.assertEqual(EXPORT.main(args), 1)


if __name__ == "__main__":
    unittest.main()
