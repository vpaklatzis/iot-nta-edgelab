import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

pytestmark = pytest.mark.offline


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import classical_robust as C  # noqa: E402
import gb_baseline as BASE  # noqa: E402
import measure_perf as P  # noqa: E402


class _FakeStdin:
    def __init__(self):
        self.requests = []

    def write(self, value):
        self.requests.append(json.loads(value))

    def flush(self):
        return None


class _FakeProc:
    def __init__(self, responses):
        self.stdin = _FakeStdin()
        self.stdout = io.StringIO("".join(json.dumps(item) + "\n" for item in responses))
        self.stderr = io.StringIO("")
        self.pid = 12345
        self.returncode = None

    def poll(self):
        return self.returncode

    def terminate(self):
        self.returncode = -15

    def wait(self, timeout=None):
        self.returncode = 0
        return 0

    def kill(self):
        self.returncode = -9


def _bundle(path, algorithm, sizes=(10, 20, 30)):
    path.mkdir(parents=True, exist_ok=True)
    for proto, size in zip(("coap", "mqtt", "tcp"), sizes):
        (path / f"{proto}_{algorithm}.joblib").write_bytes(b"x" * size)
    return path


def _responses(algorithm, n_rows):
    return [
        {"ok": True, "feature_schema": "parity_v1", "algorithm": algorithm,
         "peak_rss_mib": 100.0},
        {"ok": True, "label": "warm", "ms": 0.5, "peak_rss_mib": 101.0},
        *[
            {"ok": True, "label": "pred", "ms": float(index + 1),
             "peak_rss_mib": 102.0 + index}
            for index in range(n_rows)
        ],
        {"ok": True, "peak_rss_mib": 110.0},
    ]


def test_versioned_classical_registry_is_exact_and_gb_default_is_separate():
    assert P.GB_LIVEKEY == "gb"
    assert tuple(P.CLASSICAL_ARMS) == ("rf_robust_v2_dev", "nb_robust_v2_dev")
    assert P.CLASSICAL_ARMS["rf_robust_v2_dev"] == {
        "algorithm": "rf",
        "arm": "rf_robust_v2_dev",
        "model_name": "rf-robust-v2-dev",
        "factory": "load_rf_predictor",
        "bundle": ROOT / "artifacts" / "rf" / "robust_v2_dev",
    }
    assert P.CLASSICAL_ARMS["nb_robust_v2_dev"] == {
        "algorithm": "nb",
        "arm": "nb_robust_v2_dev",
        "model_name": "gaussian-nb-robust-v2-dev",
        "factory": "load_nb_predictor",
        "bundle": ROOT / "artifacts" / "nb" / "robust_v2_dev",
    }
    assert P.CLASSICAL_LIVEKEYS == (
        "gb", "rf_robust_v2_dev", "nb_robust_v2_dev"
    )


def test_artifact_size_uses_exact_algorithm_filenames_and_keeps_gb_default(tmp_path):
    _bundle(tmp_path, "rf", sizes=(1024, 2048, 3072))
    (tmp_path / "coap_gb.joblib").write_bytes(b"g" * 512)
    assert P.artifact_kib(tmp_path, "rf") == 6.0
    assert P.artifact_kib(tmp_path) == 0.5


@pytest.mark.parametrize(
    ("livekey", "algorithm", "arm", "model_name"),
    [
        ("rf_robust_v2_dev", "rf", "rf_robust_v2_dev", "rf-robust-v2-dev"),
        (
            "nb_robust_v2_dev",
            "nb",
            "nb_robust_v2_dev",
            "gaussian-nb-robust-v2-dev",
        ),
    ],
)
def test_measure_classical_uses_fresh_versioned_worker_and_distinct_output(
    tmp_path, monkeypatch, livekey, algorithm, arm, model_name
):
    bundle = _bundle(tmp_path / "bundle", algorithm)
    output = tmp_path / "results"
    config = {**P.CLASSICAL_ARMS[livekey], "bundle": bundle}
    monkeypatch.setitem(P.CLASSICAL_ARMS, livekey, config)
    monkeypatch.setattr(P, "OUT", output)
    monkeypatch.setattr(P, "process_peak_rss_mib", lambda _pid: 99.0)
    rows = [
        {"proto": "mqtt", "content": "mqtt-window"},
        {"proto": "coap", "content": "coap-window"},
    ]
    fake = _FakeProc(_responses(algorithm, len(rows)))
    calls = []

    def fake_popen(args, **kwargs):
        calls.append((args, kwargs))
        return fake

    monkeypatch.setattr(P.subprocess, "Popen", fake_popen)
    perf = P.measure_classical(livekey, rows)

    assert calls[0][0] == [
        sys.executable,
        str(Path(P.__file__).resolve()),
        P.CLASSICAL_WORKER_FLAG,
        livekey,
        str(bundle),
    ]
    assert fake.stdin.requests == [rows[0], *rows, {"cmd": "close"}]
    assert perf["livekey"] == livekey
    assert perf["algorithm"] == algorithm
    assert perf["arm"] == arm
    assert perf["model_name"] == model_name
    assert perf["development_only"] is True
    assert perf["headline_eligible"] is False
    assert perf["artifact_kib"] == round(60 / 1024, 1)
    assert perf["peak_vram_gb"] is None
    assert perf["decode_tok_per_s"] is None
    assert json.loads((output / f"perf_{livekey}.json").read_text()) == perf
    assert not (output / "perf_gb.json").exists()


def test_measure_gb_retains_worker_command_and_perf_schema(tmp_path, monkeypatch):
    bundle = _bundle(tmp_path / "gb", "gb")
    output = tmp_path / "results"
    monkeypatch.setattr(P, "gb_artifact_dir", lambda: bundle)
    monkeypatch.setattr(P, "OUT", output)
    monkeypatch.setattr(P, "process_peak_rss_mib", lambda _pid: 99.0)
    rows = [{"proto": "mqtt", "content": "mqtt-window"}]
    fake = _FakeProc(_responses("gb", len(rows)))
    calls = []

    def fake_popen(args, **kwargs):
        calls.append((args, kwargs))
        return fake

    monkeypatch.setattr(P.subprocess, "Popen", fake_popen)
    perf = P.measure_gb(rows)

    assert calls[0][0] == [
        sys.executable,
        str(Path(P.__file__).resolve()),
        P.GB_WORKER_FLAG,
    ]
    assert set(perf) == {
        "livekey",
        "kind",
        "execution",
        "feature_schema",
        "n_windows",
        "latency_scope",
        "lat_p50_ms",
        "lat_p95_ms",
        "lat_p99_ms",
        "lat_mean_ms",
        "artifact_kib",
        "peak_rss_mib",
        "peak_vram_gb",
        "prefill_tok_per_s",
        "decode_tok_per_s",
    }
    assert perf["livekey"] == "gb"
    assert json.loads((output / "perf_gb.json").read_text()) == perf
    assert not (output / "perf_rf_robust_v2_dev.json").exists()


def test_generic_worker_loads_robust_factory_and_exact_algorithm(tmp_path, monkeypatch):
    predictor = SimpleNamespace(algorithm="rf", feature_schema_version="parity_v1")
    loaded = []
    sent = []
    monkeypatch.setattr(
        C,
        "load_rf_predictor",
        lambda model_dir: loaded.append(Path(model_dir)) or predictor,
    )
    monkeypatch.setattr(P, "_worker_send", sent.append)
    monkeypatch.setattr(P.sys, "stdin", io.StringIO('{"cmd":"close"}\n'))
    monkeypatch.setattr(P, "process_peak_rss_mib", lambda _pid: 12.5)

    assert P.classical_worker("rf_robust_v2_dev", tmp_path) == 0
    assert loaded == [tmp_path]
    assert sent[0]["ok"] is True
    assert sent[0]["algorithm"] == "rf"
    assert sent[-1]["ok"] is True


def test_gb_worker_remains_a_backward_compatible_wrapper(tmp_path, monkeypatch):
    predictor = SimpleNamespace(algorithm="gb", feature_schema_version="parity_v1")
    calls = []
    sent = []
    monkeypatch.setattr(
        BASE,
        "load_predictor",
        lambda model_dir=None: calls.append(model_dir) or predictor,
    )
    monkeypatch.setattr(P, "_worker_send", sent.append)
    monkeypatch.setattr(P.sys, "stdin", io.StringIO('{"cmd":"close"}\n'))
    monkeypatch.setattr(P, "process_peak_rss_mib", lambda _pid: 12.5)

    assert P.gb_worker(tmp_path) == 0
    assert calls == [tmp_path]
    assert sent[0]["algorithm"] == "gb"


def test_no_argument_default_still_selects_only_historical_gb_when_no_llms(
    monkeypatch,
):
    called = []
    monkeypatch.setattr(P, "MODELS", {})
    monkeypatch.setattr(P, "load_sample_rows", lambda: [{"proto": "coap", "content": "x"}])
    monkeypatch.setattr(P, "measure_gb", lambda rows: called.append(("gb", rows)))
    monkeypatch.setattr(
        P,
        "measure_classical",
        lambda key, rows: called.append((key, rows)),
    )
    monkeypatch.setattr(P.sys, "argv", ["measure_perf.py"])

    P.main()
    assert [key for key, _rows in called] == ["gb"]


def test_unknown_classical_key_fails_before_spawning_worker():
    with pytest.raises(ValueError, match="unknown classical"):
        P.measure_classical("rf_typo", [{"proto": "tcp", "content": "x"}])
