"""Export the merged per-protocol E2B model to GGUF q4_k_m.
Output: a versioned NTA-Final-GGUF/NTA-Gemma4-E2B-PerProto-vN-q4_k_m.gguf."""
import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from pipeline_config import (  # noqa: E402
    WORKSPACE_ROOT,
    PipelineConfigError,
    gguf_dir,
    merged_path,
    require_version,
)


def _find_llama_cpp():
    configured = os.environ.get("NTA_LLAMA_CPP")
    candidates = ([Path(configured)] if configured else []) + [
        WORKSPACE_ROOT / "llama.cpp",
        Path.home() / ".unsloth" / "llama.cpp",
        Path.home() / "llama.cpp",
    ]
    for candidate in candidates:
        directory = candidate.expanduser().resolve()
        if (directory / "convert_hf_to_gguf.py").is_file():
            return directory
    raise FileNotFoundError(
        "llama.cpp with convert_hf_to_gguf.py not found; set NTA_LLAMA_CPP"
    )


def _find_quantizer(llama_cpp_dir):
    candidates = [
        llama_cpp_dir / "build" / "bin" / "llama-quantize",
        llama_cpp_dir / "llama-quantize",
    ]
    installed = shutil.which("llama-quantize")
    if installed:
        candidates.append(Path(installed))
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise FileNotFoundError(
        f"llama-quantize not found in {llama_cpp_dir} or PATH; build llama.cpp first"
    )


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", help="artifact suffix such as _v4 (defaults to required NTA_VER)")
    args = ap.parse_args(argv)
    try:
        version = require_version(args.version)
    except PipelineConfigError as exc:
        ap.error(str(exc))

    merged = merged_path(version)
    if not merged.is_dir():
        raise FileNotFoundError(f"merged Hugging Face model not found: {merged}")
    llama_cpp_dir = _find_llama_cpp()
    converter = llama_cpp_dir / "convert_hf_to_gguf.py"
    quantizer = _find_quantizer(llama_cpp_dir)
    out_dir = gguf_dir()
    final_name = f"NTA-Gemma4-E2B-PerProto{version.replace('_', '-')}-q4_k_m.gguf"

    print(f"Using llama.cpp at: {llama_cpp_dir}")

    out_dir.mkdir(parents=True, exist_ok=True)
    f16 = out_dir / f"NTA-E2B{version}-f16.gguf"
    print(f"Converting merged model -> GGUF f16\n  src: {merged}")
    subprocess.run([sys.executable, str(converter), str(merged),
                    "--outfile", str(f16), "--outtype", "f16"], check=True)

    final = out_dir / final_name
    print("Quantizing -> q4_k_m...")
    qenv = os.environ.copy()
    library_dirs = [str(llama_cpp_dir / "build" / "bin")]
    if configured_libs := os.environ.get("NTA_LLAMA_LD_LIBRARY_PATH"):
        library_dirs.insert(0, configured_libs)
    if current_libs := qenv.get("LD_LIBRARY_PATH"):
        library_dirs.append(current_libs)
    qenv["LD_LIBRARY_PATH"] = os.pathsep.join(library_dirs)
    subprocess.run([str(quantizer), str(f16), str(final), "q4_k_m"], check=True, env=qenv)
    if not final.is_file() or final.stat().st_size == 0:
        raise RuntimeError(f"quantizer exited successfully but did not create {final}")
    f16.unlink()
    print(f"\nGGUF export complete: {final} ({final.stat().st_size/1024/1024:.0f} MB)")


if __name__ == "__main__":
    main()
