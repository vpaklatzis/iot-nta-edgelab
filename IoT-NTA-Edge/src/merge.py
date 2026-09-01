"""Merge a versioned E2B LoRA adapter into the base model (HF safetensors)."""
import argparse
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from pipeline_config import (  # noqa: E402
    BASE_MODEL,
    PipelineConfigError,
    adapter_path,
    merged_path,
    require_version,
)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", help="artifact suffix such as _v4 (defaults to required NTA_VER)")
    args = ap.parse_args(argv)
    try:
        version = require_version(args.version)
    except PipelineConfigError as exc:
        ap.error(str(exc))
    adapter = adapter_path(version)
    merged_out = merged_path(version)
    if not BASE_MODEL.is_dir():
        raise FileNotFoundError(f"base model not found: {BASE_MODEL}")
    if not adapter.is_dir():
        raise FileNotFoundError(f"LoRA adapter not found: {adapter}")

    logging.getLogger("torchao").setLevel(logging.ERROR)
    import torch
    from peft import PeftModel
    from transformers import AutoTokenizer, Gemma4ForConditionalGeneration

    print(f"Loading base {BASE_MODEL} in bf16...")
    model = Gemma4ForConditionalGeneration.from_pretrained(
        str(BASE_MODEL), device_map="auto", torch_dtype=torch.bfloat16)
    tok = AutoTokenizer.from_pretrained(str(BASE_MODEL))
    print(f"Loading adapter {adapter}")
    model = PeftModel.from_pretrained(model, str(adapter))
    print("Merging adapter...")
    model = model.merge_and_unload()
    print(f"Saving merged model -> {merged_out}")
    model.save_pretrained(str(merged_out))
    tok.save_pretrained(str(merged_out))
    print("Merge complete.")


if __name__ == "__main__":
    main()
