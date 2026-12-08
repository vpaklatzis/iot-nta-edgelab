"""QLoRA fine-tune google/gemma-4-E2B-it (via the ungated unsloth mirror) on the PER-PROTOCOL IoT-NTA
task. Adapted from the archived train_combined8.py with three changes for this project:
  1. Base = the raw E2B checkpoint directly (NO Stage 1, NO resize_token_embeddings).
  2. The per-protocol prompt is ALREADY baked into each example's user content (prepare_data.build_prompt),
     so we do NOT prepend a system prompt here — the input is the user content verbatim (train/serve parity).
  3. layers_to_transform is derived from config.num_hidden_layers (E2B = 35, not E4B's 42).

After training: merge.py, then export_gguf.py.
"""
import argparse
import json
import logging
import os
import random
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from pipeline_config import (  # noqa: E402
    BASE_MODEL,
    DATA_DIR,
    PROTOCOLS,
    PipelineConfigError,
    adapter_path,
    require_version,
    selected_protocols,
)
from windowing import MAX_LEN, fit_window, truncate_window  # noqa: E402

EPOCHS = 2       # iterate v2: fewer epochs to reduce over-baking the benign prior (3ep over-collapsed amp->benign)
GRAD_ACCUM = 16
LR = 1e-4
WARMUP = 5
LORA_DROPOUT = 0.1
TURN_END = "<turn|>\n"
# Up-weight the two historically weak positive classes; everything else remains neutral.
CLASS_WEIGHT = {"CoAP Amplification": 2.5,   # iterate v2: stronger push on amp (1.5 still collapsed to benign)
                "Telnet Brute Force": 2.0}   # v5: the class v3 confused with TCP Scan (9/15 live) — push the boundary (v4/v5)
DEFAULT_SEED = 3407

# Compatibility for older callers; the implementation now lives in the lightweight shared module.
_truncate_window = truncate_window


def build_examples(tok, datasets):
    exs = []
    kept, trunc, dropped = Counter(), Counter(), Counter()

    def ptoks(content):
        # content ALREADY contains the per-protocol prompt + window (no extra system prompt).
        prompt = tok.apply_chat_template(
            [{"role": "user", "content": content}], tokenize=False, add_generation_prompt=True)
        return tok(prompt, add_special_tokens=False)["input_ids"]

    for ds in (Path(path) for path in datasets):
        if not ds.is_file() or ds.stat().st_size == 0:
            raise FileNotFoundError(f"missing or empty training dataset: {ds}")
        with ds.open(encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                convo = json.loads(line)["messages"]
                cls = json.loads(convo[1]["content"]).get("Label", "Benign")
                content = convo[0]["content"]
                c = tok(convo[1]["content"] + TURN_END, add_special_tokens=False)["input_ids"]
                fitted = fit_window(
                    content, lambda candidate: len(ptoks(candidate)) + len(c), budget=MAX_LEN
                )
                if not fitted.fits:
                    dropped[cls] += 1
                    continue
                content = fitted.content
                p = ptoks(content)
                exs.append((p + c, [-100] * len(p) + list(c), cls))
                kept[cls] += 1
                if fitted.truncated:
                    trunc[cls] += 1
    print(f"examples: {len(exs)}  kept-per-class={dict(kept)}")
    print(f"  truncated-to-fit: {dict(trunc)}  |  dropped (too big): {dict(dropped)}")
    return exs


def _default_train_protocols(version):
    # v3 was a CoAP+MQTT model. v5 introduced the TCP arm; v4 was retrained (Dec 2026) with the
    # same TCP windows, distilled from its own 31B teacher, so both train on all three.
    return ("coap", "mqtt") if version == "_v3" else PROTOCOLS


def optimizer_step_count(num_examples, epochs=EPOCHS, grad_accum=GRAD_ACCUM):
    """Number of optimizer/scheduler steps when each epoch flushes its final partial group."""
    if num_examples <= 0 or epochs <= 0 or grad_accum <= 0:
        raise ValueError("num_examples, epochs, and grad_accum must all be positive")
    return ((num_examples + grad_accum - 1) // grad_accum) * epochs


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", help="artifact suffix such as _v4 (defaults to required NTA_VER)")
    ap.add_argument("--protocols", help="comma-separated training subset (or NTA_PROTOS)")
    args = ap.parse_args(argv)
    try:
        version = require_version(args.version)
        protocols = selected_protocols(
            args.protocols,
            default=_default_train_protocols(version),
        )
    except PipelineConfigError as exc:
        ap.error(str(exc))

    datasets = [DATA_DIR / f"{proto}_train{version}.jsonl" for proto in protocols]
    missing = [str(path) for path in datasets if not path.is_file() or path.stat().st_size == 0]
    if missing:
        raise FileNotFoundError(
            f"missing or empty versioned training data for {version}: {', '.join(missing)}"
        )
    if not BASE_MODEL.is_dir():
        raise FileNotFoundError(f"base model not found: {BASE_MODEL}")
    adapter_out = adapter_path(version)
    try:
        seed = int(os.environ.get("TRAIN_SEED", str(DEFAULT_SEED)))
    except ValueError as exc:
        raise ValueError("TRAIN_SEED must be an integer") from exc

    # Heavy imports stay inside the GPU entry point. Distillation and unit tests can import the
    # shared data/window helpers without loading torch, bitsandbytes, transformers, or peft.
    logging.getLogger("torchao").setLevel(logging.ERROR)
    import torch
    from peft import LoraConfig, TaskType, get_peft_model
    from torch.nn.utils import clip_grad_norm_
    from transformers import (AutoTokenizer, BitsAndBytesConfig,
                              Gemma4ForConditionalGeneration,
                              get_cosine_schedule_with_warmup)

    torch.manual_seed(seed)
    print(f"Loading {BASE_MODEL} in 4-bit (QLoRA)... [seed={seed}]")
    bnb = BitsAndBytesConfig(
        load_in_4bit=True, bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
    model = Gemma4ForConditionalGeneration.from_pretrained(
        str(BASE_MODEL), quantization_config=bnb, device_map="auto",
        torch_dtype=torch.bfloat16, attn_implementation="sdpa")
    tok = AutoTokenizer.from_pretrained(str(BASE_MODEL))

    n_layers = model.config.text_config.num_hidden_layers   # E2B = 35 (do NOT hardcode 42)
    print(f"language-model layers: {n_layers}")
    lora = LoraConfig(
        r=32, lora_alpha=64, lora_dropout=LORA_DROPOUT, bias="none", task_type=TaskType.CAUSAL_LM,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        layers_pattern="language_model.layers", layers_to_transform=list(range(n_layers)))
    model = get_peft_model(model, lora)
    model.config.use_cache = False
    model.gradient_checkpointing_enable()
    model.enable_input_require_grads()
    model.print_trainable_parameters()
    model.train()

    exs = build_examples(tok, datasets)
    if not exs:
        raise ValueError("no training examples fit the configured token budget")
    params = [p for p in model.parameters() if p.requires_grad]
    opt = torch.optim.AdamW(params, lr=LR, weight_decay=0.01)
    total_steps = optimizer_step_count(len(exs))
    sched = get_cosine_schedule_with_warmup(opt, WARMUP, total_steps)
    print(f"optimizer steps: {total_steps}  (examples={len(exs)} epochs={EPOCHS} accum={GRAD_ACCUM})")
    print(f"class weights: {CLASS_WEIGHT}")

    dev = model.device
    rng = random.Random(seed)
    step, running, seen = 0, 0.0, 0
    for epoch in range(EPOCHS):
        order = list(range(len(exs)))
        rng.shuffle(order)
        opt.zero_grad()
        for j, idx in enumerate(order):
            ids, labels, cls = exs[idx]
            out = model(input_ids=torch.tensor([ids], device=dev),
                        labels=torch.tensor([labels], device=dev))
            loss = out.loss * CLASS_WEIGHT.get(cls, 1.0)
            group_start = (j // GRAD_ACCUM) * GRAD_ACCUM
            group_size = min(GRAD_ACCUM, len(order) - group_start)
            (loss / group_size).backward()
            running += float(out.loss.detach()); seen += 1
            if (j + 1) % GRAD_ACCUM == 0 or j + 1 == len(order):
                clip_grad_norm_(params, 1.0)
                opt.step(); sched.step(); opt.zero_grad()
                step += 1
                if step % 10 == 0 or step == 1:
                    print(f"  epoch {epoch} step {step}/{total_steps} loss={running/max(seen,1):.4f} "
                          f"lr={sched.get_last_lr()[0]:.2e}", flush=True)
                    running, seen = 0.0, 0
        print(f"== epoch {epoch} done ==", flush=True)

    print(f"Saving adapter to {adapter_out}...")
    model.save_pretrained(str(adapter_out))
    tok.save_pretrained(str(adapter_out))
    print("Done.")


if __name__ == "__main__":
    main()
