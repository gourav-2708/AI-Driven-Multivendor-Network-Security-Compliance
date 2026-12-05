"""Shared pieces of probe_gpu.py and train.py: settings, model, optimizer, precision."""
import os
import random
import tomllib
from pathlib import Path

import numpy as np
import torch

ML_DIR = Path(__file__).resolve().parent
ROOT = ML_DIR.parent
os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")   # Windows without Developer Mode
# Transformers 5 swaps in GPU kernels fetched from the Hugging Face Hub whenever
# model.train()/eval() is called. That is a network round trip per call (slow, and
# fails when the Hub rate-limits); PyTorch's built-in kernels are used instead.
os.environ.setdefault("USE_HUB_KERNELS", "NO")


def load_config(path=None):
    with open(path or ML_DIR / "train_config.toml", "rb") as f:
        return tomllib.load(f)


def example_text(example):
    """What the model reads for one config line (same format the dashboard uses)."""
    from build_dataset import model_input
    return model_input(example["vendor"], example["context"], example["line"])


def seed_everything(seed):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


def setup_backends(cfg):
    if cfg["train"].get("tf32", True):
        torch.backends.cuda.matmul.allow_tf32 = True
        torch.backends.cudnn.allow_tf32 = True
        torch.set_float32_matmul_precision("high")
    torch.backends.cudnn.benchmark = True


def autocast_dtype(cfg):
    """bf16 on Ampere and newer, fp16 on older GPUs, none on CPU."""
    wanted = cfg["train"]["precision"]
    if not torch.cuda.is_available() or wanted == "fp32":
        return None
    if wanted == "bf16" and torch.cuda.is_bf16_supported():
        return torch.bfloat16
    return torch.float16


def build_model(cfg, num_labels, device):
    from transformers import AutoModelForSequenceClassification

    settings = cfg["model"]
    kwargs = {"num_labels": num_labels, "problem_type": "multi_label_classification"}
    try:
        model = AutoModelForSequenceClassification.from_pretrained(
            settings["name"], attn_implementation="sdpa", **kwargs)
    except (ValueError, ImportError):          # architecture without an SDPA path
        model = AutoModelForSequenceClassification.from_pretrained(settings["name"], **kwargs)
    if hasattr(model.config, "reference_compile"):
        model.config.reference_compile = False  # ModernBERT: torch.compile needs Triton, absent on Windows
    if settings.get("freeze_embeddings"):
        for param in model.get_input_embeddings().parameters():
            param.requires_grad = False
    if settings.get("gradient_checkpointing"):
        model.gradient_checkpointing_enable()
    return model.to(device)


def build_optimizer(cfg, model):
    """8-bit AdamW from bitsandbytes when asked and available, else fused PyTorch AdamW."""
    t = cfg["train"]
    decay, no_decay = [], []
    for name, param in model.named_parameters():
        if not param.requires_grad:
            continue
        if param.ndim < 2 or "norm" in name.lower() or name.endswith(".bias"):
            no_decay.append(param)
        else:
            decay.append(param)
    groups = [{"params": decay, "weight_decay": t["weight_decay"]},
              {"params": no_decay, "weight_decay": 0.0}]
    if t["optimizer"] == "adamw_8bit" and torch.cuda.is_available():
        try:
            import bitsandbytes as bnb
            return bnb.optim.AdamW8bit(groups, lr=t["learning_rate"]), "adamw_8bit"
        except Exception as exc:  # noqa: BLE001  - any import/CUDA problem falls back
            print(f"bitsandbytes unavailable ({exc}); using fused AdamW")
    return torch.optim.AdamW(groups, lr=t["learning_rate"], fused=torch.cuda.is_available()), "adamw_fused"


def count_params(model):
    total = sum(p.numel() for p in model.parameters())
    trainable = sum(p.numel() for p in model.parameters() if p.requires_grad)
    return total, trainable
