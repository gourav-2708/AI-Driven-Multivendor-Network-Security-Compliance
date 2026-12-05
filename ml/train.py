"""
Fine-tune the risky-config line classifier with the settings in ml/train_config.toml.

    .venv-ml/Scripts/python.exe ml/build_dataset.py     # once, or after adding configs
    .venv-ml/Scripts/python.exe ml/train.py
    .venv-ml/Scripts/python.exe ml/train.py --epochs 1  # quick check

The best checkpoint (by validation micro-F1) is saved to ml/runs/<time>/best,
with the tokenizer and label list, ready for AutoModelForSequenceClassification.
"""
import argparse
import json
import math
import random
import time

import torch
from sklearn.metrics import classification_report, f1_score, precision_score, recall_score
from torch.utils.data import DataLoader
from transformers import AutoTokenizer, get_linear_schedule_with_warmup

import trainlib


def split_by_file(examples, val_fraction, seed):
    files = sorted({e["file"] for e in examples})
    random.Random(seed).shuffle(files)
    val_files = set(files[:max(1, round(len(files) * val_fraction))])
    train = [e for e in examples if e["file"] not in val_files]
    val = [e for e in examples if e["file"] in val_files]
    return train, val, sorted(val_files)


def encode(examples, tokenizer, labels, max_length):
    index = {label: i for i, label in enumerate(labels)}
    texts = [trainlib.example_text(e) for e in examples]
    full = tokenizer(texts)["input_ids"]
    truncated = sum(len(ids) > max_length for ids in full)
    items = []
    for example, ids in zip(examples, full):
        target = torch.zeros(len(labels))
        for label in example["labels"]:
            if label in index:
                target[index[label]] = 1.0
        if len(ids) > max_length:
            ids = ids[:max_length - 1] + ids[-1:]      # keep the closing special token
        items.append({"input_ids": ids, "labels": target})
    lengths = sorted(len(ids) for ids in full)
    return items, truncated, lengths


def collate(pad_id):
    def pad(batch):
        width = max(len(item["input_ids"]) for item in batch)
        ids = torch.full((len(batch), width), pad_id, dtype=torch.long)
        mask = torch.zeros((len(batch), width), dtype=torch.long)
        for row, item in enumerate(batch):
            n = len(item["input_ids"])
            ids[row, :n] = torch.tensor(item["input_ids"])
            mask[row, :n] = 1
        return ids, mask, torch.stack([item["labels"] for item in batch])
    return pad


@torch.no_grad()
def evaluate(model, loader, device, amp, threshold):
    model.eval()
    probs, targets = [], []
    for ids, mask, y in loader:
        with torch.autocast(device.type, dtype=amp, enabled=amp is not None):
            logits = model(input_ids=ids.to(device), attention_mask=mask.to(device)).logits
        probs.append(torch.sigmoid(logits.float()).cpu())
        targets.append(y)
    y = torch.cat(targets).numpy().astype(int)
    pred = (torch.cat(probs).numpy() >= threshold).astype(int)
    risky_true, risky_pred = y.any(1), pred.any(1)
    metrics = {
        "micro_f1": f1_score(y, pred, average="micro", zero_division=0),
        "risky_precision": precision_score(risky_true, risky_pred, zero_division=0),
        "risky_recall": recall_score(risky_true, risky_pred, zero_division=0),
        "risky_f1": f1_score(risky_true, risky_pred, zero_division=0),
    }
    return metrics, y, pred


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", help="settings file (default ml/train_config.toml)")
    parser.add_argument("--epochs", type=int)
    parser.add_argument("--batch-size", type=int)
    args = parser.parse_args()

    cfg = trainlib.load_config(args.config)
    t = cfg["train"]
    if args.epochs:
        t["epochs"] = args.epochs
    if args.batch_size:
        t["batch_size"] = args.batch_size
    trainlib.seed_everything(t["seed"])
    trainlib.setup_backends(cfg)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    if device.type != "cuda":
        print("WARNING: CUDA is not available; training on the CPU will be slow.")

    data_dir = trainlib.ML_DIR / "data"
    if not (data_dir / "lines.jsonl").exists():
        raise SystemExit("No dataset yet: run ml/build_dataset.py first.")
    with open(data_dir / "lines.jsonl", encoding="utf-8") as f:
        examples = [json.loads(line) for line in f]
    labels = json.loads((data_dir / "labels.json").read_text())["labels"]
    train_ex, val_ex, val_files = split_by_file(examples, t["val_fraction"], t["seed"])

    tokenizer = AutoTokenizer.from_pretrained(cfg["model"]["name"])
    max_length = cfg["model"]["max_length"]
    train_ds, cut_train, lengths = encode(train_ex, tokenizer, labels, max_length)
    val_ds, cut_val, _ = encode(val_ex, tokenizer, labels, max_length)
    print(f"Data          {len(train_ds)} train / {len(val_ds)} val lines, {len(labels)} rules; "
          f"val files: {', '.join(val_files)}")
    print(f"Tokens        median {lengths[len(lengths) // 2]}, p99 {lengths[int(len(lengths) * .99)]}, "
          f"max {lengths[-1]}; truncated at {max_length}: {cut_train + cut_val}")

    pad = collate(tokenizer.pad_token_id)
    train_loader = DataLoader(train_ds, batch_size=t["batch_size"], shuffle=True, collate_fn=pad,
                              num_workers=t["num_workers"], pin_memory=device.type == "cuda",
                              generator=torch.Generator().manual_seed(t["seed"]))
    val_loader = DataLoader(val_ds, batch_size=t["batch_size"] * 2, collate_fn=pad,
                            num_workers=t["num_workers"], pin_memory=device.type == "cuda")

    model = trainlib.build_model(cfg, len(labels), device)
    optimizer, opt_name = trainlib.build_optimizer(cfg, model)
    amp = trainlib.autocast_dtype(cfg)
    accum = t["grad_accum_steps"]
    total_steps = math.ceil(len(train_loader) / accum) * t["epochs"]
    scheduler = get_linear_schedule_with_warmup(optimizer, int(total_steps * t["warmup_ratio"]), total_steps)
    scaler = torch.amp.GradScaler("cuda", enabled=amp == torch.float16)
    trainable = [p for p in model.parameters() if p.requires_grad]
    total_p, trainable_p = trainlib.count_params(model)
    print(f"Model         {cfg['model']['name']}: {total_p / 1e6:.0f}M params, {trainable_p / 1e6:.0f}M trained; "
          f"{opt_name}, autocast {amp}, batch {t['batch_size']} x {accum}, {total_steps} steps")

    y_train = torch.stack([item["labels"] for item in train_ds])
    positives = y_train.sum(0)
    negatives = len(y_train) - positives
    pos_weight = torch.where(positives > 0, (negatives / positives.clamp(min=1)).clamp(max=t["pos_weight_cap"]),
                             torch.ones_like(positives))
    loss_fn = torch.nn.BCEWithLogitsLoss(pos_weight=pos_weight.to(device))

    run_dir = trainlib.ROOT / t["output_dir"] / time.strftime("%Y%m%d-%H%M%S")
    best_score, stale, history, best_report = -1.0, 0, [], ""
    if device.type == "cuda":
        torch.cuda.reset_peak_memory_stats()
    started = time.perf_counter()

    for epoch in range(1, t["epochs"] + 1):
        model.train()
        epoch_start, seen, running = time.perf_counter(), 0, 0.0
        optimizer.zero_grad(set_to_none=True)
        for i, (ids, mask, y) in enumerate(train_loader):
            ids, mask, y = (x.to(device, non_blocking=True) for x in (ids, mask, y))
            with torch.autocast(device.type, dtype=amp, enabled=amp is not None):
                logits = model(input_ids=ids, attention_mask=mask).logits
            loss = loss_fn(logits.float(), y) / accum
            scaler.scale(loss).backward()
            if (i + 1) % accum == 0 or i + 1 == len(train_loader):
                scaler.unscale_(optimizer)
                torch.nn.utils.clip_grad_norm_(trainable, t["max_grad_norm"])
                scaler.step(optimizer)
                scaler.update()
                scheduler.step()
                optimizer.zero_grad(set_to_none=True)
            running += loss.item() * accum * ids.size(0)
            seen += ids.size(0)
        if device.type == "cuda":
            torch.cuda.synchronize()
        speed = seen / (time.perf_counter() - epoch_start)

        metrics, y_val, pred = evaluate(model, val_loader, device, amp, t["threshold"])
        peak = torch.cuda.max_memory_reserved() / 2 ** 30 if device.type == "cuda" else 0.0
        history.append({"epoch": epoch, "loss": running / seen, "lines_per_s": speed, "peak_vram_gb": peak, **metrics})
        print(f"epoch {epoch:2d}  loss {running / seen:.4f}  val micro-F1 {metrics['micro_f1']:.3f}  "
              f"risky P/R {metrics['risky_precision']:.2f}/{metrics['risky_recall']:.2f}  "
              f"{speed:5.0f} lines/s  peak VRAM {peak:.2f} GB")

        if metrics["micro_f1"] > best_score:
            best_score, stale = metrics["micro_f1"], 0
            best_dir = run_dir / "best"
            model.save_pretrained(best_dir)
            tokenizer.save_pretrained(best_dir)
            (best_dir / "labels.json").write_text(json.dumps(labels, indent=2))
            present = [i for i in range(len(labels)) if y_val[:, i].any() or pred[:, i].any()]
            best_report = classification_report(y_val[:, present], pred[:, present], zero_division=0,
                                                 target_names=[labels[i] for i in present])
        else:
            stale += 1
            if stale >= t["early_stopping_patience"]:
                print(f"No improvement for {stale} epochs; stopping.")
                break

    minutes = (time.perf_counter() - started) / 60
    (run_dir / "metrics.json").write_text(json.dumps(
        {"settings": cfg, "val_files": val_files, "best_micro_f1": best_score,
         "minutes": minutes, "history": history}, indent=2, default=str))
    print(f"\nBest val micro-F1 {best_score:.3f} in {minutes:.1f} min; saved to {run_dir / 'best'}")
    print("Per rule on the validation files (best epoch):\n" + best_report)


if __name__ == "__main__":
    main()
