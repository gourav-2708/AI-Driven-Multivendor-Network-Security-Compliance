"""
Report the GPU and measure the largest training batch that fits on it.

Runs real forward/backward/optimizer steps of the configured model at the
worst-case sequence length (every line padded to max_length), so the numbers
hold for any batch the trainer can produce.

    .venv-ml/Scripts/python.exe ml/probe_gpu.py
"""
import json
import platform
import sys
import time

import torch

import trainlib

HEADROOM = 0.90   # use at most 90% of the VRAM that is free when the probe starts


def versions():
    import transformers
    lines = [f"Python        {platform.python_version()}",
             f"PyTorch       {torch.__version__} (CUDA {torch.version.cuda}, cuDNN {torch.backends.cudnn.version()})",
             f"Transformers  {transformers.__version__}"]
    try:
        import bitsandbytes
        lines.append(f"bitsandbytes  {bitsandbytes.__version__}")
    except Exception as exc:  # noqa: BLE001
        lines.append(f"bitsandbytes  unavailable ({exc.__class__.__name__})")
    return lines


def main():
    cfg = trainlib.load_config(sys.argv[1] if len(sys.argv) > 1 else None)
    trainlib.setup_backends(cfg)
    print("\n".join(versions()))
    if not torch.cuda.is_available():
        sys.exit("\nCUDA is not available to PyTorch: check the NVIDIA driver and that the CUDA build of torch is installed.")

    device = torch.device("cuda")
    props = torch.cuda.get_device_properties(device)
    free0, total = torch.cuda.mem_get_info()
    gb = 2 ** 30
    print(f"\nGPU           {props.name}, compute {props.major}.{props.minor}, {props.multi_processor_count} SMs")
    print(f"VRAM          {total / gb:.2f} GB total, {free0 / gb:.2f} GB free "
          f"({(total - free0) / gb:.2f} GB used by other programs and the CUDA context)")
    print(f"bf16          {'yes' if torch.cuda.is_bf16_supported() else 'no'}")

    labels_file = trainlib.ML_DIR / "data" / "labels.json"
    num_labels = len(json.loads(labels_file.read_text())["labels"]) if labels_file.exists() else 28
    model = trainlib.build_model(cfg, num_labels, device)
    optimizer, opt_name = trainlib.build_optimizer(cfg, model)
    amp = trainlib.autocast_dtype(cfg)
    total_p, trainable_p = trainlib.count_params(model)
    length = cfg["model"]["max_length"]
    print(f"\nModel         {cfg['model']['name']}: {total_p / 1e6:.0f}M params, {trainable_p / 1e6:.0f}M trained")
    print(f"Settings      {opt_name}, autocast {amp}, max_length {length}, "
          f"gradient checkpointing {'on' if cfg['model'].get('gradient_checkpointing') else 'off'}")
    print(f"Budget        {HEADROOM * free0 / gb:.2f} GB ({HEADROOM:.0%} of free VRAM)\n")

    loss_fn = torch.nn.BCEWithLogitsLoss()
    model.train()
    best = None
    print(f"{'batch':>6} {'peak VRAM':>10} {'lines/s':>9}  result")
    for batch in (8, 16, 32, 64, 128, 256):
        torch.cuda.empty_cache()
        torch.cuda.reset_peak_memory_stats()
        ids = torch.randint(1000, 30000, (batch, length), device=device)
        mask = torch.ones_like(ids)
        target = (torch.rand(batch, num_labels, device=device) > 0.9).float()
        try:
            for step in range(4):                      # 1 warm-up step, 3 timed
                if step == 1:
                    torch.cuda.synchronize()
                    start = time.perf_counter()
                with torch.autocast("cuda", dtype=amp, enabled=amp is not None):
                    logits = model(input_ids=ids, attention_mask=mask).logits
                loss_fn(logits.float(), target).backward()
                optimizer.step()
                optimizer.zero_grad(set_to_none=True)
            torch.cuda.synchronize()
            per_step = (time.perf_counter() - start) / 3
        except torch.cuda.OutOfMemoryError:
            print(f"{batch:>6} {'-':>10} {'-':>9}  out of memory")
            break
        peak = torch.cuda.max_memory_reserved()
        fits = peak <= HEADROOM * free0
        verdict = "fits" if fits else "over budget (Windows would spill into slow shared memory)"
        print(f"{batch:>6} {peak / gb:>8.2f} GB {batch / per_step:>9.0f}  {verdict}")
        if not fits:
            break
        best = (batch, peak, batch / per_step)
        del ids, mask, target, logits

    if best is None:
        print("\nEven batch 8 does not fit: turn on gradient_checkpointing or lower max_length.")
        return
    batch, peak, speed = best
    accum = max(1, cfg["train"].get("effective_batch", 32) // batch)
    print(f"\nRecommended   batch_size = {batch}, grad_accum_steps = {accum} "
          f"(peak {peak / gb:.2f} GB, ~{speed:.0f} lines/s at worst-case length)")


if __name__ == "__main__":
    main()
