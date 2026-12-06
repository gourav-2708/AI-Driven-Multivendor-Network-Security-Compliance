# Risky-config line classifier

A small code model (CodeBERT, 125M parameters) that reads one config line with
its vendor and section and predicts which net-audit rules it triggers. The
labels come from the audit engine itself: `build_dataset.py` deletes each line
in turn, re-audits, and records which findings disappear.

## Use the trained model without training

The trained model (442 MB zip) is too large for the repository, so it is
attached to the
[`model-v1` release](https://github.com/gourav-2708/AI-Driven-Multivendor-Network-Security-Compliance/releases/tag/model-v1).
From the repo root:

```powershell
gh release download model-v1 --pattern "*.zip"
Expand-Archive net-audit-line-classifier-model-v1.zip -DestinationPath ml\runs
```

This creates `ml\runs\20261205-211950\best`, which the dashboard finds on its
own. You still need the `.venv-ml` environment below (PyTorch) to run it.

## Commands (from the repo root, PowerShell)

```powershell
uv venv --python 3.12 .venv-ml
uv pip install --python .venv-ml torch --torch-backend=auto
uv pip install --python .venv-ml -r ml/requirements.txt
.\.venv-ml\Scripts\python.exe ml\build_dataset.py            # add --input <folder> for more configs
.\.venv-ml\Scripts\python.exe ml\probe_gpu.py                # what fits on this GPU
.\.venv-ml\Scripts\python.exe ml\train.py                    # best model -> ml\runs\<time>\best
```

`build_dataset.py` needs the compiled engine at `build/release/net-audit.exe`.

## In the web dashboard

`frontends/web/ai.py` loads the newest `ml/runs/*/best` (or the folder in
`NET_AUDIT_AI_MODEL`) and adds an **AI review** section to every audit result.
It needs PyTorch, so start the dashboard from this environment:

```powershell
uv pip install --python .venv-ml -r frontends/web/requirements.txt
.\.venv-ml\Scripts\python.exe frontends\web\app.py
```

Started from the plain `.venv` (or in Docker / on Vercel) the dashboard runs
without AI review. `NET_AUDIT_AI=0` turns it off. The first audit after a
start loads the model (~40 s); later audits add about half a second.
`/api/health` shows whether it is on.

## Settings for this machine (`train_config.toml`)

RTX 3050 Laptop, 4 GB VRAM, of which about 2.9 GB is free with normal desktop
apps open.

| Setting | Value | Why |
|---|---|---|
| Model | `microsoft/codebert-base` | ~3x faster than ModernBERT-base here and fits twice the batch |
| Precision | bf16 autocast, TF32 | Ampere tensor cores; no loss scaling |
| Optimizer | 8-bit AdamW (bitsandbytes) | cuts optimizer memory ~4x |
| Frozen embeddings | yes | 39M fewer trained parameters |
| Batch | 32, no accumulation | largest that fits; 64 needs 4.05 GB |
| max_length | 128 | longest line is 71 tokens |
| LR / warmup / epochs | 5e-5 / 10% / 20, early stop after 5 | standard encoder fine-tuning |

Measured: 20 epochs in 2.1 minutes, peak 1.9 GB VRAM, ~130 lines/s.

## Notes

- `USE_HUB_KERNELS=NO` is set in `trainlib.py`: Transformers 5 otherwise
  downloads GPU kernels from the Hugging Face Hub on every `train()`/`eval()`,
  which made training very slow and crashed when the Hub rate-limited.
- Close GPU-heavy apps before training (animated wallpaper, emulators, game
  launchers): the RTX 3050 also drives the screen, since this CPU has no
  integrated graphics. Keep the laptop plugged in, in Turbo mode.
- With only the 26 test fixtures (968 lines) the model reaches a validation
  micro-F1 of about 0.46, and the validation split is mostly Fortinet. Accuracy
  will come from more real configs, not from more training time.
