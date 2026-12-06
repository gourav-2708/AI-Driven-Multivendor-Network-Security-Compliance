# -*- coding: utf-8 -*-
"""
Optional AI review: the risky-config line classifier trained in ml/.

After the rule engine audits a config, the classifier reads each setting line
and flags the ones it believes break a rule. Each device in the report gains
an "ai" entry. Lines the rules did not report for that rule are marked
`ai_only`: those are the ones worth a second look.

The feature switches itself off, and the dashboard works as before, when
PyTorch and Transformers are not installed (the Docker image and Vercel) or
no trained model is found. Choose the model with NET_AUDIT_AI_MODEL (a folder
saved by ml/train.py); by default the newest ml/runs/*/best is used. Set
NET_AUDIT_AI=0 to turn it off.

Nothing here stores configuration text: a flag keeps the line number, the
predicted rules and only the start of the command, with anything after a
password, secret, key or community keyword masked (see DATA-HANDLING.md).
"""
import json
import logging
import os
import re
import sys
import threading
from pathlib import Path

import config

log = logging.getLogger(__name__)

ML_DIR = config.ROOT_DIR / "ml"
MAX_LINES = 5000                  # per device; larger files are reviewed in part
BATCH = 64
# A word that names a credential: everything after it on the line is hidden.
# Matched anywhere in the word, so vendor spellings such as psksecret (FortiOS),
# wpa-psk, auth-password, private-key or phash are caught too. Over-masking a
# harmless word only shortens the shown command; under-masking leaks a secret.
SENSITIVE = re.compile(r"pass|pwd|secret|key|community|psk|token|credential|hash|md5|sha|"
                       r"^auth$|^priv$|^enable$", re.I)
# An XML element whose tag names a credential (PAN-OS <phash>, <password>, <key>):
# its text is hidden wherever it appears in the line.
SENSITIVE_XML = re.compile(r"(<([\w:.-]*(?:pass|secret|key|community|psk|token|credential|hash|auth|priv)"
                           r"[\w:.-]*)(?:\s[^>]*)?>)[^<]*(</\2\s*>)", re.I)
# A value that looks like a secret on its own, whatever word precedes it: a crypt
# or Junos $9$ hash, or a long base64-like blob (FortiOS ENC values, API keys).
SECRET_VALUE = re.compile(r"^[\"']?(\$[0-9a-z]{1,2}\$\S*|[A-Za-z0-9+/=]{28,})[\"';]?$")
MAX_WORDS = 6

_lock = threading.Lock()
_state = {"loaded": False, "model": None, "error": None}


def _model_dir():
    chosen = os.environ.get("NET_AUDIT_AI_MODEL", "").strip()
    if chosen:
        return Path(chosen)
    runs = sorted((ML_DIR / "runs").glob("*/best"))
    return runs[-1] if runs else None


def _load():
    """Load the model once; return it, or None when the feature is unavailable."""
    if _state["loaded"]:
        return _state["model"]
    with _lock:
        if _state["loaded"]:
            return _state["model"]
        _state["loaded"] = True
        if os.environ.get("NET_AUDIT_AI", "1") == "0":
            _state["error"] = "turned off (NET_AUDIT_AI=0)"
            return None
        folder = _model_dir()
        if not folder or not (folder / "labels.json").exists():
            _state["error"] = "no trained model (run ml/train.py)"
            return None
        try:
            os.environ.setdefault("USE_HUB_KERNELS", "NO")   # no Hub downloads at inference
            import torch
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
            if str(ML_DIR) not in sys.path:
                sys.path.insert(0, str(ML_DIR))
            import build_dataset                           # same line splitting as training
        except ImportError as err:
            _state["error"] = f"PyTorch/Transformers not installed ({err.name})"
            return None
        try:
            device = "cuda" if torch.cuda.is_available() else "cpu"
            model = AutoModelForSequenceClassification.from_pretrained(folder).to(device).eval()
            _state["model"] = {
                "torch": torch, "device": device, "model": model, "prep": build_dataset,
                "tokenizer": AutoTokenizer.from_pretrained(folder),
                "labels": json.loads((folder / "labels.json").read_text()),
                "name": folder.parent.name, "threshold": 0.5,
            }
            log.info("AI review: model %s on %s", folder, device)
        except Exception as err:                           # a broken model must not break audits
            log.exception("AI review: could not load %s", folder)
            _state["error"] = f"model failed to load ({type(err).__name__})"
        return _state["model"]


def status():
    """For /api/health and the page: whether AI review is on and with which model."""
    m = _load()
    if m:
        return {"enabled": True, "model": m["name"], "device": m["device"], "rules": len(m["labels"])}
    return {"enabled": False, "reason": _state["error"]}


def _looks_secret(word):
    bare = word.strip('"\';')
    return bool(SECRET_VALUE.match(word)) and any(c.isdigit() for c in bare) \
        and any(c.isalpha() for c in bare)


def _mask(line):
    """The first words of a command, with credentials hidden.

    Hidden: every word after a credential keyword, the text of XML elements
    whose tag names a credential, and any word that looks like a hash or a
    key blob on its own.
    """
    line = SENSITIVE_XML.sub(r"\1****\3", line.strip())
    words, out, hide = line.split(), [], False
    for word in words[:MAX_WORDS]:
        out.append("****" if hide or _looks_secret(word) else word)
        hide = hide or bool(SENSITIVE.search(word.strip('";')))
    if len(words) > MAX_WORDS:
        out.append("…")
    return " ".join(out)


def _review(m, path, vendor):
    raw = Path(path).read_bytes().decode("utf-8-sig", errors="replace")
    lines = raw.splitlines()
    prep, torch = m["prep"], m["torch"]
    items = [(i, prep.model_input(vendor, prep.section_context(lines, i), lines[i]))
             for i in range(len(lines)) if prep.is_setting(lines[i].strip())][:MAX_LINES]
    flags = []
    for start in range(0, len(items), BATCH):
        chunk = items[start:start + BATCH]
        enc = m["tokenizer"]([text for _, text in chunk], truncation=True, max_length=128,
                             padding=True, return_tensors="pt").to(m["device"])
        with torch.inference_mode():
            probs = torch.sigmoid(m["model"](**enc).logits.float()).cpu()
        for (i, _text), row in zip(chunk, probs):
            hits = [(m["labels"][k], float(p)) for k, p in enumerate(row) if p >= m["threshold"]]
            if hits:
                flags.append({"line": i + 1, "command": _mask(lines[i]),
                              "rules": [{"rule_id": r, "confidence": round(p, 3)}
                                        for r, p in sorted(hits, key=lambda h: -h[1])]})
    return flags, len(items)


def annotate(report):
    """Add an "ai" entry to every device of a fresh report. Call while the configs still exist."""
    if "error" in report:
        return report
    m = _load()
    if not m:
        return report
    devices = report.get("devices", []) if report.get("report_type") == "aggregate" else [report]
    for device in devices:
        path = device.get("source")
        if not path or not Path(path).is_file():
            continue
        try:
            flags, reviewed = _review(m, path, device.get("vendor", ""))
        except Exception:                                  # review is extra; never fail the audit
            log.exception("AI review failed for %s", device.get("hostname"))
            continue
        found = {f.get("rule_id") for f in device.get("findings", [])}
        for flag in flags:
            for rule in flag["rules"]:
                rule["ai_only"] = rule["rule_id"] not in found
        device["ai"] = {"model": m["name"], "lines_reviewed": reviewed, "flags": flags,
                        "ai_only": sum(any(r["ai_only"] for r in f["rules"]) for f in flags)}
    return report
