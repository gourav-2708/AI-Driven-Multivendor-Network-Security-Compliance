"""
Build line-level training data for the risky-config classifier.

The audit engine is the labeller. For every config, each line is deleted in
turn and the config is audited again: the findings that disappear are the
rules that line triggers. A line that triggers nothing is labelled safe.

    .venv-ml/Scripts/python.exe ml/build_dataset.py                 # tests/fixtures
    .venv-ml/Scripts/python.exe ml/build_dataset.py --input D:/backups/configs

Writes ml/data/lines.jsonl (one example per line) and ml/data/labels.json.
"""
import argparse
import collections
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "build" / "release" / ("net-audit.exe" if sys.platform == "win32" else "net-audit")
OUT_DIR = Path(__file__).resolve().parent / "data"

# PAN-OS XML is skipped: deleting one line of XML breaks the document, not a setting.
EXTENSIONS = {".cfg", ".conf", ".txt"}
# Lines that only open or close a block carry no setting of their own.
STRUCTURAL = {"", "!", "}", "{", "end", "next", "exit", "quit", "#"}
# Some sections name a source line, e.g. "ACL 'X' entry 1 (line 68)". Deleting any
# earlier line shifts that number, so it is dropped before findings are compared.
LINE_REF = re.compile(r"\s*\(line \d+\)")


def audit_folder(folder, vendor=None):
    """Audit every config in folder; return {file name: (vendor, Counter of (rule, section))}."""
    cmd = [str(BINARY), "--dir", str(folder), "--format", "json",
           "--no-color", "--exit-zero", "--quiet"]
    if vendor:
        cmd += ["--vendor", vendor]
    run = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if not run.stdout.strip():
        return {}
    report = json.loads(run.stdout)
    devices = report["devices"] if report.get("report_type") == "aggregate" else [report]
    results = {}
    for device in devices:
        name = Path(device["source"].replace("\\", "/")).name
        findings = collections.Counter((f["rule_id"], LINE_REF.sub("", f["section"]))
                                       for f in device["findings"])
        results[name] = (device["vendor"], findings)
    return results


def section_context(lines, index, depth=2):
    """The enclosing block headers of a line, found by indentation (IOS, EOS, FortiOS, JunOS)."""
    line = lines[index]
    indent = len(line) - len(line.lstrip())
    parents = []
    for previous in reversed(lines[:index]):
        stripped = previous.strip()
        if not stripped or stripped in STRUCTURAL:
            continue
        previous_indent = len(previous) - len(previous.lstrip())
        if previous_indent < indent:
            parents.append(stripped.rstrip("{").strip())
            indent = previous_indent
            if indent == 0 or len(parents) == depth:
                break
    return " > ".join(reversed(parents))


def is_comment(stripped):
    return stripped.startswith(("!", "#", "/*", "//")) and not stripped.startswith("#config")


def is_setting(stripped):
    """Whether a stripped line carries a setting (the lines the model is trained and run on)."""
    return not (stripped in STRUCTURAL or stripped.endswith("{") or is_comment(stripped))


def model_input(vendor, context, line):
    """The text the classifier reads for one line; shared by training and the dashboard."""
    return f"{vendor} | {context or '-'} | {line.strip()[:400]}"


def label_config(path):
    raw = path.read_bytes().decode("utf-8-sig", errors="replace")
    lines = raw.splitlines()
    ext = path.suffix.lower()

    with tempfile.TemporaryDirectory(prefix="net-audit-ml-") as tmp:
        tmp = Path(tmp)
        (tmp / f"original{ext}").write_text("\n".join(lines) + "\n", encoding="utf-8")
        baseline = audit_folder(tmp)
        if f"original{ext}" not in baseline:
            return None, []          # unknown vendor or unreadable
        vendor, original = baseline[f"original{ext}"]

        candidates = []
        for i, line in enumerate(lines):
            if not is_setting(line.strip()):
                continue
            variant = lines[:i] + lines[i + 1:]
            name = f"L{i:06d}{ext}"
            (tmp / name).write_text("\n".join(variant) + "\n", encoding="utf-8")
            candidates.append((i, name))
        (tmp / f"original{ext}").unlink()
        ablated = audit_folder(tmp, vendor) if candidates else {}

    examples = []
    for i, name in candidates:
        if name not in ablated:
            continue                 # the variant no longer parses: no reliable label
        removed = original - ablated[name][1]
        rules = sorted({rule for rule, _section in removed})
        examples.append({
            "file": path.name,
            "vendor": vendor,
            "line_no": i + 1,
            "context": section_context(lines, i),
            "line": lines[i].strip()[:400],
            "labels": rules,
        })
    return vendor, examples


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input", action="append", type=Path,
                        help="folder of configs, searched recursively (repeatable; default tests/fixtures)")
    args = parser.parse_args()
    if not BINARY.exists():
        sys.exit(f"Audit engine not found at {BINARY}; build it first (make, or see ml/README.md).")

    folders = args.input or [ROOT / "tests" / "fixtures"]
    files = sorted(p for folder in folders for p in folder.rglob("*")
                   if p.is_file() and p.suffix.lower() in EXTENSIONS)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    label_counts = collections.Counter()
    total = risky = 0
    with open(OUT_DIR / "lines.jsonl", "w", encoding="utf-8") as out:
        for path in files:
            vendor, examples = label_config(path)
            if vendor is None:
                print(f"  skip  {path.name} (not audited)")
                continue
            flagged = sum(1 for e in examples if e["labels"])
            print(f"  {vendor:9s} {path.name:40s} {len(examples):5d} lines, {flagged:4d} risky")
            for example in examples:
                out.write(json.dumps(example) + "\n")
                label_counts.update(example["labels"])
            total += len(examples)
            risky += flagged

    labels = sorted(label_counts)
    (OUT_DIR / "labels.json").write_text(json.dumps(
        {"labels": labels, "counts": {k: label_counts[k] for k in labels}}, indent=2), encoding="utf-8")
    print(f"\n{total} lines from {len(files)} files, {risky} risky, {len(labels)} rules seen")
    print(f"Wrote {OUT_DIR / 'lines.jsonl'}")


if __name__ == "__main__":
    main()
