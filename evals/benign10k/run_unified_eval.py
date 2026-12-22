#!/usr/bin/env python3
"""Resumable Parallel Unified Evaluator for AntiBluff (10K+ Benign + DataDog Malicious).

Safety & Policy Guarantees:
  1. Local-only models enforced by default: verifies JEV_PROTOCOL != openai,
     loopback-only JEV_BASE_URL / LLM_BASE_URL / AGENT_BASE_URL, and empty OPENAI_API_KEY.
  2. Never executes any code from malicious packages: DataDog password-protected ZIPs
     (pwd=infected) are extracted with symlink/path-traversal/size/count guards into an
     ephemeral temp directory, scanned via `antibluff scan`, and deleted immediately.
  3. Shards `ANTIBLUFF_CACHE_DIR` per worker thread to eliminate `redb` lock contention.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BLOCKED_VERDICTS = {"SUSPICIOUS", "MALICIOUS_OR_CRITICAL"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

MAX_EXTRACTED_FILES = 25000
MAX_EXTRACTED_BYTES = 1024 * 1024 * 1024  # 1 GB
USER_AGENT = "antibluff-unified-eval/1.0"


# ---------------------------------------------------------------------------
# Local-Only Environment Enforcement
# ---------------------------------------------------------------------------


def parse_env_file(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not path.exists():
        raise FileNotFoundError(f"Env file not found: {path}")
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        env[key] = val
    return env


def validate_local_only_env(env: dict[str, str]) -> None:
    """Enforce AntiBluff's local-only model policy for evaluations."""
    openai_key = env.get("OPENAI_API_KEY", "").strip()
    if openai_key:
        raise ValueError("Local-only policy violation: OPENAI_API_KEY must be empty during eval runs.")

    jev_proto = env.get("JEV_PROTOCOL", "").strip().lower()
    if jev_proto == "openai":
        raise ValueError("Local-only policy violation: JEV_PROTOCOL=openai is forbidden; use JEV_PROTOCOL=systemone.")

    for var in ("JEV_BASE_URL", "LLM_BASE_URL", "AGENT_BASE_URL"):
        url = env.get(var, "").strip()
        if not url:
            continue
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        if "api.openai.com" in url.lower() or host not in LOOPBACK_HOSTS:
            raise ValueError(
                f"Local-only policy violation: {var}={url!r} must target a loopback host ({sorted(LOOPBACK_HOSTS)})."
            )


# ---------------------------------------------------------------------------
# Safe Malicious ZIP Extraction (Zero Execution)
# ---------------------------------------------------------------------------


def safe_extract_datadog_zip(zip_path: Path, dest_dir: Path, password: bytes = b"infected") -> int:
    """Extract a DataDog malicious package ZIP safely with traversal, symlink, and size guards."""
    dest_real = os.path.realpath(dest_dir)
    total_files = 0
    total_bytes = 0

    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            # Skip symlinks (POSIX S_IFLNK = 0o120000)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                continue

            # Guard against zip-slip / path traversal
            rel_norm = os.path.normpath(info.filename).lstrip("/")
            if rel_norm.startswith("..") or os.path.isabs(info.filename):
                continue
            target_path = os.path.realpath(os.path.join(dest_real, rel_norm))
            if not (target_path == dest_real or target_path.startswith(dest_real + os.sep)):
                continue

            total_files += 1
            if total_files > MAX_EXTRACTED_FILES:
                raise RuntimeError(f"Archive exceeds max file limit ({MAX_EXTRACTED_FILES})")
            total_bytes += info.file_size
            if total_bytes > MAX_EXTRACTED_BYTES:
                raise RuntimeError(f"Archive exceeds max byte limit ({MAX_EXTRACTED_BYTES})")

            out_file = Path(target_path)
            out_file.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, pwd=password) as src, out_file.open("wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    dst.write(chunk)
            # Strip execute bits so nothing extracted is directly executable
            os.chmod(out_file, stat.S_IRUSR | stat.S_IWUSR)

    return total_files


def ensure_malicious_zip(row: dict[str, Any], zip_cache_dir: Path) -> Path:
    repo = row["dataset_repo"]
    sha = row["dataset_sha"]
    zip_rel = row["zip_path"]
    local_path = zip_cache_dir / sha / zip_rel
    if local_path.exists() and local_path.stat().st_size > 0:
        return local_path

    url = f"https://raw.githubusercontent.com/{repo}/{sha}/{urllib.parse.quote(zip_rel)}"
    local_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = local_path.with_suffix(".zip.part")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as resp, tmp_path.open("wb") as out:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            out.write(chunk)
    tmp_path.replace(local_path)
    return local_path


# ---------------------------------------------------------------------------
# Metrics & Reporting
# ---------------------------------------------------------------------------


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = (len(ordered) - 1) * (p / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (idx - lo)


def compute_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    tp = tn = fp = fn = 0
    errors_benign = 0
    errors_malicious = 0
    latencies_ms: list[float] = []
    by_eco: dict[str, Counter[str]] = defaultdict(Counter)
    by_mal_cat: dict[str, Counter[str]] = defaultdict(Counter)
    false_positives: list[dict[str, Any]] = []
    false_negatives: list[dict[str, Any]] = []

    for row in rows:
        label = row["label"]
        eco = row.get("ecosystem", "unknown")
        err = row.get("error")
        verdict = row.get("verdict")
        dur_ms = float(row.get("duration_ms", 0.0))
        if dur_ms > 0:
            latencies_ms.append(dur_ms)

        if err:
            if label == "benign":
                errors_benign += 1
                by_eco[eco]["errors_benign"] += 1
            else:
                errors_malicious += 1
                by_eco[eco]["errors_malicious"] += 1
                if row.get("category"):
                    by_mal_cat[row["category"]]["errors"] += 1
            continue

        blocked = verdict in BLOCKED_VERDICTS
        if label == "malicious":
            cat = row.get("category", "unknown")
            if blocked:
                tp += 1
                by_eco[eco]["tp"] += 1
                by_mal_cat[cat]["tp"] += 1
            else:
                fn += 1
                by_eco[eco]["fn"] += 1
                by_mal_cat[cat]["fn"] += 1
                false_negatives.append(
                    {
                        "id": row["id"],
                        "ecosystem": eco,
                        "category": cat,
                        "name": row["name"],
                        "verdict": verdict,
                        "risk_score": row.get("risk_score", 0),
                    }
                )
        else:
            if blocked:
                fp += 1
                by_eco[eco]["fp"] += 1
                false_positives.append(
                    {
                        "id": row["id"],
                        "ecosystem": eco,
                        "name": row["name"],
                        "verdict": verdict,
                        "risk_score": row.get("risk_score", 0),
                    }
                )
            else:
                tn += 1
                by_eco[eco]["tn"] += 1

    recall = tp / (tp + fn) if (tp + fn) > 0 else None
    fpr = fp / (fp + tn) if (fp + tn) > 0 else None
    precision = tp / (tp + fp) if (tp + fp) > 0 else None
    f1 = (
        (2 * precision * recall / (precision + recall))
        if (precision is not None and recall is not None and (precision + recall) > 0)
        else None
    )
    mcc_denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = ((tp * tn) - (fp * fn)) / mcc_denom if mcc_denom > 0 else None

    return {
        "total_rows": len(rows),
        "scored": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
        "errors": {"benign": errors_benign, "malicious": errors_malicious},
        "metrics": {
            "recall": round(recall, 6) if recall is not None else None,
            "fpr": round(fpr, 6) if fpr is not None else None,
            "precision": round(precision, 6) if precision is not None else None,
            "f1": round(f1, 6) if f1 is not None else None,
            "mcc": round(mcc, 6) if mcc is not None else None,
        },
        "latency_ms": {
            "count": len(latencies_ms),
            "min": round(min(latencies_ms), 1) if latencies_ms else 0.0,
            "p50": round(percentile(latencies_ms, 50), 1),
            "p90": round(percentile(latencies_ms, 90), 1),
            "p99": round(percentile(latencies_ms, 99), 1),
            "max": round(max(latencies_ms), 1) if latencies_ms else 0.0,
        },
        "by_ecosystem": {eco: dict(cnt) for eco, cnt in sorted(by_eco.items())},
        "by_malicious_category": {cat: dict(cnt) for cat, cnt in sorted(by_mal_cat.items())},
        "false_positives_sample": false_positives[:50],
        "false_negatives_sample": false_negatives[:50],
    }


# ---------------------------------------------------------------------------
# Scanning Worker
# ---------------------------------------------------------------------------


def safe_report_filename(target_id: str) -> str:
    digest = hashlib.sha256(target_id.encode("utf-8")).hexdigest()[:16]
    slug = "".join(c if c.isalnum() or c in "-_." else "_" for c in target_id)[:64]
    return f"{slug}_{digest}.json"


def select_stratified(rows: list[dict[str, Any]], total_limit: int) -> list[dict[str, Any]]:
    if total_limit <= 0 or total_limit >= len(rows):
        return list(rows)
    by_eco: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_eco[r["ecosystem"]].append(r)
    ecos = sorted(by_eco.keys())
    selected: list[dict[str, Any]] = []
    idx = 0
    while len(selected) < total_limit:
        added = False
        for eco in ecos:
            bucket = by_eco[eco]
            if idx < len(bucket):
                selected.append(bucket[idx])
                added = True
                if len(selected) >= total_limit:
                    break
        if not added:
            break
        idx += 1
    return selected


def scan_single_target(
    row: dict[str, Any],
    *,
    antibluff_bin: Path,
    base_env: dict[str, str],
    worker_cache_dir: Path,
    reports_dir: Path,
    zip_cache_dir: Path,
    auditor: str,
    timeout_secs: int,
    blind_malicious: bool,
) -> dict[str, Any]:
    report_file = reports_dir / safe_report_filename(row["id"])
    if report_file.exists():
        return json.loads(report_file.read_text(encoding="utf-8"))

    env = dict(os.environ)
    env.update(base_env)
    env["ANTIBLUFF_CACHE_DIR"] = str(worker_cache_dir)
    env["OPENAI_API_KEY"] = ""

    t0 = time.monotonic()
    tmp_dir_ctx = None
    scan_target = row["target"]

    try:
        if row["label"] == "malicious":
            zip_path = ensure_malicious_zip(row, zip_cache_dir)
            tmp_dir_ctx = tempfile.TemporaryDirectory(prefix="ab_mal_")
            safe_extract_datadog_zip(zip_path, Path(tmp_dir_ctx.name))
            scan_target = tmp_dir_ctx.name

        with tempfile.NamedTemporaryFile(prefix="ab_rep_", suffix=".json", delete=False) as tf:
            tmp_report_path = Path(tf.name)

        try:
            cmd = [
                str(antibluff_bin),
                "scan",
                scan_target,
                "--format",
                "json",
                "--output",
                str(tmp_report_path),
                "--no-ghidra",
            ]
            if auditor == "none":
                cmd.append("--no-llm")
            else:
                cmd.extend(["--auditor", auditor])
            if row["label"] == "malicious" and blind_malicious:
                cmd.extend(["--no-osv", "--no-registry-metadata"])

            proc = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_secs,
            )
            elapsed_ms = (time.monotonic() - t0) * 1000.0

            if not tmp_report_path.exists() or tmp_report_path.stat().st_size == 0:
                result_row = {
                    **row,
                    "verdict": None,
                    "risk_score": None,
                    "duration_ms": round(elapsed_ms, 1),
                    "error": f"exit={proc.returncode} stderr={proc.stderr.strip()[:400]}",
                }
            else:
                raw = json.loads(tmp_report_path.read_text(encoding="utf-8"))
                report = raw[0] if isinstance(raw, list) else raw
                result_row = {
                    **row,
                    "verdict": report.get("verdict"),
                    "risk_score": report.get("risk_score"),
                    "files_scanned": report.get("files_scanned"),
                    "findings_count": len(report.get("findings", [])),
                    "llm_auditor_used": report.get("llm_auditor_used"),
                    "llm_provider": report.get("llm_provider"),
                    "timings": report.get("timings", {}),
                    "usage": report.get("usage"),
                    "duration_ms": round(elapsed_ms, 1),
                    "error": None,
                }
        finally:
            tmp_report_path.unlink(missing_ok=True)
    except subprocess.TimeoutExpired:
        result_row = {
            **row,
            "verdict": None,
            "risk_score": None,
            "duration_ms": round((time.monotonic() - t0) * 1000.0, 1),
            "error": f"timeout after {timeout_secs}s",
        }
    except Exception as exc:
        result_row = {
            **row,
            "verdict": None,
            "risk_score": None,
            "duration_ms": round((time.monotonic() - t0) * 1000.0, 1),
            "error": str(exc)[:400],
        }
    finally:
        if tmp_dir_ctx is not None:
            tmp_dir_ctx.cleanup()

    report_file.parent.mkdir(parents=True, exist_ok=True)
    report_file.write_text(json.dumps(result_row, indent=2) + "\n", encoding="utf-8")
    return result_row


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Resumable unified evaluator for AntiBluff (10K+ benign + DataDog malicious)")
    p.add_argument("--manifests-dir", type=Path, default=Path("evals/benign10k/manifests"))
    p.add_argument("--work-dir", type=Path, default=Path("evals/benign10k/workdir"))
    p.add_argument("--run-id", type=str, default=datetime.now(timezone.utc).strftime("run_%Y%m%d_%H%M%S"))
    p.add_argument("--mode", choices=["benign", "malicious", "both"], default="both")
    p.add_argument("--benign-limit", type=int, default=0, help="Limit benign targets (0 = all)")
    p.add_argument("--stratified-sample", type=int, default=0, help="Stratified benign sample across all ecosystems")
    p.add_argument("--malicious-limit", type=int, default=0, help="Limit malicious targets (0 = all)")
    p.add_argument("--jobs", type=int, default=2, help="Parallel worker threads (2 recommended for local tev1/LLM)")
    p.add_argument("--timeout", type=int, default=600, help="Per-target scan timeout in seconds")
    p.add_argument("--auditor", choices=["jev", "hybrid", "agent", "openai", "none"], default="jev")
    p.add_argument("--env-file", type=Path, default=Path("../dev/local-models.env"))
    p.add_argument("--antibluff-bin", type=Path, default=Path("target/release/antibluff"))
    p.add_argument("--blind-malicious", action="store_true", default=True, help="Pass --no-osv --no-registry-metadata on malicious ZIPs")
    p.add_argument("--no-blind-malicious", dest="blind_malicious", action="store_false")
    p.add_argument("--allow-non-local", action="store_true", help="Override local-only model guardrail (not recommended)")
    p.add_argument("--report-only", action="store_true", help="Recompute summary.json from existing per-target reports")
    return p.parse_args()


def main() -> int:
    args = parse_args()

    base_env: dict[str, str] = {}
    if args.auditor != "none":
        base_env = parse_env_file(args.env_file)
        if not args.allow_non_local:
            validate_local_only_env(base_env)

    targets: list[dict[str, Any]] = []
    if args.mode in ("benign", "both"):
        benign_rows = load_jsonl(args.manifests_dir / "benign_manifest.jsonl")
        if args.stratified_sample > 0:
            benign_rows = select_stratified(benign_rows, args.stratified_sample)
        elif args.benign_limit > 0:
            benign_rows = benign_rows[: args.benign_limit]
        targets.extend(benign_rows)

    if args.mode in ("malicious", "both"):
        mal_rows = load_jsonl(args.manifests_dir / "malicious_manifest.jsonl")
        if args.malicious_limit > 0:
            mal_rows = mal_rows[: args.malicious_limit]
        targets.extend(mal_rows)

    run_dir = args.work_dir / "runs" / args.run_id
    reports_dir = run_dir / "reports"
    zip_cache_dir = args.work_dir / "malicious_zips"
    reports_dir.mkdir(parents=True, exist_ok=True)

    print(f"Run ID: {args.run_id} | Targets: {len(targets)} | Auditor: {args.auditor} | Jobs: {args.jobs}")
    results: list[dict[str, Any]] = []

    if args.report_only:
        for f in sorted(reports_dir.glob("*.json")):
            results.append(json.loads(f.read_text(encoding="utf-8")))
    else:
        if not args.antibluff_bin.exists():
            print(f"ERROR: antibluff binary not found at {args.antibluff_bin}", file=sys.stderr)
            return 1

        worker_id_lock = threading.Lock()
        thread_worker_ids: dict[int, int] = {}

        def _worker(row: dict[str, Any]) -> dict[str, Any]:
            tid = threading.get_ident()
            with worker_id_lock:
                wid = thread_worker_ids.setdefault(tid, len(thread_worker_ids))
            w_cache = args.work_dir / "cache" / f"worker_{wid}"
            w_cache.mkdir(parents=True, exist_ok=True)
            return scan_single_target(
                row,
                antibluff_bin=args.antibluff_bin,
                base_env=base_env,
                worker_cache_dir=w_cache,
                reports_dir=reports_dir,
                zip_cache_dir=zip_cache_dir,
                auditor=args.auditor,
                timeout_secs=args.timeout,
                blind_malicious=args.blind_malicious,
            )

        completed = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            futs = [pool.submit(_worker, row) for row in targets]
            for fut in concurrent.futures.as_completed(futs):
                res = fut.result()
                results.append(res)
                completed += 1
                if completed % 10 == 0 or completed == len(targets):
                    v = res.get("verdict") or f"ERR:{res.get('error', '')[:40]}"
                    print(f"  [{completed}/{len(targets)}] {res['id']} -> {v} ({res.get('duration_ms', 0):.0f}ms)")

    rows_path = run_dir / "rows.jsonl"
    with rows_path.open("w", encoding="utf-8") as f:
        for r in results:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")

    summary = {
        "run_id": args.run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "auditor": args.auditor,
        "mode": args.mode,
        "blind_malicious": args.blind_malicious,
        **compute_metrics(results),
    }
    summary_path = run_dir / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("\nEvaluation Summary:")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
