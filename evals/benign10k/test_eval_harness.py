#!/usr/bin/env python3
"""Offline unit tests for the AntiBluff 10K+ Benign & DataDog Evaluation Harness."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_dataset as bd
import run_unified_eval as rue


class TestDatasetAntiContamination(unittest.TestCase):
    def test_pep503_normalization(self) -> None:
        self.assertEqual(bd.normalize_pkg_name("pypi", "Typing_Extensions"), "typing-extensions")
        self.assertEqual(bd.normalize_pkg_name("pypi", "ruamel.yaml"), "ruamel-yaml")
        self.assertEqual(bd.normalize_pkg_name("npm", "@Types/Node"), "@types/node")

    def test_datadog_and_osv_cross_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gd_dir = Path(td)
            (gd_dir / "cluster_index.json").write_text(
                json.dumps(
                    {
                        "fingerprints": {
                            "pypi/malicious_intent/evil_pkg": "abc123",
                            "npm/compromised_lib/bad-lib": "def456",
                        },
                        "clusters": {"c1": ["pypi/malicious_intent/Cluster.Bad"]},
                    }
                ),
                encoding="utf-8",
            )
            (gd_dir / "recall_samples.json").write_text(
                json.dumps(
                    {
                        "dataset_repo": "DataDog/malicious-software-packages-dataset",
                        "dataset_sha": "deadbeef",
                        "samples": [
                            {
                                "package": "telnyx",
                                "ecosystem": "pypi",
                                "category": "compromised_lib",
                                "zip_path": "samples/pypi/compromised_lib/telnyx/1.0/a.zip",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            dd_index = bd.load_datadog_malicious_index(gd_dir)
            self.assertIn("evil-pkg", dd_index["pypi"])
            self.assertIn("cluster-bad", dd_index["pypi"])
            self.assertIn("telnyx", dd_index["pypi"])
            self.assertIn("bad-lib", dd_index["npm"])

            osv_hits = bd.extract_osv_mal_hits(
                [("npm", "osv-mal-pkg"), ("npm", "clean-pkg"), ("pypi", "cve-only-pkg")],
                [
                    {"vulns": [{"id": "MAL-2025-1234"}]},
                    {},
                    {"vulns": [{"id": "GHSA-xxxx-yyyy-zzzz"}]},
                ],
            )
            self.assertEqual(osv_hits, {("npm", "osv-mal-pkg")})

            candidates = {
                "pypi": [
                    {"ecosystem": "pypi", "name": "evil-pkg", "target": "pypi:evil-pkg", "rank": 1, "source": "t"},
                    {"ecosystem": "pypi", "name": "requests", "target": "pypi:requests", "rank": 2, "source": "t"},
                    {"ecosystem": "pypi", "name": "telnyx", "target": "pypi:telnyx", "rank": 3, "source": "t"},
                    {"ecosystem": "pypi", "name": "urllib3", "target": "pypi:urllib3", "rank": 4, "source": "t"},
                ],
                "npm": [
                    {"ecosystem": "npm", "name": "osv-mal-pkg", "target": "npm:osv-mal-pkg", "rank": 1, "source": "t"},
                    {"ecosystem": "npm", "name": "lodash", "target": "npm:lodash", "rank": 2, "source": "t"},
                ],
            }
            selected, stats = bd.filter_benign_candidates(
                candidates,
                {"pypi": 2, "npm": 1},
                dd_index,
                osv_hits,
            )
            self.assertEqual([r["name"] for r in selected], ["requests", "urllib3", "lodash"])
            self.assertEqual(stats["datadog_excluded_count"], 2)
            self.assertEqual(stats["osv_mal_excluded_count"], 1)


class TestLocalOnlyPolicyAndSafety(unittest.TestCase):
    def test_local_only_env_guardrails(self) -> None:
        valid = {
            "JEV_PROTOCOL": "systemone",
            "JEV_BASE_URL": "http://127.0.0.1:11434/v1/systemone",
            "LLM_BASE_URL": "http://127.0.0.1:1337/v1",
            "AGENT_BASE_URL": "http://localhost:1337/v1",
            "OPENAI_API_KEY": "",
        }
        rue.validate_local_only_env(valid)

        with self.assertRaises(ValueError):
            rue.validate_local_only_env({**valid, "OPENAI_API_KEY": "sk-cloud"})
        with self.assertRaises(ValueError):
            rue.validate_local_only_env({**valid, "JEV_PROTOCOL": "openai"})
        with self.assertRaises(ValueError):
            rue.validate_local_only_env({**valid, "LLM_BASE_URL": "https://api.openai.com/v1"})

    def test_safe_zip_blocks_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            zpath = td_p / "sample.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("safe/index.js", "console.log('hi');")
                zf.writestr("../../escape.txt", "nope")
            out_dir = td_p / "out"
            out_dir.mkdir()
            count = rue.safe_extract_datadog_zip(zpath, out_dir, password=b"")
            self.assertEqual(count, 1)
            self.assertTrue((out_dir / "safe" / "index.js").exists())
            self.assertFalse((td_p / "escape.txt").exists())

    def test_metrics_computation(self) -> None:
        rows = [
            {"id": "m1", "label": "malicious", "ecosystem": "npm", "category": "compromised_lib", "name": "a", "verdict": "MALICIOUS_OR_CRITICAL", "duration_ms": 100.0, "error": None},
            {"id": "m2", "label": "malicious", "ecosystem": "pypi", "category": "malicious_intent", "name": "b", "verdict": "CLEAN", "duration_ms": 200.0, "error": None},
            {"id": "b1", "label": "benign", "ecosystem": "npm", "name": "lodash", "verdict": "CLEAN", "duration_ms": 50.0, "error": None},
            {"id": "b2", "label": "benign", "ecosystem": "pypi", "name": "requests", "verdict": "SUSPICIOUS", "duration_ms": 150.0, "error": None},
            {"id": "b3", "label": "benign", "ecosystem": "brew", "name": "git", "verdict": None, "duration_ms": 10.0, "error": "fetch error"},
        ]
        m = rue.compute_metrics(rows)
        self.assertEqual(m["scored"], {"tp": 1, "tn": 1, "fp": 1, "fn": 1})
        self.assertEqual(m["errors"], {"benign": 1, "malicious": 0})
        self.assertAlmostEqual(m["metrics"]["recall"], 0.5)
        self.assertAlmostEqual(m["metrics"]["fpr"], 0.5)
        self.assertAlmostEqual(m["metrics"]["f1"], 0.5)
        self.assertAlmostEqual(m["metrics"]["mcc"], 0.0)


if __name__ == "__main__":
    unittest.main()
