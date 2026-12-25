#!/usr/bin/env python3
"""Verify every shared-contract artefact against its pinned Git blob SHA-1.

This test detects stale or accidentally divergent local contract artefacts.
It does not establish cross-repository transport compatibility, authentication,
consent, replay admission, or remote execution safety.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "schemas/shared-contract-manifest-v1.json"


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _git_blob_sha1(content: bytes) -> str:
    header = b"blob " + str(len(content)).encode("ascii") + b"\0"
    return hashlib.sha1(header + content).hexdigest()


class SharedContractManifestTests(unittest.TestCase):
    def test_manifest_is_strict_json_and_has_supported_version(self) -> None:
        manifest = json.loads(
            MANIFEST.read_text(encoding="utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError(f"non-JSON numeric constant: {value}")
            ),
        )
        self.assertEqual(manifest.get("manifest_version"), 1)
        self.assertEqual(manifest.get("hash_algorithm"), "git_blob_sha1")
        self.assertIsInstance(manifest.get("artifacts"), dict)
        self.assertGreater(len(manifest["artifacts"]), 0)

    def test_all_pinned_shared_contract_artifacts_match_git_blob_hashes(self) -> None:
        manifest = json.loads(
            MANIFEST.read_text(encoding="utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError(f"non-JSON numeric constant: {value}")
            ),
        )
        artifacts = manifest["artifacts"]
        for relative_path, expected in sorted(artifacts.items()):
            with self.subTest(artifact=relative_path):
                self.assertIsInstance(relative_path, str)
                self.assertFalse(relative_path.startswith("/"))
                self.assertNotIn("\\", relative_path)
                self.assertFalse(any(part in ("", ".", "..") for part in relative_path.split("/")))
                self.assertRegex(expected, r"^[a-f0-9]{40}$")
                path = ROOT / relative_path
                self.assertTrue(path.is_file(), f"missing shared contract artefact: {relative_path}")
                self.assertTrue(path.resolve().is_relative_to(ROOT.resolve()))
                # Read the committed Git object, not the checkout bytes. On Windows,
                # core.autocrlf may convert LF files to CRLF in the worktree; hashing
                # those transformed bytes produces a false stale-pin failure.
                committed = subprocess.run(
                    ["git", "cat-file", "blob", f"HEAD:{relative_path}"],
                    cwd=ROOT,
                    check=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                ).stdout
                actual = _git_blob_sha1(committed)
                self.assertEqual(actual, expected, f"stale shared contract pin: {relative_path}")

    def test_task_contract_schema_identity_is_pinned(self) -> None:
        schema_path = ROOT / "schemas/personal-enterprise-task-contract-v1.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertEqual(
            schema.get("$id"),
            "urn:ujani:personal-enterprise-task-contract:v1",
        )


if __name__ == "__main__":
    unittest.main()
