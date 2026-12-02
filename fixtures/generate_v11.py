#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerate the bundle format 1.1 (remediation run) conformance fixture.

Usage:
  python3 fixtures/generate_v11.py <path-to-aegis-pqc-checkout> [out-dir]

Run with the engine's own environment (e.g. <checkout>/.venv/bin/python): it
needs pqcrypto, jsonschema and pytest, because it reuses the recorded-model
helpers from the engine's tests/test_remediate.py (no network, no real model).

The flow is the one `test_bundle_v11_binds_subject_and_inference_and_verifies_standalone`
exercises: the `wrapper` remediation fixture is patched by the orchestrator with
a RecordedPort, and the run record it writes to
`<tree>/.aegis/attestations/<work_item>.json` is copied verbatim to
`run-remediate-v11.json`.

`run-remediate-v11-count-mismatch.json` is the same record with
`inference_leaf_count` lowered by one and the body re-signed with the pinned
key, so only the inference count check can catch it. The run happens under the fixed path /tmp/aegis-fixture-v11
because the engine signs the absolute tree path as `inventory.root`. The bundle key lives in a throwaway AEGIS_HOME; only
its fingerprint is kept, under `bundle_v11_ml_dsa_65` in trust.json.
"""
import json, os, shutil, subprocess, sys, tempfile

ENGINE = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ENGINE)
HOME = tempfile.mkdtemp(prefix="aegis-fixture-v11-home-")
WORK = "/tmp/aegis-fixture-v11"
os.environ["AEGIS_HOME"] = HOME
os.environ.pop("AEGIS_SIGNER", None)

from aegis import __version__, attest, signing  # noqa: E402
from tests import test_remediate as t  # noqa: E402


def main():
    bundle_fp = signing.keygen()
    # The engine signs `inventory.root` as os.path.abspath(tree), so the run is
    # made under a fixed, machine-neutral path instead of a random temp dir.
    work = WORK
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    try:
        w, p = t.good_script("wrapper")
        rec, _ = t.run(_Tmp(work), "wrapper", [p, t.make_test_proposal(w.id, t.WRAPPER_STRONG), t.PR_DESC])
        (it,) = rec["items"]
        assert it["verdict"] == "SHIP" and it["bundle"]["bundle_version"] == "1.1", it["verdict"]
        src = os.path.join(work, "out", "tree", ".aegis", "attestations", f"{w.id}.json")
        with open(src, "rb") as f:
            raw = f.read()
        for leak in (HOME, tempfile.gettempdir(), os.path.expanduser("~"), ENGINE):
            assert leak.encode() not in raw, f"run record leaks a local path: {leak}"
        with open(os.path.join(OUT, "run-remediate-v11.json"), "wb") as f:
            f.write(raw)

        bad = json.loads(raw)
        body = {k: v for k, v in bad["bundle"].items() if k != "signature"}
        body["inference_leaf_count"] -= 1
        bad["bundle"] = {**body, "signature": signing.sign_message(attest.signing_message(body))}
        with open(os.path.join(OUT, "run-remediate-v11-count-mismatch.json"), "w") as f:
            json.dump(bad, f, indent=2, ensure_ascii=False)
            f.write("\n")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    trust_path = os.path.join(OUT, "trust.json")
    with open(trust_path) as f:
        trust = json.load(f)
    trust["bundle_v11_ml_dsa_65"] = bundle_fp
    trust["generated_by_v11"] = {
        "engine": "aegis-pqc", "engine_version": __version__,
        "engine_commit": subprocess.run(["git", "-C", ENGINE, "rev-parse", "HEAD"],
                                        capture_output=True, text=True).stdout.strip(),
        "python": sys.version.split()[0],
    }
    with open(trust_path, "w") as f:
        json.dump(trust, f, indent=2)
        f.write("\n")
    shutil.rmtree(HOME, ignore_errors=True)
    print("bundle_v11_ml_dsa_65", bundle_fp)


class _Tmp(str):
    """Minimal stand-in for pytest's tmp_path: supports `tmp_path / "out"`."""

    def __truediv__(self, other):
        return _Tmp(os.path.join(self, other))


if __name__ == "__main__":
    main()
