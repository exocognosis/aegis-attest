#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerate the bundle format 1.2 (eligibility) conformance fixtures.

Usage (run with the engine's own environment and the engine checkout as cwd):
  cd <aegis-pqc checkout> && <venv>/bin/python <this file> <aegis-pqc checkout> [out-dir]

Needs pqcrypto, jsonschema and pytest: it reuses the recorded-model helpers from the
engine's tests (no network, no real model). The flow is the one that
`tests/test_finding_scope.py::test_bundle_12_binds_eligibility_and_verifies` and
`test_overridden_scope_is_signed_and_rejected_by_default` exercise.

Fixtures written:
  run-remediate-v12.json           default pilot scope, no override (verdict SHIP)
  run-remediate-v12-override.json  narrowed scope plus --scope-override REASON (signed override)
  run-remediate-v12-ghost-finding.json  eligibility gains a finding id absent from the inventory,
                                   re-signed with the pinned key, so only the eligibility check catches it
  run-remediate-v12-policy-mismatch.json  eligibility.policy.id != subject.policy, re-signed
  run-remediate-v12-duplicate-ids.json    an eligibility finding duplicated, re-signed
  run-remediate-v12-unknown-version.json  bundle_version "1.3", re-signed

The run happens under the fixed path /tmp/aegis-fixture-v12, because the engine signs the
absolute tree path as `inventory.root`. The bundle key lives in a throwaway AEGIS_HOME; only
its fingerprint is kept, under `bundle_v12_ml_dsa_65` in trust.json, along with the
default pilot scope hash (`pilot_scope_v12_sha3`).
"""
import copy, json, os, shutil, subprocess, sys, tempfile

ENGINE = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ENGINE)
sys.path.insert(0, os.path.join(ENGINE, "tests"))
HOME = tempfile.mkdtemp(prefix="aegis-fixture-v12-home-")
WORK = "/tmp/aegis-fixture-v12"
os.environ["AEGIS_HOME"] = HOME
os.environ.pop("AEGIS_SIGNER", None)

from aegis import __version__, attest, signing  # noqa: E402
from aegis import scope as scopes  # noqa: E402
import test_finding_scope as tfs  # noqa: E402
from test_remediate import WRAPPER_STRONG, good_script, make_test_proposal  # noqa: E402


def ship(name, scope=None, override=None):
    """tfs._ship, but on a copy of the fixture tree under a machine-neutral path."""
    base = os.path.join(WORK, name)
    tree = os.path.join(base, "before")
    shutil.copytree(tfs.FIX / "wrapper" / "before", tree)
    w, p = good_script("wrapper")
    o, _ = tfs._orch([p, make_test_proposal(w.id, WRAPPER_STRONG)], attempts=4, scope=scope, scope_override=override)
    rec = o.run(tree, os.path.join(base, "out"))
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP", it["transitions"]
    with open(os.path.join(base, "out", "tree", ".aegis", "attestations", f"{w.id}.json"), "rb") as f:
        raw = f.read()
    for leak in (HOME, tempfile.gettempdir(), os.path.expanduser("~"), ENGINE):
        assert leak.encode() not in raw, f"run record leaks a local path: {leak}"
    return raw


def write_raw(name, raw):
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(raw)


def resign(raw, name, edit):
    rec = json.loads(raw)
    body = {k: v for k, v in rec["bundle"].items() if k != "signature"}
    edit(body)
    rec["bundle"] = {**body, "signature": signing.sign_message(attest.signing_message(body))}
    with open(os.path.join(OUT, name), "w") as f:
        json.dump(rec, f, indent=2, ensure_ascii=False)
        f.write("\n")


def main():
    bundle_fp = signing.keygen()
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    try:
        raw = ship("default")
        rec = json.loads(raw)
        assert rec["bundle"]["bundle_version"] == "1.2" and rec["bundle"]["eligibility"]["scope"]["override"] is False
        write_raw("run-remediate-v12.json", raw)

        doc = json.loads(open(scopes.DEFAULT_SCOPE).read())
        doc["exclude_paths"] = doc["exclude_paths"] + ["auth/*"]
        narrow_path = os.path.join(WORK, "narrow.json")
        with open(narrow_path, "w") as f:
            json.dump(doc, f)
        over = ship("override", scope=scopes.load(narrow_path), override="partner approved auth/ for week 2")
        assert json.loads(over)["bundle"]["eligibility"]["scope"]["override"] is True
        write_raw("run-remediate-v12-override.json", over)

        def ghost(b):
            b["eligibility"]["findings"].append({"id": "F1-" + "0" * 32, "rule": "ED25519", "pattern": "PY-ED25519-001"})
        resign(raw, "run-remediate-v12-ghost-finding.json", ghost)
        resign(raw, "run-remediate-v12-policy-mismatch.json",
               lambda b: b["eligibility"]["policy"].update(id=b["eligibility"]["policy"]["id"] + "-other"))
        resign(raw, "run-remediate-v12-duplicate-ids.json",
               lambda b: b["eligibility"]["findings"].append(copy.deepcopy(b["eligibility"]["findings"][0])))
        resign(raw, "run-remediate-v12-unknown-version.json", lambda b: b.update(bundle_version="1.3"))
    finally:
        shutil.rmtree(WORK, ignore_errors=True)

    trust_path = os.path.join(OUT, "trust.json")
    with open(trust_path) as f:
        trust = json.load(f)
    trust["bundle_v12_ml_dsa_65"] = bundle_fp
    trust["pilot_scope_v12_sha3"] = scopes.load().sha3
    trust["generated_by_v12"] = {
        "engine": "aegis-pqc", "engine_version": __version__,
        "engine_commit": subprocess.run(["git", "-C", ENGINE, "rev-parse", "HEAD"],
                                        capture_output=True, text=True).stdout.strip(),
        "python": sys.version.split()[0],
    }
    with open(trust_path, "w") as f:
        json.dump(trust, f, indent=2)
        f.write("\n")
    shutil.rmtree(HOME, ignore_errors=True)
    print("bundle_v12_ml_dsa_65", bundle_fp)


if __name__ == "__main__":
    main()
