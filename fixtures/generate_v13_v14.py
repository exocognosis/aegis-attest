#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerate the bundle format 1.3 (rollout) and 1.4 (baseline_failures) conformance fixtures.

Usage (engine's own environment, engine checkout as cwd; no network, no real model):
  cd <aegis-pqc checkout> && PYTHONDONTWRITEBYTECODE=1 <venv>/bin/python <this file> <aegis-pqc checkout> [out-dir]

Needs pqcrypto, jsonschema, cryptography, pytest and the tree-sitter grammars: it reuses the recorded-model
helpers from the engine's tests (tests/test_remediate.py, tests/_qualify_helpers.py,
tests/test_finding_scope.py, tests/test_baseline_tolerance.py). The 1.4 run executes the fixture's own pytest.

Fixtures written (every bundle is signed by the throwaway key pinned as `bundle_v13_ml_dsa_65` in trust.json):
  run-remediate-v13.json          cutover rollout, default pilot scope (verdict SHIP)
  run-remediate-v13-staged.json   staged rollout (helper, steps, risks), default pilot scope (SHIP)
  run-remediate-v14.json          two tolerated baseline failures, qualification scope (SHIP)
Re-signed with the pinned key, so only the semantic checks can catch the edit:
  run-remediate-v13-rollout-removed.json   1.3 without `rollout`
  run-remediate-v13-rollout-bogus.json     rollout.strategy "hard-switch"
  run-remediate-v13-baseline-field.json    1.3 carrying a well-formed `baseline_failures`
  run-remediate-v12-baseline-field.json    1.2 carrying a well-formed `baseline_failures`
  run-remediate-v14-as-v13.json            the 1.4 body relabelled 1.3
  run-remediate-v14-bad-sha3.json          baseline_failures.sha3 wrong
  run-remediate-v14-unsorted.json          tests not sorted
  run-remediate-v14-duplicate-tests.json   a test listed twice (count follows the list)
  run-remediate-v14-count-mismatch.json    count != len(tests)
  run-remediate-v14-empty.json             count 0, tests []
  run-remediate-v14-missing-field.json     1.4 without `baseline_failures`
  run-remediate-v14-no-rollout.json        1.4 without `rollout`
  run-remediate-v15-unknown-version.json   bundle_version "1.5"
  run-remediate-v14-count-float.json       count 2.0 (a float is not an integer)
  run-remediate-v14-count-bool.json        count true
  run-remediate-v14-sha3-upper.json        sha3 in upper-case hex
  run-remediate-v14-tests-non-string.json  a non-string member in tests
  run-remediate-v14-unicode-ids.json       VALID: four non-ASCII ids (hash is over unescaped UTF-8)

The runs happen under the fixed paths /tmp/aegis-fixture-v13*, because the engine signs the absolute tree path as
`inventory.root`; they are removed afterwards. Only the key fingerprint and scope hashes are kept (trust.json:
`bundle_v13_ml_dsa_65`, `pilot_scope_v13_sha3`, `qualification_scope_v13_sha3`).
"""
import copy, hashlib, json, os, shutil, subprocess, sys, tempfile

ENGINE = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ENGINE)
sys.path.insert(0, os.path.join(ENGINE, "tests"))
HOME = tempfile.mkdtemp(prefix="aegis-fixture-v13-home-")
WORK = "/tmp/aegis-fixture-v13"
os.environ["AEGIS_HOME"] = HOME
os.environ.pop("AEGIS_SIGNER", None)

from aegis import __version__, attest, signing  # noqa: E402
from aegis import scope as scopes  # noqa: E402
import test_baseline_tolerance as tbt  # noqa: E402
import test_finding_scope as tfs  # noqa: E402
from _qualify_helpers import reference_script  # noqa: E402
from aegis.inference.adapters import RecordedPort  # noqa: E402
from aegis.remediate.orchestrator import Budgets, Orchestrator  # noqa: E402
from aegis.sandbox import SandboxRunner  # noqa: E402
from test_remediate import FIX, WRAPPER_STRONG, good_script, make_test_proposal  # noqa: E402


def attestation(out_dir, work_id):
    with open(os.path.join(out_dir, "tree", ".aegis", "attestations", f"{work_id}.json"), "rb") as f:
        raw = f.read()
    for leak in (HOME, tempfile.gettempdir(), os.path.expanduser("~"), ENGINE):
        assert leak.encode() not in raw, f"run record leaks a local path: {leak}"
    return raw


def ship_wrapper(name, **kw):
    base = os.path.join(WORK, name)
    tree = os.path.join(base, "before")
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), tree)
    w, p = good_script("wrapper")
    o, _ = tfs._orch([p, make_test_proposal(w.id, WRAPPER_STRONG)], attempts=4, **kw)
    rec = o.run(tree, os.path.join(base, "out"))
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP", it["transitions"]
    return attestation(os.path.join(base, "out"), w.id)


def ship_staged():
    base = os.path.join(WORK, "staged")
    tree = os.path.join(base, "before")
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), tree)
    (w,) = tfs.plan(tfs.scan_path(tree))[0]
    o, _ = tfs._orch(reference_script("wrapper"), attempts=2)
    (it,) = o.run(tree, os.path.join(base, "out"))["items"]
    assert it["verdict"] == "SHIP", it["transitions"]
    return attestation(os.path.join(base, "out"), w.id)


def ship_baseline():
    """test_baseline_tolerance._run_webhook with a cap of 5, on a copy of the fixture under a neutral path."""
    base = os.path.join(WORK, "baseline")
    src = os.path.join(base, "src")
    shutil.copytree(os.path.join(FIX, "webhook", "before"), src)
    with open(os.path.join(src, "tests", "test_known_broken.py"), "w") as f:
        f.write(tbt.KNOWN_TESTS)
    o = Orchestrator(RecordedPort(reference_script("webhook"), model="reference"), SandboxRunner(backend="none"),
                     Budgets(patch_attempts=2, test_attempts=1), allow_unsandboxed=True,
                     scope=scopes.load(scopes.QUALIFICATION_SCOPE), max_baseline_failures=5)
    out = os.path.join(base, "out")
    rec = o.run(src, out)
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP", it["transitions"][-3:]
    ids = [n for n in os.listdir(os.path.join(out, "tree", ".aegis", "attestations"))]
    assert len(ids) == 1
    return attestation(out, ids[0][:-len(".json")])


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


def sha3_tests(tests):
    return hashlib.sha3_256(attest.canonical_json(tests)).hexdigest()


def main():
    bundle_fp = signing.keygen()
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    try:
        v13 = ship_wrapper("cutover", rollout="cutover")
        b = json.loads(v13)["bundle"]
        assert b["bundle_version"] == "1.3" and b["rollout"] == {"strategy": "cutover"} and "baseline_failures" not in b
        write_raw("run-remediate-v13.json", v13)

        staged = ship_staged()
        b = json.loads(staged)["bundle"]
        assert b["bundle_version"] == "1.3" and b["rollout"]["strategy"] == "staged"
        write_raw("run-remediate-v13-staged.json", staged)

        v14 = ship_baseline()
        b = json.loads(v14)["bundle"]
        assert b["bundle_version"] == "1.4" and b["baseline_failures"]["count"] == 2 and b["rollout"]
        write_raw("run-remediate-v14.json", v14)
        bf = copy.deepcopy(b["baseline_failures"])
    finally:
        shutil.rmtree(WORK, ignore_errors=True)

    resign(v13, "run-remediate-v13-rollout-removed.json", lambda b: b.pop("rollout"))
    resign(v13, "run-remediate-v13-rollout-bogus.json", lambda b: b["rollout"].update(strategy="hard-switch"))
    resign(v13, "run-remediate-v13-baseline-field.json", lambda b: b.update(baseline_failures=copy.deepcopy(bf)))
    resign(v13, "run-remediate-v12-baseline-field.json",
           lambda b: b.update(bundle_version="1.2", baseline_failures=copy.deepcopy(bf)))
    resign(v14, "run-remediate-v14-as-v13.json", lambda b: b.update(bundle_version="1.3"))
    resign(v14, "run-remediate-v14-bad-sha3.json", lambda b: b["baseline_failures"].update(sha3="0" * 64))

    def unsorted(b):
        t = list(reversed(b["baseline_failures"]["tests"]))
        b["baseline_failures"] = {"count": len(t), "tests": t, "sha3": sha3_tests(t)}
    resign(v14, "run-remediate-v14-unsorted.json", unsorted)

    def dup(b):
        t = [b["baseline_failures"]["tests"][0]] * 2
        b["baseline_failures"] = {"count": 2, "tests": t, "sha3": sha3_tests(t)}
    resign(v14, "run-remediate-v14-duplicate-tests.json", dup)
    resign(v14, "run-remediate-v14-count-mismatch.json", lambda b: b["baseline_failures"].update(count=3))
    resign(v14, "run-remediate-v14-empty.json",
           lambda b: b.update(baseline_failures={"count": 0, "tests": [], "sha3": sha3_tests([])}))
    resign(v14, "run-remediate-v14-missing-field.json", lambda b: b.pop("baseline_failures"))
    resign(v14, "run-remediate-v14-no-rollout.json", lambda b: b.pop("rollout"))
    resign(v13, "run-remediate-v15-unknown-version.json", lambda b: b.update(bundle_version="1.5"))

    def with_bf(**kw):
        def edit(b):
            b["baseline_failures"].update(kw)
        return edit
    resign(v14, "run-remediate-v14-count-float.json", with_bf(count=2.0))
    resign(v14, "run-remediate-v14-count-bool.json", with_bf(count=True))
    resign(v14, "run-remediate-v14-sha3-upper.json", lambda b: b["baseline_failures"].update(sha3=b["baseline_failures"]["sha3"].upper()))
    resign(v14, "run-remediate-v14-tests-non-string.json", with_bf(tests=[bf["tests"][0], 1]))

    def unicode_ids(b):
        t = sorted({"tests/a b.py::test_\u00e9[x y]", "tests/z.py::test_\U0001F600", "tests/\uff21.py::t", "tests/b.py::t"})
        b["baseline_failures"] = {"count": len(t), "tests": t, "sha3": sha3_tests(t)}
    resign(v14, "run-remediate-v14-unicode-ids.json", unicode_ids)

    trust_path = os.path.join(OUT, "trust.json")
    with open(trust_path) as f:
        trust = json.load(f)
    trust["bundle_v13_ml_dsa_65"] = bundle_fp
    trust["pilot_scope_v13_sha3"] = scopes.load().sha3  # the engine's pilot scope moved on since the 1.2 fixtures
    trust["qualification_scope_v13_sha3"] = scopes.load(scopes.QUALIFICATION_SCOPE).sha3
    trust["generated_by_v13"] = {
        "engine": "aegis-pqc", "engine_version": __version__,
        # AEGIS_ENGINE_COMMIT: when ENGINE is a `git archive` export of that commit (no .git directory)
        "engine_commit": os.environ.get("AEGIS_ENGINE_COMMIT") or subprocess.run(
            ["git", "-C", ENGINE, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip(),
        "python": sys.version.split()[0],
    }
    with open(trust_path, "w") as f:
        json.dump(trust, f, indent=2)
        f.write("\n")
    shutil.rmtree(HOME, ignore_errors=True)
    print("bundle_v13_ml_dsa_65", bundle_fp)


if __name__ == "__main__":
    main()
