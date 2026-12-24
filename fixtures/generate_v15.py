#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerate the bundle format 1.5 (system_gates) conformance fixtures.

Usage (engine's own environment, engine tree as cwd; no network, no real model):
  cd <aegis-pqc tree> && PYTHONDONTWRITEBYTECODE=1 <venv>/bin/python <this file> <aegis-pqc tree> <commit> [out-dir]

<aegis-pqc tree> may be a `git archive` export, so the commit is passed explicitly. Reuses the recorded-model
helpers from the engine's tests (test_finding_scope, test_baseline_tolerance, test_system_gates).

Straight from the orchestrator (signed by the throwaway key pinned as `bundle_v15_ml_dsa_65` in trust.json):
  run-remediate-v15.json            cutover rollout, every system gate passed (SHIP)
  run-remediate-v15-baseline.json   the same format carrying two tolerated baseline failures (SHIP)
Re-signed with the pinned key, so only the semantic checks can catch the edit:
  run-remediate-v15-not-applicable.json   VALID by default: every gate not_applicable with a reason
  run-remediate-v15-hold.json             honest HOLD over a failed taint gate, with its evidence
  run-remediate-v15-ship-over-failed.json SHIP over that failed gate
  run-remediate-v15-omitted.json          1.5 without `system_gates`
  run-remediate-v15-as-v13.json           a `system_gates` field in a 1.3 bundle
  run-remediate-v15-false-pass.json       taint gate `passed` although it counts an unresolved finding
  run-remediate-v16-unknown-version.json  bundle_version "1.6"
"""
import copy, json, os, pathlib, shutil, sys, tempfile

ENGINE, COMMIT = os.path.abspath(sys.argv[1]), sys.argv[2]
OUT = os.path.abspath(sys.argv[3] if len(sys.argv) > 3 else os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ENGINE, os.path.join(ENGINE, "tests")]
HOME = tempfile.mkdtemp(prefix="aegis-fixture-v15-home-")
WORK = pathlib.Path("/tmp/aegis-fixture-v15")
os.environ["AEGIS_HOME"] = HOME
os.environ.pop("AEGIS_SIGNER", None)

import aegis  # noqa: E402
from aegis import attest, scope as scopes, signing, system_gates as sg  # noqa: E402
from aegis.inference.adapters import RecordedPort  # noqa: E402
from aegis.remediate.orchestrator import Budgets, Orchestrator  # noqa: E402
from aegis.sandbox import SandboxRunner  # noqa: E402
import test_baseline_tolerance as tbt  # noqa: E402
import test_finding_scope as tfs  # noqa: E402
import test_system_gates as tsg  # noqa: E402
from _qualify_helpers import reference_script  # noqa: E402
from test_remediate import FIX, WRAPPER_STRONG, good_script, make_test_proposal  # noqa: E402

assert os.path.abspath(aegis.__file__).startswith(ENGINE), aegis.__file__


def attestation(out):
    (path,) = (out / "tree" / ".aegis" / "attestations").glob("*.json")
    return path.read_bytes()


def ship_wrapper():
    tree = WORK / "cutover" / "before"
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), tree)
    w, p = good_script("wrapper")
    o, _ = tfs._orch([p, make_test_proposal(w.id, WRAPPER_STRONG)], attempts=4, rollout="cutover")
    (it,) = o.run(str(tree), str(WORK / "cutover" / "out"))["items"]
    assert it["verdict"] == "SHIP", it["transitions"][-3:]
    return attestation(WORK / "cutover" / "out")


def ship_baseline():
    src = WORK / "baseline" / "src"
    shutil.copytree(os.path.join(FIX, "webhook", "before"), src)
    (src / "tests" / "test_known_broken.py").write_text(tbt.KNOWN_TESTS)
    o = Orchestrator(RecordedPort(reference_script("webhook"), model="reference"), SandboxRunner(backend="none"),
                     Budgets(patch_attempts=2, test_attempts=1), allow_unsandboxed=True,
                     scope=scopes.load(scopes.QUALIFICATION_SCOPE), max_baseline_failures=5)
    (it,) = o.run(str(src), str(WORK / "baseline" / "out"))["items"]
    assert it["verdict"] == "SHIP", it["transitions"][-3:]
    return attestation(WORK / "baseline" / "out")


def write(name, raw):
    for leak in (HOME, tempfile.gettempdir(), os.path.expanduser("~"), ENGINE):
        assert leak.encode() not in raw, f"{name} leaks a local path: {leak}"
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(raw)


def resign(raw, name, edit, evidence=None):
    rec = json.loads(raw)
    body = {k: v for k, v in rec["bundle"].items() if k != "signature"}
    edit(body)
    rec["bundle"] = {**body, "signature": signing.sign_message(attest.signing_message(body))}
    if evidence is not None:
        rec["system_gates_evidence"] = evidence
    write(name, (json.dumps(rec, indent=2, ensure_ascii=False) + "\n").encode())


def main():
    fp = signing.keygen()
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir()
    try:
        good, base = ship_wrapper(), ship_baseline()
        (WORK / "gates").mkdir()
        failed, evidence = tsg._gates(WORK / "gates", tsg.KEYED)
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    b = json.loads(good)["bundle"]
    assert b["bundle_version"] == "1.5" and "baseline_failures" not in b
    assert {g["status"] for g in b["system_gates"]["gates"].values()} == {"passed"}
    b = json.loads(base)["bundle"]
    assert b["bundle_version"] == "1.5" and b["baseline_failures"]["count"] == 2
    assert failed["gates"]["taint_sinks_clean"]["status"] == "failed"
    write("run-remediate-v15.json", good)
    write("run-remediate-v15-baseline.json", base)

    na = {"status": "not_applicable", "reason": "not implemented for Go"}
    resign(good, "run-remediate-v15-not-applicable.json",
           lambda b: b.update(system_gates=sg.build(dict(na), dict(na), dict(na))), {})
    resign(good, "run-remediate-v15-hold.json", lambda b: b.update(
        system_gates=copy.deepcopy(failed), verdict="HOLD - system gate: taint_sinks_clean not passed"), evidence)
    resign(good, "run-remediate-v15-ship-over-failed.json",
           lambda b: b.update(system_gates=copy.deepcopy(failed)), evidence)
    resign(good, "run-remediate-v15-omitted.json", lambda b: b.pop("system_gates"))
    resign(good, "run-remediate-v15-as-v13.json", lambda b: b.update(bundle_version="1.3"))

    def false_pass(b):
        b["system_gates"] = copy.deepcopy(failed)
        b["system_gates"]["gates"]["taint_sinks_clean"]["status"] = "passed"
    resign(good, "run-remediate-v15-false-pass.json", false_pass, evidence)
    resign(good, "run-remediate-v16-unknown-version.json", lambda b: b.update(bundle_version="1.6"))

    trust_path = os.path.join(OUT, "trust.json")
    with open(trust_path) as f:
        trust = json.load(f)
    trust["bundle_v15_ml_dsa_65"] = fp
    trust["pilot_scope_v15_sha3"] = scopes.load().sha3
    trust["generated_by_v15"] = {"engine": "aegis-pqc", "engine_version": aegis.__version__, "engine_commit": COMMIT,
                                 "python": sys.version.split()[0]}
    with open(trust_path, "w") as f:
        json.dump(trust, f, indent=2)
        f.write("\n")
    shutil.rmtree(HOME, ignore_errors=True)
    print("bundle_v15_ml_dsa_65", fp)


if __name__ == "__main__":
    main()
