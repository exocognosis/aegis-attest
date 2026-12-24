#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the cross-implementation corpus and record the Python reference verdicts.

Usage (needs pqcrypto and cryptography):
  python3 fixtures/differential/record_python.py <aegis-pqc tree at main> <commit sha>

Writes fixtures/differential/corpus.json: a list of cases, each a base fixture plus a list of
value-level edits ("ops"), the pins and flags to verify with, and the verdict of the reference
verifier tools/aegis-verify.py from that engine tree. crates/aegis-attest-core/tests/differential.rs
applies the same ops and requires the Rust verdict (pass/fail) to equal the recorded one.

Ops: {"set": [path...], "value": v} | {"delete": [path...]} | {"flip_b64": [path...], "bit": n}
     | {"swap_from": "<fixture>", "path": [path...]} (copy the value at path from another fixture)
Evidence ops: "evidence_flip_byte": n, "evidence_append": "<text>".
Pins and scope may be a trust.json role, "@<fixture file>" (first line), or literal hex.
"""
import base64, copy, importlib.util, json, os, sys

ENGINE, COMMIT = os.path.abspath(sys.argv[1]), sys.argv[2]
HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.dirname(HERE)
spec = importlib.util.spec_from_file_location("aegis_verify", os.path.join(ENGINE, "tools", "aegis-verify.py"))
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
TRUST = json.load(open(os.path.join(FIX, "trust.json")))


def pin(x):
    if x.startswith("@"):
        return open(os.path.join(FIX, x[1:])).read().split()[0].lower()
    return TRUST.get(x, x).lower()


def get(doc, path):
    for p in path:
        doc = doc[p]
    return doc


def load(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as f:
        return json.load(f)


def apply(doc, ops):
    doc = copy.deepcopy(doc)
    for op in ops:
        if "set" in op:
            get(doc, op["set"][:-1])[op["set"][-1]] = copy.deepcopy(op["value"])
        elif "delete" in op:
            del get(doc, op["delete"][:-1])[op["delete"][-1]]
        elif "flip_b64" in op:
            parent, key = get(doc, op["flip_b64"][:-1]), op["flip_b64"][-1]
            raw = bytearray(base64.b64decode(parent[key]))
            raw[op["bit"] // 8] ^= 1 << (op["bit"] % 8)
            parent[key] = base64.b64encode(bytes(raw)).decode()
        elif "swap_from" in op:
            get(doc, op["path"][:-1])[op["path"][-1]] = copy.deepcopy(get(load(op["swap_from"]), op["path"]))
        else:
            raise ValueError(op)
    return doc


def evidence(case):
    if case.get("evidence") is None:
        return b""
    with open(os.path.join(FIX, case["evidence"]), "rb") as f:
        e = bytearray(f.read())
    if "evidence_flip_byte" in case:
        e[case["evidence_flip_byte"]] ^= 0x01
    if "evidence_append" in case:
        e += case["evidence_append"].encode()
    return bytes(e)


def run(case):
    doc = apply(load(case["base"]), case.get("ops", []))
    trusted = {pin(t) for t in case["trust"]}
    f = case.get("flags", {})
    if case["kind"] == "bundle":
        policy = {k: f[k] for k in ("min_mutation_score", "min_mutants", "max_equivalent", "base_commit",
                                    "require_rollout", "max_baseline_failures", "require_system_gates") if k in f}
        ok, checks = V.verify_bundle(doc, trusted, f.get("any_verdict", False), f.get("allow_scope_override", False),
                                     pin(f["require_scope"]) if "require_scope" in f else None, policy)
    elif case["kind"] == "anchor":
        ok, checks = V.verify_anchor(doc, evidence(case), trusted)
    else:
        ok, checks = V.verify_reanchor_artifact(doc, evidence(case), trusted, {pin(t) for t in case.get("classical", [])},
                                                f.get("not_after"))
    # `scope_override` is a flag (True = overridden), not a pass/fail check; `verdict` is a string.
    out = {"ok": bool(ok), "failed": sorted(k for k, v in checks.items() if v is False and k != "scope_override")}
    if "scope_override" in checks:
        out["scope_override"] = checks["scope_override"]
    return out


def cases_v13_v14():
    """Bundle formats 1.3 (signed rollout) and 1.4 (signed baseline_failures), the real airlock 1.3 SHIP bundle,
    and re-signed (engine-key) malformations that only the semantic checks can catch."""
    out = []

    def add(name, base, trust, ops=(), **kw):
        out.append({"name": name, "kind": "bundle", "base": base, "trust": list(trust), "ops": list(ops), **kw})

    B13, AIR = ["bundle_v13_ml_dsa_65"], ["real_airlock_v13_ml_dsa_65"]
    PS, QS = "pilot_scope_v13_sha3", "qualification_scope_v13_sha3"
    V13, ST, V14 = "run-remediate-v13.json", "run-remediate-v13-staged.json", "run-remediate-v14.json"
    AIRF = "real-airlock-v13-wi-8844c294.json"
    # --- positives and the rollout / cap flags
    add("1.3 cutover", V13, B13)
    add("1.3 staged", ST, B13)
    for base, label in ((V13, "cutover"), (ST, "staged")):
        for want in ("staged", "cutover", "any"):
            add(f"1.3 {label} require-rollout {want}", base, B13, flags={"require_rollout": want})
    add("1.3 cutover require-scope pilot", V13, B13, flags={"require_scope": PS})
    add("1.3 staged require-scope pilot", ST, B13, flags={"require_scope": PS})
    add("1.3 require-scope wrong", V13, B13, flags={"require_scope": "ab" * 32})
    add("1.3 cap 3 (no field)", V13, B13, flags={"max_baseline_failures": 3})
    add("1.3 any-verdict", V13, B13, flags={"any_verdict": True})
    add("1.2 require-rollout any", "run-remediate-v12.json", ["bundle_v12_ml_dsa_65"], flags={"require_rollout": "any"})
    add("1.2 cap 3 (no field)", "run-remediate-v12.json", ["bundle_v12_ml_dsa_65"], flags={"max_baseline_failures": 3})
    add("1.1 require-rollout any", "run-remediate-v11.json", ["bundle_v11_ml_dsa_65"], flags={"require_rollout": "any"})
    add("1.0 require-rollout any", "run-ship.json", ["bundle_ml_dsa_65"], flags={"require_rollout": "any"})
    add("1.4 default cap", V14, B13)
    for n in (0, 1, 2, 3, 1000):
        add(f"1.4 cap {n}", V14, B13, flags={"max_baseline_failures": n})
    for want in ("staged", "cutover", "any"):
        add(f"1.4 cap 2 require-rollout {want}", V14, B13, flags={"max_baseline_failures": 2, "require_rollout": want})
    add("1.4 cap 2 require-scope qualification", V14, B13, flags={"max_baseline_failures": 2, "require_scope": QS})
    add("1.4 cap 2 require-scope pilot", V14, B13, flags={"max_baseline_failures": 2, "require_scope": PS})
    add("1.4 cap 2 policy flags", V14, B13, flags={"max_baseline_failures": 2, "min_mutation_score": 0.5, "min_mutants": 1})
    # --- the real airlock 1.3 SHIP bundle (engine docs/demo/airlock-hold-policy)
    add("airlock 1.3 ship", AIRF, AIR)
    add("airlock require-scope", AIRF, AIR, flags={"require_scope": PS})
    add("airlock require-rollout staged", AIRF, AIR, flags={"require_rollout": "staged", "require_scope": PS})
    add("airlock require-rollout cutover", AIRF, AIR, flags={"require_rollout": "cutover"})
    add("airlock require-rollout any", AIRF, AIR, flags={"require_rollout": "any"})
    add("airlock cap 5", AIRF, AIR, flags={"max_baseline_failures": 5})
    add("airlock wrong signer", AIRF, B13)
    # --- re-signed (pinned engine key) malformations: only the semantic checks can catch them
    for n in ("rollout-removed", "rollout-bogus"):
        for want in (None, "staged", "cutover", "any"):
            add(f"1.3 re-signed {n} require-rollout {want}", f"run-remediate-v13-{n}.json", B13,
                flags={"require_rollout": want} if want else {})
    for n in ("v13-baseline-field", "v12-baseline-field", "v14-as-v13", "v14-bad-sha3", "v14-unsorted",
              "v14-duplicate-tests", "v14-count-mismatch", "v14-empty", "v14-missing-field", "v14-count-float",
              "v14-count-bool", "v14-sha3-upper", "v14-tests-non-string"):
        add(f"re-signed {n}", f"run-remediate-{n}.json", B13, flags={})
        add(f"re-signed {n} cap 99", f"run-remediate-{n}.json", B13, flags={"max_baseline_failures": 99})
    add("1.4 re-signed no rollout cap 5", "run-remediate-v14-no-rollout.json", B13, flags={"max_baseline_failures": 5})
    add("1.4 re-signed no rollout require-rollout any", "run-remediate-v14-no-rollout.json", B13,
        flags={"max_baseline_failures": 5, "require_rollout": "any"})
    add("1.4 re-signed unicode ids cap 3", "run-remediate-v14-unicode-ids.json", B13, flags={"max_baseline_failures": 3})
    add("1.4 re-signed unicode ids cap 4", "run-remediate-v14-unicode-ids.json", B13, flags={"max_baseline_failures": 4})
    add("1.2 re-signed relabelled 1.3 body (no rollout)", "run-remediate-v12-unknown-version.json",
        ["bundle_v12_ml_dsa_65"], flags={"any_verdict": True})
    add("1.2 re-signed relabelled 1.3 body require-rollout any", "run-remediate-v12-unknown-version.json",
        ["bundle_v12_ml_dsa_65"], flags={"any_verdict": True, "require_rollout": "any"})
    # --- edits without re-signing: the signature covers rollout, baseline_failures and the version
    for base, flags, label in ((V13, {"require_rollout": "any"}, "1.3"), (ST, {"require_rollout": "staged"}, "1.3 staged"),
                               (V14, {"max_baseline_failures": 2}, "1.4"),
                               (AIRF, {"require_rollout": "staged"}, "airlock")):
        tr = AIR if base == AIRF else B13
        paths = [(["bundle", "rollout", "strategy"], "cutover"), (["bundle", "rollout", "strategy"], "staged"),
                 (["bundle", "rollout", "protection_at_default"], "full"), (["bundle", "rollout"], None),
                 (["bundle", "bundle_version"], "1.2"), (["bundle", "bundle_version"], "1.3"),
                 (["bundle", "bundle_version"], "1.4"), (["bundle", "bundle_version"], "1.5")]
        if base == V14:
            paths += [(["bundle", "baseline_failures", "count"], 1), (["bundle", "baseline_failures", "count"], 0),
                      (["bundle", "baseline_failures", "tests"], []), (["bundle", "baseline_failures", "sha3"], "0" * 64),
                      (["bundle", "baseline_failures", "tests", 0], "x"), (["bundle", "baseline_failures"], None)]
        for path, val in paths:
            add(f"unsigned edit {label} {'.'.join(map(str, path))}={val}", base, tr, [{"set": path, "value": val}],
                flags=flags)
        add(f"unsigned edit {label} delete rollout", base, tr, [{"delete": ["bundle", "rollout"]}], flags=flags)
    add("unsigned edit 1.4 delete baseline_failures", V14, B13, [{"delete": ["bundle", "baseline_failures"]}],
        flags={"max_baseline_failures": 2})
    add("unsigned edit 1.3 add baseline_failures", V13, B13,
        [{"set": ["bundle", "baseline_failures"], "value": {"count": 1, "tests": ["a"], "sha3": "0" * 64}}],
        flags={"max_baseline_failures": 2})
    add("unsigned edit 1.4 signature bit", V14, B13, [{"flip_b64": ["bundle", "signature", "signature_b64"], "bit": 3}],
        flags={"max_baseline_failures": 2})
    for k in ("inventory", "plan", "inference", "policy_definition", "scope_document"):
        add(f"1.4 run record without {k}", V14, B13, [{"delete": [k]}], flags={"max_baseline_failures": 2})
        add(f"1.3 staged run record without {k}", ST, B13, [{"delete": [k]}])
    add("1.4 tamper inventory finding", V14, B13, [{"set": ["inventory", "findings", 0, "rule"], "value": "RSA"}],
        flags={"max_baseline_failures": 2})
    add("1.3 tamper policy_definition", ST, B13, [{"set": ["policy_definition", "id"], "value": "other"}])
    return out


def cases_v15():
    """Bundle format 1.5 (signed system_gates). Each malformed or contradictory gate is an edit without re-signing:
    the signature fails in both verifiers, and the comparison of failing check names covers the gate logic itself."""
    out = []

    def add(name, base, ops=(), trust=("bundle_v15_ml_dsa_65",), **kw):
        out.append({"name": name, "kind": "bundle", "base": base, "trust": list(trust), "ops": list(ops), **kw})

    V15, HOLD, NA = "run-remediate-v15.json", "run-remediate-v15-hold.json", "run-remediate-v15-not-applicable.json"
    REQ, ANY = {"require_system_gates": True}, {"any_verdict": True}
    add("1.5 ship", V15)
    add("1.5 require-system-gates", V15, flags=REQ)
    add("1.5 all policies", V15, flags={**REQ, "min_mutation_score": 1.0, "min_mutants": 1, "require_rollout": "cutover",
                                        "require_scope": "pilot_scope_v15_sha3"})
    add("1.5 wrong signer", V15, trust=("bundle_ml_dsa_65",))
    add("1.5 baseline default cap", "run-remediate-v15-baseline.json")
    for n in (1, 2):
        add(f"1.5 baseline cap {n}", "run-remediate-v15-baseline.json", flags={"max_baseline_failures": n, **REQ})
    add("1.5 not-applicable", NA)
    add("1.5 not-applicable require", NA, flags=REQ)
    add("1.5 honest hold", HOLD)
    add("1.5 honest hold any-verdict", HOLD, flags=ANY)
    add("1.5 honest hold any-verdict require", HOLD, flags={**ANY, **REQ},
        rust_ok=False, divergence="the spec says every gate must be passed under --require-system-gates; the reference "
                                  "only applies the failed-gate rule to a SHIP verdict")
    add("1.5 hold evidence edited", HOLD, [{"set": ["system_gates_evidence", "taint_sinks_clean", 0, "line"], "value": 99}],
        flags=ANY)
    add("1.5 hold evidence finding dropped", HOLD, [{"set": ["system_gates_evidence", "taint_sinks_clean"], "value": []}],
        flags=ANY)
    for n in ("ship-over-failed", "omitted", "as-v13", "false-pass"):
        for flags in ({}, ANY, REQ):
            add(f"1.5 re-signed {n} {sorted(flags)}", f"run-remediate-v15-{n}.json", flags=flags)
    add("1.6 re-signed unknown version", "run-remediate-v16-unknown-version.json", flags=ANY)
    for base, tr in (("run-ship.json", "bundle_ml_dsa_65"), ("run-remediate-v13.json", "bundle_v13_ml_dsa_65"),
                     ("run-remediate-v14.json", "bundle_v13_ml_dsa_65")):
        add(f"{base} require-system-gates", base, trust=(tr,), flags={**REQ, "max_baseline_failures": 5})
    for val in (None, [], {}, "x"):
        add(f"1.5 evidence = {val!r}", V15, [{"set": ["system_gates_evidence"], "value": val}])
        add(f"1.5 system_gates = {val!r}", V15, [{"set": ["bundle", "system_gates"], "value": val}])
        add(f"1.5 gates = {val!r}", V15, [{"set": ["bundle", "system_gates", "gates"], "value": val}])
    add("1.5 evidence deleted", V15, [{"delete": ["system_gates_evidence"]}])
    add("1.5 system_gates deleted", V15, [{"delete": ["bundle", "system_gates"]}])
    add("1.5 schema", V15, [{"set": ["bundle", "system_gates", "schema"], "value": "aegis/system-gates/v0"}])
    add("1.5 extra gate", V15, [{"set": ["bundle", "system_gates", "gates", "other"], "value": {"status": "passed"}}])
    for v in ("1.0", "1.3", "1.4", "1.6"):
        add(f"1.5 relabelled {v}", V15, [{"set": ["bundle", "bundle_version"], "value": v}], flags=ANY)

    T, F, X = "taint_sinks_clean", "state_equivalence_fuzz_runs", "transport_boundary_check"
    G = ["bundle", "system_gates", "gates"]
    seeded, unseeded = ({"regime": "seeded", "seed": 0, "passed": True, "returncode": 0},
                        {"regime": "unseeded", "passed": True, "returncode": 0})
    obj = {"sink": "cookie", "needed": 100, "cap": 4096}
    edits = [(g, {"status": st}) for g in (T, F, X) for st in ("failed", "not_applicable", "skipped", None, 1)]
    edits += [(g, {"status": "not_applicable", "reason": r}) for g in (T, F, X) for r in ("why", "", " \t\u001c\u00a0", 1)]
    edits += [(T, {k: v}) for k in ("unresolved", "files_scanned", "files_unparsed")
              for v in (1, -1, 0.0, True, None, "0", 10**30)]
    edits += [(T, {"findings_sha3": v}) for v in ("0" * 64, "A" * 64, "0" * 63, None)]
    edits += [(T, {"counts": v}) for v in ({}, [], {"equality": 0, "hash": 0, "map_key": 0},
                                           {"equality": 0, "hash": 0, "map_key": 0, "size": 0, "x": 0},
                                           {"equality": 0, "hash": 0, "map_key": 0, "size": 1},
                                           {"equality": 0, "hash": 0, "map_key": 0, "size": False},
                                           {"equality": 2, "hash": 0, "map_key": 0, "size": -2})]
    edits += [(T, {"counts": {"equality": 0, "hash": 1, "map_key": 0, "size": 0}, "unresolved": 1, "status": st})
              for st in ("passed", "failed")]
    edits += [(F, {"runs": r, "total_runs": len(r), "passed_runs": sum(x.get("passed") is True for x in r), "status": st})
              for st in ("passed", "failed")
              for r in ([], [seeded], [unseeded], [seeded, seeded], [seeded, unseeded, unseeded],
                        [seeded, {**unseeded, "passed": False, "returncode": -9}], [seeded, {**unseeded, "seed": 1}],
                        [seeded, {**unseeded, "seed": None}], [{**seeded, "seed": -1}, unseeded],
                        [{**seeded, "seed": 1.0}, unseeded], [{**seeded, "passed": 1}, unseeded],
                        [{**seeded, "returncode": None}, unseeded], [{**seeded, "returncode": False}, unseeded],
                        [{**seeded, "regime": "random"}, unseeded])]
    edits += [(F, {"runs": v}) for v in (None, "x", ["x", "y"], {})]
    edits += [(F, {k: v}) for k in ("total_runs", "passed_runs") for v in (1, 3, 2.0, None)]
    edits += [(X, {"objects": o, "objects_checked": len(o), "violations": n, "status": st})
              for st in ("passed", "failed")
              for o, n in (([obj], 0), ([obj], 1), ([{**obj, "needed": 4096}], 0), ([{**obj, "needed": 4097}], 1),
                           ([{**obj, "needed": 4097}], 0), ([obj, {**obj, "needed": 9999}], 1), ([{**obj, "sink": 1}], 0),
                           ([{**obj, "needed": 1.5}], 0), ([{**obj, "cap": -1}], 1), (["x"], 0))]
    edits += [(X, {"objects": v}) for v in (None, "none", {})]
    edits += [(X, {k: v}) for k in ("objects_checked", "violations") for v in (1, False, None)]
    edits += [(X, {"caps_sha3": v}) for v in ("0" * 64, None)]
    edits += [(X, {"caps": c, "caps_sha3": V.system_gates_sha3(c)})
              for c in ({}, [], {"cookie": 0}, {"cookie": 4096.0}, {"cookie": True}, {"cookie": 1 << 40}, {"c\u00f6\U0001F36A": 1})]
    for i, (gate, fields) in enumerate(edits):
        for flags in (({}, REQ) if "status" in fields else ({},)):
            add(f"1.5 gate edit {i} {gate} {json.dumps(fields)[:90]}{' require' if flags else ''}", V15,
                [{"set": G + [gate, k], "value": v} for k, v in fields.items()], flags=flags)
    return out


def cases():
    out = []

    def add(name, kind, base, trust, ops=(), **kw):
        out.append({"name": name, "kind": kind, "base": base, "trust": list(trust), "ops": list(ops), **kw})

    B, B11, B12 = ["bundle_ml_dsa_65"], ["bundle_v11_ml_dsa_65"], ["bundle_v12_ml_dsa_65"]
    VS, SC = ["@verify/trusted-signer.txt"], "@verify/scope-sha3.txt"
    ANY = {"any_verdict": True}
    # --- bundle positives and engine-made negatives across formats 1.0 - 1.2
    add("1.0 ship", "bundle", "run-ship.json", B)
    add("1.0 bare bundle", "bundle", "bundle-ship.json", B)
    add("1.0 hold default", "bundle", "run-hold.json", B)
    add("1.0 hold any-verdict", "bundle", "run-hold.json", B, flags=ANY)
    add("1.0 inventory-only", "bundle", "run-inventory-only.json", B)
    add("1.0 canonical stress", "bundle", "run-canonical-stress.json", B, flags=ANY)
    add("1.0 unsigned", "bundle", "run-unsigned.json", B, flags=ANY)
    add("1.0 attacker re-signed", "bundle", "attack-resigned-own-key.json", B)
    add("1.0 attacker re-signed, attacker pinned", "bundle", "attack-resigned-own-key.json", ["attacker_ml_dsa_65"])
    add("1.1 remediation", "bundle", "run-remediate-v11.json", B11)
    add("1.1 count mismatch", "bundle", "run-remediate-v11-count-mismatch.json", B11, flags=ANY)
    add("1.2 (35e983f) run", "bundle", "run-remediate-v12.json", B12)
    add("1.2 override default", "bundle", "run-remediate-v12-override.json", B12)
    add("1.2 override allowed", "bundle", "run-remediate-v12-override.json", B12, flags={"allow_scope_override": True})
    for n in ("ghost-finding", "duplicate-ids", "policy-mismatch", "unknown-version"):
        add(f"1.2 re-signed {n}", "bundle", f"run-remediate-v12-{n}.json", B12, flags=ANY)
    # --- examples/verify recipe (aegis-pqc main)
    add("main good", "bundle", "verify/good/aegis-run.json", VS, flags={"require_scope": SC})
    add("main good no scope pin", "bundle", "verify/good/aegis-run.json", VS)
    for n in ("edited-signed-field", "edited-inventory", "edited-scope-document", "unpinned-signer"):
        add(f"main bad {n}", "bundle", f"verify/bad/{n}.json", VS, flags={"require_scope": SC})
    add("main good wrong scope", "bundle", "verify/good/aegis-run.json", VS, flags={"require_scope": "ab" * 32})
    add("main good wrong signer", "bundle", "verify/good/aegis-run.json", B, flags={"require_scope": SC})
    add("1.1 under require-scope", "bundle", "run-remediate-v11.json", B11, flags={"require_scope": SC})
    add("1.0 under require-scope", "bundle", "run-ship.json", B, flags={"require_scope": SC})
    # --- policy flags
    G = "verify/good/aegis-run.json"
    for name, fl in [("score 1.0", {"min_mutation_score": 1.0}), ("score 0.5", {"min_mutation_score": 0.5}),
                     ("min mutants 6", {"min_mutants": 6}), ("min mutants 7", {"min_mutants": 7}),
                     ("max equivalent 0", {"max_equivalent": 0}), ("base commit null", {"base_commit": "0123456"})]:
        add(f"policy {name}", "bundle", G, VS, flags=fl)
    add("policy hold score 0.9", "bundle", "run-hold.json", B, flags={"any_verdict": True, "min_mutation_score": 0.9})
    add("policy hold score 0.6", "bundle", "run-hold.json", B, flags={"any_verdict": True, "min_mutation_score": 0.6})
    add("policy inventory-only score", "bundle", "run-inventory-only.json", B, flags={"any_verdict": True, "min_mutation_score": 0.0})
    add("policy 1.0 base commit", "bundle", "run-ship.json", B, flags={"base_commit": "0123456"})
    add("policy unsigned top-level gate ignored", "bundle", "run-hold.json", B,
        [{"set": ["mutation_gate"], "value": {"killed": 9, "total_mutants": 9}}], flags={"any_verdict": True, "min_mutation_score": 0.9})
    # --- tampered variants of the main good bundle
    good = load(G)
    for k in sorted(good["bundle"]):
        if k == "signature":
            continue
        add(f"tamper body {k} set", "bundle", G, VS, [{"set": ["bundle", k], "value": "x"}], flags={"require_scope": SC})
        add(f"tamper body {k} delete", "bundle", G, VS, [{"delete": ["bundle", k]}], flags={"require_scope": SC})
    for path, val in [(["bundle", "eligibility", "scope", "override"], True),
                      (["bundle", "eligibility", "findings", 0, "rule"], "RSA"),
                      (["bundle", "eligibility", "findings", 0, "role"], "companion"),
                      (["bundle", "eligibility", "findings", 0, "pattern"], None),
                      (["bundle", "subject", "base", "git_commit"], "0123456789abcdef"),
                      (["bundle", "subject", "dependencies"], {"mode": "pinned", "package_count": 1}),
                      (["bundle", "mutation_gate", "killed"], 5),
                      (["bundle", "signature", "status"], "UNSIGNED - edited"),
                      (["inventory", "findings", 0, "rule"], "RSA"),
                      (["inventory", "findings", 0, "id"], "F1-" + "f" * 32),
                      (["plan", "steps", 0, "x"], 1),
                      (["inference", 0, "model_answered"], "other"),
                      (["policy_definition", "id"], "other"),
                      (["scope_document", "version"], "9"),
                      (["scope_document", "companions"], False),
                      (["bundle", "signature", "backend"], "edited (unsigned field)"),
                      (["bundle", "signature", "key_id"], "edited (unsigned field)")]:
        add(f"tamper {'.'.join(map(str, path))}", "bundle", G, VS, [{"set": path, "value": val}], flags={"require_scope": SC})
    for k in ("inventory", "plan", "inference", "policy_definition", "scope_document"):
        add(f"run record without {k}", "bundle", G, VS, [{"delete": [k]}], flags={"require_scope": SC})
    for bit in (0, 7, 1000, 26471):
        add(f"tamper signature bit {bit}", "bundle", G, VS, [{"flip_b64": ["bundle", "signature", "signature_b64"], "bit": bit}])
    add("tamper public key bit", "bundle", G, VS, [{"flip_b64": ["bundle", "signature", "public_key_b64"], "bit": 3}])
    add("transplanted signature", "bundle", G, VS, [{"swap_from": "verify/bad/unpinned-signer.json", "path": ["bundle", "signature"]}])
    add("eligibility from unpinned run", "bundle", G, VS, [{"swap_from": "verify/bad/unpinned-signer.json", "path": ["bundle", "eligibility"]}])
    out += cases_v13_v14()
    out += cases_v15()
    # --- anchor format 2
    A2 = ["anchor_ml_dsa_65", "anchor_slh_dsa_sha2_128f"]
    add("f2 run anchor", "anchor", "run-ship.json.anchor.json", A2, evidence="run-ship.json")
    add("f2 binary anchor", "anchor", "evidence.bin.anchor.json", A2, evidence="evidence.bin")
    add("f2 empty anchor", "anchor", "empty.anchor.json", A2, evidence=None)
    add("f2 evidence flipped", "anchor", "evidence.bin.anchor.json", A2, evidence="evidence.bin", evidence_flip_byte=100)
    add("f2 evidence appended", "anchor", "run-ship.json.anchor.json", A2, evidence="run-ship.json", evidence_append="\n")
    for field, val in [("label", "other"), ("anchored_at_utc", "2020-01-01T00:00:00+00:00"), ("payload", "x"),
                       ("evidence_sha3_256", "0" * 64), ("evidence_bytes", 1), ("meaning", "edited (unsigned field)")]:
        add(f"f2 tamper {field}", "anchor", "evidence.bin.anchor.json", A2, [{"set": [field], "value": val}], evidence="evidence.bin")
    add("f2 only ml pinned", "anchor", "evidence.bin.anchor.json", ["anchor_ml_dsa_65"], evidence="evidence.bin")
    add("f2 slh sig bit", "anchor", "evidence.bin.anchor.json", A2,
        [{"flip_b64": ["slh_dsa_sha2_128f", "signature_b64"], "bit": 5000}], evidence="evidence.bin")
    add("f3 record into f2", "anchor", "anchor3/good.reanchor.json", ["anchor3_ml_dsa_65", "anchor3_slh_dsa_sha2_128f"],
        evidence="anchor3/sbom.cdx.json")
    # --- anchor format 3
    P3, C3 = ["anchor3_ml_dsa_65", "anchor3_slh_dsa_sha2_128f"], ["anchor3_classical_ed25519"]
    R, ART = "anchor3/good.reanchor.json", "anchor3/sbom.cdx.json"
    cut = TRUST["anchor3_cutoff_utc"]

    def a3(name, ops=(), trust=P3, classical=C3, base=R, ev=ART, **kw):
        add(name, "reanchor", base, trust, ops, classical=list(classical), evidence=ev, **kw)

    a3("f3 good")
    a3("f3 good at cutoff", flags={"not_after": cut})
    a3("f3 good Z cutoff 2999", flags={"not_after": "2999-01-01T00:00:00Z"})
    a3("f3 after cutoff", flags={"not_after": "2020-01-01T00:00:00Z"})
    a3("f3 unpinned classical key", base="anchor3/bad-unpinned-classical.json")
    a3("f3 garbage classical signature", base="anchor3/bad-garbage-classical.json")
    a3("f3 rogue key pinned", base="anchor3/bad-unpinned-classical.json", classical=["anchor3_rogue_ed25519"])
    a3("f3 classical pin only via --trust", trust=P3 + C3, classical=[])
    a3("f3 only ml pinned", trust=["anchor3_ml_dsa_65"])
    a3("f3 artifact flipped", evidence_flip_byte=10)
    a3("f3 artifact appended", evidence_append=" ")
    a3("f2 anchor into f3", base="evidence.bin.anchor.json", ev="evidence.bin", trust=A2)
    for mut_name, ops in [
        ("payload null", [{"set": ["payload"], "value": None}]),
        ("artifact not object", [{"set": ["statement", "artifact"], "value": "x"}]),
        ("trust_root list", [{"set": ["statement", "trust_root"], "value": []}]),
        ("classical null", [{"set": ["statement", "classical"], "value": None}]),
        ("statement list", [{"set": ["statement"], "value": [1, 2]}]),
        ("ml_dsa_65 string", [{"set": ["ml_dsa_65"], "value": "nope"}]),
        ("anchored_at_utc int", [{"set": ["statement", "anchored_at_utc"], "value": 12345}]),
    ]:
        a3(f"f3 type-confused {mut_name}", ops, flags={"not_after": "2999-01-01T00:00:00Z"})
    rec = load(R)
    for sub in ("artifact", "classical", "trust_root", "estate"):
        for k in sorted(rec["statement"][sub]):
            a3(f"f3 tamper statement.{sub}.{k}", [{"set": ["statement", sub, k], "value": "edited"}])
    for k in ("anchor_version", "anchored_at_utc", "timestamp_source"):
        a3(f"f3 tamper statement.{k}", [{"set": ["statement", k], "value": "edited"}])
    a3("f3 tamper record anchor_version", [{"set": ["anchor_version"], "value": "2"}])
    a3("f3 classical signature bit", [{"flip_b64": ["statement", "classical", "signature_b64"], "bit": 9}])
    a3("f3 ml signature bit", [{"flip_b64": ["ml_dsa_65", "signature_b64"], "bit": 77}])
    a3("f3 slh public key bit", [{"flip_b64": ["slh_dsa_sha2_128f", "public_key_b64"], "bit": 1}])
    a3("f3 unsigned key_id edit", [{"set": ["ml_dsa_65", "key_id"], "value": "edited (unsigned field)"}])
    return out


def main():
    corpus = []
    for c in cases():
        try:
            c["python"] = run(c)
        except Exception as e:  # the reference CLI would exit 1 with a traceback: a rejection, not a verdict
            c["python"] = {"ok": False, "failed": [], "crashed": f"{type(e).__name__}: {e}"}
        corpus.append(c)
    meta = {"engine": "aegis-pqc", "engine_commit": COMMIT, "verifier": "tools/aegis-verify.py",
            "cases": len(corpus), "python_accepted": sum(c["python"]["ok"] for c in corpus),
            "python_crashed": [c["name"] for c in corpus if "crashed" in c["python"]]}
    with open(os.path.join(HERE, "corpus.json"), "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "cases": corpus}, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(meta)


if __name__ == "__main__":
    main()
