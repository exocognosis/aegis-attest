#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerate the cross-language conformance fixtures with the Python engine.

Usage:
  python3 fixtures/generate.py <path-to-aegis-pqc-checkout> [out-dir]

Needs the engine's requirements (pqcrypto==1.0.0). Keys are created in a fresh
temporary AEGIS_HOME and thrown away: only public fingerprints are kept (trust.json).

Everything here is produced by the engine's own code (scan_path, plan,
refactor, mutation gate, attest.bundle, signing, reanchor). The only change to
the stock `aegis migrate` flow is that absolute local paths (inventory.root,
refactor.out) are replaced with repo-relative ones BEFORE the bundle is signed,
so fixtures do not leak the generating machine's paths.
"""
import base64, hashlib, json, os, shutil, subprocess, sys, tempfile

ENGINE = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ENGINE)
HOME = tempfile.mkdtemp(prefix="aegis-fixture-home-")
os.environ["AEGIS_HOME"] = HOME
os.environ.pop("AEGIS_SIGNER", None)

from aegis import __version__  # noqa: E402
from aegis import attest, reanchor, signing  # noqa: E402
from aegis.scanner import scan_path  # noqa: E402
from aegis.planner import plan  # noqa: E402
from aegis.refactor import refactor_py_ed25519  # noqa: E402
from aegis.mutate_run import run_mutation_gate  # noqa: E402


def write(name, obj, indent=2):
    with open(os.path.join(OUT, name), "w") as f:
        json.dump(obj, f, indent=indent)
        f.write("\n")


def run_record(inv, pl, gate, extra=None):
    rec = {"inventory": inv, "plan": pl, "bundle": attest.bundle(inv, pl, gate)}
    rec.update(extra or {})
    return rec


def main():
    os.makedirs(OUT, exist_ok=True)
    bundle_fp = signing.keygen()
    anchor_ml_fp, anchor_slh_fp = reanchor.keygen()

    # 1. The real `aegis migrate examples/py-token-service` flow.
    work = tempfile.mkdtemp(prefix="aegis-fixture-work-")
    src = os.path.join(work, "py-token-service")
    shutil.copytree(os.path.join(ENGINE, "examples", "py-token-service"), src)
    out_dir = os.path.join(work, "migrated")
    inv = scan_path(src)
    inv["root"] = "examples/py-token-service"
    ref = refactor_py_ed25519(src, out_dir)
    ref = json.loads(json.dumps(ref, default=str).replace(work + "/", ""))
    mg = run_mutation_gate(out_dir)
    pl = plan(inv)
    gate = {"total_mutants": mg["applicable"], "killed": mg["killed"], "kill_rate": mg["kill_rate"],
            "required_kill_rate": 1.0, "passed": mg["passed"], "detail": mg}
    ship = run_record(inv, pl, gate, {"refactor": ref, "mutation_gate": mg})
    assert ship["bundle"]["verdict"] == "SHIP", ship["bundle"]["verdict"]
    write("run-ship.json", ship)
    write("bundle-ship.json", ship["bundle"])

    # 2. Gate failed -> HOLD, still authentically signed.
    hold_gate = dict(gate, killed=2, kill_rate=2 / 3, passed=False)
    write("run-hold.json", run_record(inv, pl, hold_gate))

    # 3. Inventory-only scan (mutation_gate = null).
    write("run-inventory-only.json", run_record(inv, pl, None))

    # 4. Canonical-JSON stress: unicode, escapes, awkward floats, big ints, nesting.
    weird_inv = {
        "tool": "aegis-pqc", "version": __version__, "root": "naïve/路径/🔐",
        "findings": [
            {"algorithm": "Ed25519", "file": "a\"b\\c\n\t\r\b\f\u0000\u001f\u007f\u2028\u2029.py",
             "line": 1, "note": "</script> & <b> ' é ß 中文 😀 \U0001F510"},
            {"algorithm": "RSA-2048", "line": 2, "floats": [0.1, 0.5, 1.0, 1e-05, 1.5e-07, 0.0001, 123456789.125,
                                                           1e16, 1.2345e+22, 9007199254740993.0, -0.0, 5e-324,
                                                           1.7976931348623157e+308, 2 / 3, 100.0, 1e15],
             "ints": [0, -1, 2**53 + 1, 2**64, -(2**70), 10**30], "empty": {}, "nil": None, "flags": [True, False]},
            {"algorithm": "ECDSA-P256", "line": 3, "z": 1, "a": 2, "A": 3, "_": 4, "é": 5, "e": 6, "😀": 7, "\uffff": 8},
        ],
        "by_algorithm": {"Ed25519": 1, "RSA-2048": 1, "ECDSA-P256": 1},
    }
    weird_plan = {"steps": [{"algorithm": a, "sites": 1, "score": s} for a, s in
                            (("Ed25519", 0.3333333333333333), ("RSA-2048", 1e-06), ("ECDSA-P256", 1e21))]}
    weird_gate = {"total_mutants": 7, "killed": 6, "kill_rate": 6 / 7, "required_kill_rate": 0.85, "passed": True}
    write("run-canonical-stress.json", run_record(weird_inv, weird_plan, weird_gate))

    # 5. Unsigned bundle (no key available).
    os.environ["AEGIS_HOME"] = tempfile.mkdtemp(prefix="aegis-fixture-empty-")
    write("run-unsigned.json", run_record(inv, pl, gate))
    os.environ["AEGIS_HOME"] = HOME

    # 6. Attacker: flips HOLD -> SHIP and re-signs with their OWN key (not pinned).
    attacker_home = tempfile.mkdtemp(prefix="aegis-fixture-attacker-")
    os.environ["AEGIS_HOME"] = attacker_home
    attacker_fp = signing.keygen()
    forged = json.load(open(os.path.join(OUT, "run-hold.json")))
    body = {k: v for k, v in forged["bundle"].items() if k != "signature"}
    body["verdict"] = "SHIP"
    forged["bundle"] = {**body, "signature": signing.sign_message(attest.signing_message(body))}
    write("attack-resigned-own-key.json", forged)
    os.environ["AEGIS_HOME"] = HOME

    # 7. Anchors over the run record (text) and over arbitrary bytes.
    with open(os.path.join(OUT, "run-ship.json"), "rb") as f:
        evidence = f.read()
    write("run-ship.json.anchor.json", reanchor.reanchor(evidence, label="run-ship.json"))
    blob = bytes(range(256)) * 4
    with open(os.path.join(OUT, "evidence.bin"), "wb") as f:
        f.write(blob)
    write("evidence.bin.anchor.json", reanchor.reanchor(blob, label="évidence ✓ bin"))
    write("empty.anchor.json", reanchor.reanchor(b"", label=""))

    # 8. Canonical-JSON vectors: input text -> exact bytes Python emits.
    vectors = []
    for text in [
        '{"b":1,"a":2}', '[1.0,1,-0.0,0.1,1e-5,1E400,1e16,1e15,123.456e2,5e-324]',
        '{"k":"\\u00e9\\ud83d\\ude00\\u2028\\u0000\\u001f\\u007f\\"\\\\/"}',
        '{"nested":{"z":[{"y":null,"x":true}],"a":false}}', '"plain"', '12345678901234567890123',
        '{"\\u00e9":1,"e":2,"\\ud83d\\ude00":3,"\\uffff":4,"Z":5}', '[]', '{}',
        '-0', '0.000001', '0.0000001', '1.5e300', '2.5', '100', '1e2', '-1.25e-10',
    ]:
        v = json.loads(text)
        try:
            canon = attest.canonical_json(v)
            vectors.append({"input": text, "canonical_b64": base64.b64encode(canon).decode()})
        except ValueError:
            vectors.append({"input": text, "canonical_b64": None})
    write("canonical-vectors.json", vectors)

    # 9. Merkle vectors: n = 0..33 leaves.
    merkle = []
    for n in range(34):
        leaves = [f"leaf-{i}".encode() for i in range(n)]
        merkle.append({"n": n, "root": attest.merkle_root(leaves)})
    write("merkle-vectors.json", merkle)

    # Keep the 1.1 fixture's roles (written by generate_v11.py), which this script does not produce.
    try:
        with open(os.path.join(OUT, "trust.json")) as f:
            v11 = {k: v for k, v in json.load(f).items() if k.startswith("bundle_v11") or k == "generated_by_v11"}
    except FileNotFoundError:
        v11 = {}
    write("trust.json", {
        **v11,
        "bundle_ml_dsa_65": bundle_fp, "anchor_ml_dsa_65": anchor_ml_fp, "anchor_slh_dsa_sha2_128f": anchor_slh_fp,
        "attacker_ml_dsa_65": attacker_fp,
        "generated_by": {"engine": "aegis-pqc", "engine_version": __version__,
                         "engine_commit": subprocess.run(["git", "-C", ENGINE, "rev-parse", "HEAD"],
                                                         capture_output=True, text=True).stdout.strip(),
                         "python": sys.version.split()[0]},
    })
    for d in (HOME, attacker_home, work):
        shutil.rmtree(d, ignore_errors=True)
    print(f"fixtures written to {OUT}")


if __name__ == "__main__":
    main()
