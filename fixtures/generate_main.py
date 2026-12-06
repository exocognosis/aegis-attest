#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerate the fixtures that track aegis-pqc main: the known-good / known-bad
verify examples (bundle format 1.2) and the artifact re-anchor records (anchor format 3).

Usage (the engine's environment; the engine tree first on sys.path):
  <venv>/bin/python fixtures/generate_main.py <aegis-pqc tree at main> <commit sha> [out-dir]

<aegis-pqc tree> may be an export without .git (e.g. `git archive origin/main`), so
the commit is passed explicitly and recorded in trust.json.

verify/      Produced by the engine's own tools/make-verify-examples.py (same recipe as
             upstream examples/verify/: webhook qualification fixture, recorded reference
             model, throwaway keys), written here instead of into the engine tree.
anchor3/     sbom.cdx.json (a minimal CycloneDX 1.5 SBOM written by this script, so no engine file is
             copied into this Apache-2.0 repository), a detached Ed25519 signature by a
             throwaway key, and records:
               good.reanchor.json            aegis reanchor-artifact under a pinned classical key
               bad-unpinned-classical.json   rogue signer: real PQC keys, classical key nobody pinned
               bad-garbage-classical.json    rogue signer: classical check skipped, garbage signature
             The anchored_at_utc of good.reanchor.json is the cutoff used by the tests.

Private keys are discarded; only fingerprints are kept (trust.json: verify_*, anchor3_*).
"""
import base64, hashlib, importlib.util, json, os, shutil, sys, tempfile

ENGINE = os.path.abspath(sys.argv[1])
COMMIT = sys.argv[2]
OUT = os.path.abspath(sys.argv[3] if len(sys.argv) > 3 else os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ENGINE, os.path.join(ENGINE, "tests")]
# The engine signs absolute temp paths (inventory.root), so temp dirs live under a
# fixed, machine-neutral prefix instead of the per-user system temp dir.
NEUTRAL_TMP = "/tmp/aegis-fixture-main"
shutil.rmtree(NEUTRAL_TMP, ignore_errors=True)
os.makedirs(NEUTRAL_TMP)
os.environ["TMPDIR"] = NEUTRAL_TMP
tempfile.tempdir = NEUTRAL_TMP
LEAKS = (os.path.expanduser("~"), ENGINE, "/var/folders", "/private/")


def verify_examples():
    spec = importlib.util.spec_from_file_location("mve", os.path.join(ENGINE, "tools", "make-verify-examples.py"))
    mve = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mve)
    mve.OUT = os.path.join(OUT, "verify")
    assert mve.main() == 0
    import aegis
    assert os.path.abspath(aegis.__file__).startswith(ENGINE), aegis.__file__
    with open(os.path.join(mve.OUT, "trusted-signer.txt")) as f:
        signer = f.read().strip()
    with open(os.path.join(mve.OUT, "scope-sha3.txt")) as f:
        scope = f.read().strip()
    for root, _, files in os.walk(mve.OUT):
        for n in files:
            raw = open(os.path.join(root, n), "rb").read()
            for leak in LEAKS:
                assert leak.encode() not in raw, f"{n} leaks a local path: {leak}"
    return signer, scope


def anchor3():
    for m in [m for m in list(sys.modules) if m == "aegis" or m.startswith("aegis.")]:
        del sys.modules[m]
    home = tempfile.mkdtemp(prefix="aegis-fixture-a3-home-")
    os.environ["AEGIS_HOME"] = home
    from aegis import keystore, reanchor
    from aegis import reanchor_artifact as ra
    assert os.path.abspath(ra.__file__).startswith(ENGINE), ra.__file__
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    ml_fp, slh_fp = reanchor.keygen()
    out = os.path.join(OUT, "anchor3")
    os.makedirs(out, exist_ok=True)
    sbom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "metadata": {"timestamp": "2019-06-01T00:00:00Z",
                     "component": {"type": "application", "name": "payments-api", "version": "2.4.1",
                                   "bom-ref": "pkg:generic/payments-api@2.4.1"}},
        "components": [
            {"type": "library", "name": "libsodium", "version": "1.0.18", "purl": "pkg:generic/libsodium@1.0.18"},
            {"type": "library", "name": "openssl", "version": "1.1.1c", "purl": "pkg:generic/openssl@1.1.1c"},
        ],
    }
    artifact = (json.dumps(sbom, indent=2) + "\n").encode()
    with open(os.path.join(out, "sbom.cdx.json"), "wb") as f:
        f.write(artifact)
    raw = lambda k: k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    pinned, rogue = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    sig = pinned.sign(artifact)
    with open(os.path.join(out, "sbom.cdx.json.sig"), "w") as f:
        f.write(base64.b64encode(sig).decode() + "\n")
    with open(os.path.join(out, "classical.pub"), "w") as f:
        f.write(base64.b64encode(raw(pinned)).decode() + "\n")
    classical_fp = keystore.fp(raw(pinned))

    def write(name, rec):
        with open(os.path.join(out, name), "w", encoding="utf-8") as f:
            json.dump(rec, f, indent=2, ensure_ascii=False)
            f.write("\n")

    good = ra.reanchor_artifact(artifact, "sbom.cdx.json", base64.b64encode(raw(pinned)), base64.b64encode(sig),
                                [classical_fp], estate_artifact_id="sbom:payments-api@2.4.1", estate_key_id="k-release-2019")
    write("good.reanchor.json", good)

    ml_pk, _, slh_pk, _ = ra._keys()
    ts = good["statement"]["anchored_at_utc"]
    st = ra.build_statement(artifact, "sbom.cdx.json", raw(rogue), rogue.sign(artifact), ml_pk, slh_pk, ts)
    write("bad-unpinned-classical.json", ra._sign_statement(st))
    st = ra.build_statement(artifact, "sbom.cdx.json", raw(pinned), bytes(64), ml_pk, slh_pk, ts)
    write("bad-garbage-classical.json", ra._sign_statement(st))
    shutil.rmtree(home, ignore_errors=True)
    return {"anchor3_ml_dsa_65": ml_fp, "anchor3_slh_dsa_sha2_128f": slh_fp,
            "anchor3_classical_ed25519": classical_fp, "anchor3_rogue_ed25519": keystore.fp(raw(rogue)),
            "anchor3_cutoff_utc": ts}


def main():
    signer, scope = verify_examples()
    a3 = anchor3()
    trust_path = os.path.join(OUT, "trust.json")
    with open(trust_path) as f:
        trust = json.load(f)
    trust.update({"verify_bundle_ml_dsa_65": signer, "verify_scope_sha3": scope, **a3})
    trust["generated_by_main"] = {"engine": "aegis-pqc", "engine_commit": COMMIT, "python": sys.version.split()[0]}
    with open(trust_path, "w") as f:
        json.dump(trust, f, indent=2)
        f.write("\n")
    shutil.rmtree(NEUTRAL_TMP, ignore_errors=True)
    print("ok", signer, scope, a3)


if __name__ == "__main__":
    main()
