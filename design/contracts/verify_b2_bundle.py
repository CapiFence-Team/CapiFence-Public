"""Consistency check for the CapiFence Gate 1 example files (schema 0.2).

Usage: python3 verify_b2_bundle.py
Checks schema, digests, revision chain, approval signatures and coverage, approval flags
against the policy, the effect-approval example, and runs mutations that must be caught.
This checks the example files only. It is not a test of a running system.
"""
import base64, copy, hashlib, json, os
import jsonschema
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey, Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

HERE = os.path.dirname(os.path.abspath(__file__))
def load(n): return json.load(open(os.path.join(HERE, n), encoding="utf-8"))
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
def digest(o, drop=None):
    o = copy.deepcopy(o)
    if drop: o.pop(drop, None)
    return "sha256:" + hashlib.sha256(canon(o)).hexdigest()

SCHEMA = load("capifence_gate1_contract.schema.json")
POLICY = load("policy_pol_capifence_lab.json")

def verify_sig(rec, keys):
    key = {k["key_id"]: k for k in keys}.get(rec["signature"]["key_id"])
    if not key: return "unknown signing key"
    body = {k: v for k, v in rec.items() if k != "signature"}
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(key["public_key"])).verify(
            base64.b64decode(rec["signature"]["value"]), canon(body))
    except InvalidSignature:
        return "APPROVAL_SIGNATURE_INVALID " + rec["approval_id"]
    return None

def check_bundle(b):
    errs = [f"schema: {e.message[:90]}" for e in jsonschema.Draft202012Validator(SCHEMA).iter_errors(b)]
    if errs: return errs
    revs = {r["revision"]: r for r in b["revisions"]}
    mans = {m["for_revision"]: m for m in b["obligation_manifests"]}
    for r in b["revisions"]:
        for g in r["grants"]:
            if digest(g, "grant_digest") != g["grant_digest"]: errs.append(f"grant digest {g['grant_id']} r{r['revision']}")
            if g["operation"] in POLICY["approval_required"]["operations"] and g["requires_approval"] != "always":
                errs.append(f"APPROVAL_FLAG_MISSING {g['grant_id']}")
        if digest(r, "revision_digest") != r["revision_digest"]: errs.append(f"revision digest r{r['revision']}")
        if r["epoch"] != r["base_epoch"] + 1: errs.append("epoch rule")
        prev = revs.get(r["revision"] - 1)
        if prev:
            if r["previous_revision_digest"] != prev["revision_digest"]: errs.append(f"REVISION_CHAIN_INVALID r{r['revision']}")
            new = {g["grant_id"]: g for g in r["grants"]}
            for g in prev["grants"]:
                if new.get(g["grant_id"]) != g: errs.append(f"old grant changed {g['grant_id']}")
    for m in b["obligation_manifests"]:
        if digest(m, "manifest_digest") != m["manifest_digest"]: errs.append(f"manifest digest v{m['version']}")
    for ix in b["contract"]["revisions_index"]:
        if revs[ix["revision"]]["revision_digest"] != ix["revision_digest"]: errs.append("header index digest")
    covered = set()
    for a in b["approvals"]:
        e = verify_sig(a, b.get("signing_keys", []))
        if e: errs.append(e)
        r = revs.get(a["revision"])
        if not r or a["revision_digest"] != r["revision_digest"]: errs.append(f"APPROVAL_DIGEST_MISMATCH {a['approval_id']}")
        if a["manifest_digest"] != mans[a["revision"]]["manifest_digest"]: errs.append(f"manifest mismatch {a['approval_id']}")
        gd = {g["grant_digest"] for g in r["grants"]} if r else set()
        for c in a["covered_grant_digests"]:
            if c not in gd: errs.append(f"covered grant not in revision {a['approval_id']}")
        if a["decision"] == "approve": covered |= set(a["covered_grant_digests"])
    for r in b["revisions"]:
        for g in r["grants"]:
            if g["grant_digest"] not in covered: errs.append(f"grant not approved {g['grant_id']} r{r['revision']}")
    return errs

def check_effect(ex, bundle):
    errs = [f"schema: {e.message[:90]}" for e in jsonschema.Draft202012Validator(
        {"$defs": SCHEMA["$defs"], "$ref": "#/$defs/ApprovalRecord"}).iter_errors(ex["approval"])]
    a, req = ex["approval"], ex["effect_approval_request"]
    ad = "sha256:" + hashlib.sha256(canon(req["canonical_action"])).hexdigest()
    if ad != req["action_digest"] or ad != a["effect"]["action_digest"]: errs.append("action digest mismatch")
    e = verify_sig(a, ex["signing_keys"])
    if e: errs.append(e)
    r = {x["revision"]: x for x in bundle["revisions"]}[a["revision"]]
    if a["revision_digest"] != r["revision_digest"]: errs.append("APPROVAL_DIGEST_MISMATCH effect")
    g = [x for x in r["grants"] if x["grant_digest"] in a["covered_grant_digests"]]
    if len(g) != 1 or g[0]["requires_approval"] != "always": errs.append("effect approval does not cover an 'always' grant")
    slot = [s for s in r["effects"] if s["grant_id"] == g[0]["grant_id"]][0] if g else None
    if not slot or slot["k"] != a["effect"]["k"] or a["effect"]["execution"] > slot["max_count"]: errs.append("effect K/n mismatch")
    if req["canonical_action"]["k"] != a["effect"]["k"]: errs.append("request K mismatch")
    return errs

def resign(b):  # recompute digests so a mutation is caught by a rule, not only by a digest
    for r in b["revisions"]:
        for g in r["grants"]: g["grant_digest"] = digest(g, "grant_digest")
    return b

if __name__ == "__main__":
    v1, v2, ex = load("b2_contract_bundle_v1.json"), load("b2_contract_bundle_v2_expansion.json"), load("b2_effect_approval_example.json")
    ok = True
    for name, errs in [("v1", check_bundle(v1)), ("v2", check_bundle(v2)), ("effect example", check_effect(ex, v2))]:
        print(f"{name}: {'OK' if not errs else errs}"); ok &= not errs
    other = Ed25519PrivateKey.generate()
    def m1(b): b["revisions"][1]["grants"][2]["constraints"]["max_files_changed"] = 5
    def m2(b): b["revisions"][1]["grants"][3]["requires_approval"] = "never"; resign(b)
    def m3(b): b["approvals"][0]["decision"] = "reject"
    def m4(b):
        a = b["approvals"][1]; body = {k: v for k, v in a.items() if k != "signature"}
        a["signature"]["value"] = base64.b64encode(other.sign(canon(body))).decode()
    def m5(b): b["revisions"][1]["previous_revision_digest"] = "sha256:" + "0" * 64
    def m6(b): b["revisions"][1]["grants"][1]["constraints"]["branch_name"] = "capifence/*"
    def m7(b): b["approvals"][1]["covered_grant_digests"] = []
    def m8(b): b["approvals"][1]["revision_digest"] = b["revisions"][0]["revision_digest"]
    caught = 0
    muts = [m1, m2, m3, m4, m5, m6, m7, m8]
    for m in muts:
        b = copy.deepcopy(v2); m(b); e = check_bundle(b)
        caught += bool(e); print(f"mutation {m.__name__}: {'caught: ' + e[0] if e else 'NOT CAUGHT'}")
    e2 = copy.deepcopy(ex); e2["effect_approval_request"]["canonical_action"]["content"]["title"] += " "
    e = check_effect(e2, v2); caught += bool(e); print(f"mutation m9 (PR title changed after approval): {'caught: ' + e[0] if e else 'NOT CAUGHT'}")
    print(f"mutations caught: {caught}/{len(muts) + 1}")
    print("ALL OK" if ok and caught == len(muts) + 1 else "PROBLEMS FOUND")
