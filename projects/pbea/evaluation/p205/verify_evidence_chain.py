#!/usr/bin/env python3
"""Independent verifier of the PBEA evidence hash chain (Task 205 W14).

record_hash_i = SHA-256(prev_hash_i || "\\n" || JSON(record_i without record_hash))
with JSON = compact separators, object keys sorted, UTF-8 (matches serde_json Value).

usage: verify_evidence_chain.py AUDIT_JSONL [--genesis H] [--anchor-seq N --anchor-head H]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys


def record_hash(prev: str, rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "record_hash"}
    data = prev.encode() + b"\n" + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return "sha256:" + hashlib.sha256(data).hexdigest()


def verify(records, genesis=None, anchor=None):
    """Return dict(ok, index, reason). index is the first offending record."""
    if not records:
        return {"ok": anchor is None, "index": 0, "reason": "empty chain" if anchor else "empty"}
    prev = genesis if genesis is not None else records[0].get("prev_hash")
    expected_seq = 1 if genesis is not None else records[0].get("seq")
    for i, r in enumerate(records):
        if r.get("prev_hash") != prev:
            return {"ok": False, "index": i, "reason": "prev_hash mismatch"}
        if r.get("seq") != expected_seq:
            return {"ok": False, "index": i, "reason": "sequence gap"}
        if record_hash(prev, r) != r.get("record_hash"):
            return {"ok": False, "index": i, "reason": "record_hash mismatch"}
        prev, expected_seq = r["record_hash"], expected_seq + 1
    if anchor is not None:
        if records[-1].get("seq") != anchor["seq"] or prev != anchor["head"]:
            return {"ok": False, "index": len(records), "reason": "head does not match external anchor"}
    return {"ok": True, "index": None, "reason": None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("audit")
    ap.add_argument("--genesis")
    ap.add_argument("--anchor-seq", type=int)
    ap.add_argument("--anchor-head")
    a = ap.parse_args()
    recs = [json.loads(l) for l in open(a.audit) if l.strip()]
    anchor = {"seq": a.anchor_seq, "head": a.anchor_head} if a.anchor_head else None
    res = verify(recs, a.genesis, anchor)
    print(json.dumps(res))
    sys.exit(0 if res["ok"] else 1)


if __name__ == "__main__":
    main()
