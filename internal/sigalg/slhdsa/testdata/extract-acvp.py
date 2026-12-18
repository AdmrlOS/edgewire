#!/usr/bin/env python3
"""Extract the SLH-DSA-SHA2-192s sigVer cases (pure external and internal
interfaces; the pre-hash group is not used) from NIST ACVP-Server into
acvp-sigver-sha2-192s.json. Private keys and signing randomness are dropped.

Usage: python3 extract-acvp.py internalProjection.json > acvp-sigver-sha2-192s.json
"""
import hashlib
import json
import sys

COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
URL = ("https://raw.githubusercontent.com/usnistgov/ACVP-Server/" + COMMIT +
       "/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json")

raw = open(sys.argv[1], "rb").read()
doc = json.loads(raw)
cases = []
groups = []
for g in doc["testGroups"]:
    if g["parameterSet"] != "SLH-DSA-SHA2-192s" or g.get("preHash") == "preHash":
        continue
    groups.append(g["tgId"])
    for t in g["tests"]:
        cases.append({
            "tcId": t["tcId"],
            "interface": g["signatureInterface"],
            "pk": t["pk"].lower(),
            "message": t["message"].lower(),
            "context": t.get("context", "").lower(),
            "signature": t["signature"].lower(),
            "testPassed": t["testPassed"],
            "reason": t["reason"],
        })
out = {
    "source": URL,
    "source_sha256": hashlib.sha256(raw).hexdigest(),
    "vsId": doc["vsId"],
    "testGroups": groups,
    "note": "SLH-DSA-SHA2-192s sigVer, pure external (with context) and internal interfaces; sk and additionalRandomness dropped",
    "cases": cases,
}
json.dump(out, sys.stdout, indent=1)
sys.stdout.write("\n")
