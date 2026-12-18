# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The verifier side of the zero-knowledge contract test: the product's existing verification,
called as a client.

The product has no one route that takes a proof and writes a VerificationEvent. This adapter
composes two existing paths: POST /api/zk/verify (which checks the proof against its epoch and
consumes the nonce, writing only ZkVerificationNonce), then, only on `verified: true`, the
verification form POST /verifications/new at the ZERO_KNOWLEDGE level. It reads the proof from
the bytes the engine's builder made and nothing else, and it records every request it hands the
product in `sent`, so the harness can scan what crossed.
"""

import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "..",
                                "packages", "polaris-oid4vp"))
from polaris_oid4vp import cbor  # noqa: E402

FORMAT_ID = "zk-membership/1"


class Adapter:
    """A logged-in client of the product, acting for one verifying agency."""

    def __init__(self, client, agency_id):
        self.client = client
        self.agency_id = agency_id
        self.sent = []  # (method, path, body) for every request handed to the product
        page = client.get("/verifications/new").get_data(as_text=True)
        match = re.search(r'name="csrf_token" value="([^"]+)"', page)
        if not match:
            raise RuntimeError("the verification form carries no CSRF token")
        self.csrf = match.group(1)

    @staticmethod
    def bundle_from(built):
        """The proof bundle inside the builder's bytes: CBOR {format, bundle}, bundle as JSON bytes."""
        document = cbor.decode(built)
        if not isinstance(document, dict) or document.get("format") != FORMAT_ID:
            raise ValueError("not a %s presentation" % FORMAT_ID)
        return json.loads(document["bundle"])

    def verify_and_record(self, built, epoch_id, context_id, nonce):
        """Verify the presentation against what this verifier expects (epoch, context, nonce) and,
        on `verified: true` only, record it at the ZERO_KNOWLEDGE level. Returns (HTTP status,
        the verify answer as JSON, the record's HTTP status or None)."""
        body = {"epoch_id": epoch_id, "context_id": context_id, "nonce": nonce,
                "proof_bundle": self.bundle_from(built)}
        self.sent.append(("POST", "/api/zk/verify", body))
        answer = self.client.post("/api/zk/verify", json=body, headers={"X-CSRFToken": self.csrf})
        verdict = answer.get_json()
        recorded = None
        if answer.status_code == 200 and verdict.get("verified") is True:
            form = {"csrf_token": self.csrf, "disclosure_level": "ZERO_KNOWLEDGE",
                    "requesting_agency_id": str(self.agency_id), "context_id": str(context_id),
                    "outcome": "SUCCESS"}
            self.sent.append(("POST", "/verifications/new", form))
            recorded = self.client.post("/verifications/new", data=form).status_code
        return answer.status_code, verdict, recorded
