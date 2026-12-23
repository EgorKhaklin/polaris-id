# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Two verifiers written by others, each as its own published image, unchanged and pinned by digest.

A class is one request of that verifier: `parameters` for the launch URL, and `said()`, what the
verifier's own interface reports about it. Its container has no name the engine can look up and no
address it can reach: the engine speaks to the front, and the front to the verifier.

Both get a signing key made for the run, under the authority the engine is told to trust. What each
is asked to check of the issuer is written where it is set.
"""

import json
import re
import secrets
import time
import urllib.parse

import test_round_trip as round_trip
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12

DONE = "https://verifier.example/done"
CLIENT = round_trip.b64(round_trip.REQUEST_LEAF.fingerprint(hashes.SHA256()))


def query(w):
    """The claims polaris-oid4vp asks for in the same rows, so the holder's view has to be the same."""
    meta = {"vct_values": [w["type"]]} if w["format"] == "dc+sd-jwt" else {"doctype_value": w["type"]}
    paths = [[path] if isinstance(path, str) else path for path in w["verifier"]["claims"]]
    return {"credentials": [{"id": "one", "format": w["format"], "meta": meta, "claims": [{"path": path} for path in paths]}]}


def anchor(w):
    """The issuer's authority the verifier is told of."""
    told = w["verifier"]
    return told["issuer_trust_anchors"][0] if "issuer_trust_anchors" in told else told["iaca_roots"][0].certificate


def failed(node, name=""):
    """The name of every check a result reports as not passed."""
    if isinstance(node, dict):
        if node.get("success") is False:
            policy = node.get("policy")
            yield policy.get("policy", policy.get("id", name)) if isinstance(policy, dict) else policy or name
        else:
            for key, value in node.items():
                yield from failed(value, key)
    elif isinstance(node, list):
        for value in node:
            yield from failed(value, name)


def words(text):
    """A reason without its long words, and without any word that has four digits in a row."""
    return re.sub(r"[\w+/=-]{25,}|[\w+/=-]*\d{4,}[\w+/=-]*", "...", text)


class WaltId:
    IMAGE = "waltid/verifier-api2@sha256:6ebd6a0beebf019ea2e386090c409890054fe6ae4c2508e575c455a58bf52eae"
    PORT, UP, SECONDS = 7004, "/verification-session/none/info", 120
    AFTER_NO = "nothing yet"  # This version takes a wallet's error in plain form fields. The engine seals its own, as an answer.

    @staticmethod
    def options(_):
        return []

    @staticmethod
    def place(path):
        return {"request": "/request", "response": "/response"}.get(path.rsplit("/", 1)[-1], "/elsewhere")

    def __init__(self, w, rig):
        numbers = round_trip.REQUEST_KEY.private_numbers()
        point = {name: round_trip.b64(number.to_bytes(32, "big")) for name, number in (
            ("x", numbers.public_numbers.x), ("y", numbers.public_numbers.y), ("d", numbers.private_value))}
        self.rig = rig
        made = rig.call("POST", "/verification-session/create", {
            "flow_type": "cross_device",
            "core_flow": {
                "dcql_query": query(w), "signed_request": True, "encrypted_response": True, "clientId": "x509_hash:" + CLIENT,
                "key": {"type": "jwk", "jwk": {"kty": "EC", "crv": "P-256", **point}},
                "x5c": [round_trip.base64.b64encode(round_trip.der(round_trip.REQUEST_LEAF)).decode()],
                # The holder's side is checked without being asked for. The issuer's signature and authority are not.
                "policies": {"vc_policies": ["signature", {"policy": "x509-trust", "trustRoots": [round_trip.pem(anchor(w)).decode()]}]}},
            "url_config": {"url_prefix": "https://verifier.example/verification-session"},
            "redirects": {"success_redirect_uri": DONE}})
        self.id = made["sessionId"]
        self.parameters = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(made["bootstrapAuthorizationRequestUrl"]).query))

    def said(self):
        session = self.rig.call("GET", "/verification-session/%s/info" % self.id)
        if session["status"] == "SUCCESSFUL":
            return "accepted"
        if session["status"] != "FAILED":
            return "nothing yet"
        failure = session.get("failure") or {}
        if failure.get("error"):
            return "told of %s" % failure["error"]
        results = [session.get("presentation_validation_results"), session.get("policy_results")]
        return "refused for %s" % (", ".join(sorted(set(failed(results)))) or words(failure.get("reason", "a reason it does not give")))


class Eudi:
    IMAGE = "ghcr.io/eu-digital-identity-wallet/eudi-srv-verifier-endpoint@sha256:61e26e3cbbef087d6f556e75c2cd9e6e9f194b1b61ff0e08f2f12a3f56da11d0"
    PORT, UP, SECONDS = 8080, "/actuator/health", 300
    AFTER_NO = "told of access_denied"

    @staticmethod
    def options(directory):
        """It does not start without a keystore and a registration certificate. The second is a form of one, made here.

        It is told of no service that judges issuers, and then it takes every issuer, unless the request names one.
        """
        secret = secrets.token_hex(16)
        (directory / "access.p12").write_bytes(pkcs12.serialize_key_and_certificates(
            b"access_certificate", round_trip.REQUEST_KEY, round_trip.REQUEST_LEAF, None, serialization.BestAvailableEncryption(secret.encode())))
        chain = [round_trip.base64.b64encode(round_trip.der(round_trip.REQUEST_LEAF)).decode()]
        signed = ".".join(round_trip.b64(json.dumps(part).encode()) for part in (
            {"alg": "ES256", "typ": "rc-wrp+jwt", "x5c": chain}, {"sub": "verifier.example", "name": "a live run", "iat": int(time.time())}))
        registration = signed + "." + round_trip.b64(round_trip.es256(round_trip.REQUEST_KEY, signed.encode()))
        certificate = "VERIFIER_ACCESS_CERTIFICATE_"
        settings = {
            "VERIFIER_PUBLICURL": "https://verifier.example", "VERIFIER_CLIENTIDPREFIX": "x509_hash", "VERIFIER_ORIGINALCLIENTID": CLIENT,
            certificate + "SIGNING_ALGORITHM": "ES256", certificate + "KEYSTORE": "file:///v/access.p12", certificate + "KEYSTORE_TYPE": "pkcs12",
            certificate + "KEYSTORE_PASSWORD": secret, certificate + "ALIAS": "access_certificate", certificate + "PASSWORD": secret,
            "VERIFIER_INTENDEDUSES_0_ID": "1", "VERIFIER_INTENDEDUSES_0_DESCRIPTION": "a live run",
            "VERIFIER_INTENDEDUSES_0_REGISTRATIONCERTIFICATE": registration,
            "VERIFIER_ATTESTATIONCLASSIFICATIONS": json.dumps({
                "pid": {"vcts": [round_trip.PID], "docTypes": []}, "qeaa": {"vcts": [], "docTypes": []}, "pubeaa": {"vcts": [], "docTypes": []},
                "eaa": [{"useCase": "mDL", "vcts": [], "docTypes": [round_trip.MDL]}]}),
        }
        return ["--platform", "linux/amd64", "-v", "%s:/v:ro" % directory, *(part for pair in settings.items() for part in ("-e", "%s=%s" % pair))]

    @staticmethod
    def place(path):
        return {"request.jwt": "/request", "direct_post": "/response"}.get((path.split("/") + [""] * 3)[2], "/elsewhere")

    def __init__(self, w, rig):
        self.rig = rig
        made = rig.call("POST", "/ui/presentations", {
            "dcql_query": query(w), "nonce": secrets.token_urlsafe(24), "response_mode": "direct_post.jwt", "jar_mode": "by_reference",
            "request_uri_method": "post", "profile": "haip", "intended_use_id": "1",
            "issuer_chain": round_trip.pem(anchor(w)).decode(),
            "wallet_response_redirect_uri_template": DONE + "?response_code={RESPONSE_CODE}"})
        self.id = made["transaction_id"]
        self.parameters = {name: made[name] for name in ("client_id", "request_uri", "request_uri_method")}

    def said(self):
        """A refused answer leaves the transaction as it was, so the refusal is read in its events."""
        answer = self.rig.call("GET", "/ui/presentations/" + self.id, refused=400)
        if answer.get("vp_token"):
            return "accepted"
        if answer.get("error") != "PresentationNotSubmitted":
            return "told of %s" % answer.get("error")
        events = self.rig.call("GET", "/ui/presentations/%s/events" % self.id)["events"]
        causes = [event["cause"] for event in events if event["event"] == "Wallet failed to post response"]
        return "refused for %s" % words(causes[-1]) if causes else "nothing yet"


OUTSIDE = {"walt.id": WaltId, "eudi": Eudi}
