# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/federation/two-authorities/console.py: what one authority's administrator does in the console.

two-authorities.sh runs it once per step. Each action is one request to a route the operator console
or the published API has, sent over TLS that is checked against that stack's own local certificate
authority. Nothing here touches a database. Stdlib only.

    python3 console.py DIR PORT login
    python3 console.py DIR PORT name NAME                        name this authority (#1)
    python3 console.py DIR PORT issue                            print the new credential's number
    python3 console.py DIR PORT add-peer NAME                    print the number this side gives it
    python3 console.py DIR PORT attest PEER CONTEXT UNTIL        sign: we trust PEER in CONTEXT
    python3 console.py DIR PORT revoke CREDENTIAL COSIGNER
    python3 console.py DIR PORT save PATH FILE                   save one signed JSON document

DIR holds the administrator's password, the session and the stack's certificate root.
"""
import html
import http.cookiejar
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

OWN = "1"          # the authority each stack issues as


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


class Console:
    def __init__(self, folder, port):
        self.folder, self.base = folder, "https://localhost:%s" % port
        self.jar = http.cookiejar.LWPCookieJar(os.path.join(folder, "session.cookies"))
        if os.path.exists(self.jar.filename):
            self.jar.load(ignore_discard=True)
        tls = ssl.create_default_context(cafile=os.path.join(folder, "caddy-root.crt"))
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls),
                                                  urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect)

    def call(self, path, want, form=None, body=None, token=None):
        """One request; exits with the page's own message unless it answers a status in `want`."""
        data, headers = None, {}
        if form is not None:
            data = urllib.parse.urlencode(dict(form, csrf_token=token), doseq=True).encode()
        if body is not None:
            data, headers = json.dumps(body).encode(), {"Content-Type": "application/json", "X-CSRFToken": token}
        if data is not None:
            headers.update({"Origin": self.base, "Referer": self.base + path})
        try:
            with self.opener.open(urllib.request.Request(self.base + path, data=data, headers=headers),
                                  timeout=60) as r:
                status, head, text = r.status, r.headers, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            status, head, text = e.code, e.headers, e.read().decode("utf-8", "replace")
        if status not in want:
            said = re.findall(r'class="flash[^>]*>(.*?)</div>', text, re.S) or [text]
            sys.exit("%s answered %s: %s" % (path, status, re.sub(r"<[^>]+>|\s+", " ", said[0]).strip()[:400]))
        return head, text

    def token(self, path):
        """The form token of the page at `path`, as a browser would send it back."""
        page = self.call(path, (200,))[1]
        m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page)
        if not m:
            sys.exit("%s has no form token; is the administrator logged in?" % path)
        return html.unescape(m.group(1))

    def submit(self, path, form):
        """Fill in and send the form at `path`; a console form answers a redirect when it worked."""
        return self.call(path, (302, 303), form=form, token=self.token(path))[0].get("Location") or ""

    # --- the actions ---------------------------------------------------------------------------

    def login(self):
        with open(os.path.join(self.folder, "admin-password")) as fh:
            password = fh.read().strip()
        # The login form is the one form with no token: there is no session yet for one to belong to.
        self.call("/login", (302, 303), form={"username": "administrator", "password": password}, token="")
        with os.fdopen(os.open(self.jar.filename, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w"):
            pass
        self.jar.save(ignore_discard=True)

    def name(self, name):
        self.submit("/agencies/%s/edit" % OWN, {
            "name": name, "agency_type": "FEDERAL", "jurisdiction": "US", "authorization_level": "5",
            "justification": "named by the person running this demonstration"})

    def issue(self):
        serial = "TKN-TEST-%d" % time.time_ns()
        where = self.submit("/uc1/issue", {
            "legal_name": "Test Person", "date_of_birth": "1990-01-01", "jurisdiction": "US",
            "issuing_agency_id": OWN, "biometric_binding_type": "NONE", "liveness_check_type": "",
            "witness_agency_id": "", "token_value": serial, "physical_serial": "SN-" + serial,
            "hardware_model": "", "contexts": ["1"]})
        print(re.search(r"/tokens/(\d+)", where).group(1))

    def add_peer(self, name):
        self.submit("/agencies/new", {
            "name": name, "agency_type": "PRIVATE", "jurisdiction": "US", "authorization_level": "1",
            "justification": "a peer authority whose key was confirmed by fingerprint"})
        said = self.call("/agencies", (200,))[1]
        print(re.search(r"Agency #(\d+) is created", said).group(1))

    def attest(self, peer, context, until):
        said = json.loads(self.call("/api/federation/attest", (200,), token=self.token("/agencies/new"), body={
            "attesting_agency_id": int(OWN), "attested_agency_id": int(peer),
            "context_id": int(context), "valid_until": until})[1])
        if said.get("attestation_signed") is not True:
            sys.exit("the statement was recorded without a signature: %s" % said)
        print("statement #%s, signed" % said["attestation_id"])

    def revoke(self, credential, cosigner):
        self.submit("/uc8/revoke?token_id=%s" % credential, {
            "token_id": credential, "actor_agency_id": OWN, "reason_code": "ADMINISTRATIVE",
            "published_location": "%s/api/v1/revocation-feed/%s" % (self.base, OWN),
            "cosigner_agency_id": cosigner})

    def save(self, path, target):
        document = json.loads(self.call(path, (200,))[1])
        with open(target, "w") as fh:
            json.dump(document, fh, indent=2)


if __name__ == "__main__":
    actions = {"login": 0, "name": 1, "issue": 0, "add-peer": 1, "attest": 3, "revoke": 2, "save": 2}
    if len(sys.argv) < 4 or actions.get(sys.argv[3]) != len(sys.argv) - 4:
        sys.exit(__doc__)
    getattr(Console(sys.argv[1], sys.argv[2]), sys.argv[3].replace("-", "_"))(*sys.argv[4:])
