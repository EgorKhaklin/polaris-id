# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The OpenID Foundation's conformance suite as the verifier: its HAIP plan for a wallet, over direct_post.jwt.

usage: driver.py suite W1|W2 [MODULE ...]

W1 is an EU PID as dc+sd-jwt and W2 a mobile driving license as mso_mdoc. The suite is its own published
image, unchanged and pinned by digest, with its database beside it. Both are on the network that has no
way out, and the suite is behind the front like any other verifier.

MODULES says for every module of the plan what the holder is shown or why the engine refuses, what the
front sees and what the suite's result is. The plan the suite makes has to have exactly these modules. The
holder says yes only to a view with the claims a module asks for, each with its value, and nothing beside
them. Where no answer may leave, the front's record shows that none did, and the suite, which waits for a
picture of the refusal, gets one of what the engine printed. A person has to look at those: REVIEW.

Before the plan, its first module is run with two changed copies of the engine (copies.py). The suite has to
pass lv-copy and to fail lv-nonce in the check that reads the nonce, or its other results say nothing and the
run ends. Every row also names the suite's own checks that are not content: none.

The rows that show the run itself can be trusted come first, unless modules are named (rows.py).

The suite asks for the document signer's revocation list. The driver answers that, under the issuer's name.

W3 and W4 are the same two credentials asked for by a page: suite_page.py.

RESULTS names a directory outside the tree for the suite's own result files. They hold the requests, the
answers and the keys made for the run, so they stay private.
"""

import base64
import datetime
import hashlib
import json
import os
import pathlib
import time
import urllib.parse

import rows
import test_round_trip as round_trip
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from driver import ENGINE, LIMITS, NETWORK, PYTHON, Rig, agreed, docker

ISSUER_HOST = "issuer.example"
PLAN, PREFIX = "oid4vp-1final-wallet-haip-test-plan", "oid4vp-1final-wallet-"
b64 = round_trip.b64

# ----------------------------------------------------------------------- what the holder has

PID = {"given_name": "Erika", "family_name": "Mustermann", "birthdate": "1984-08-12",
       "place_of_birth": {"locality": "Berlin", "region": "Berlin Region", "country": "DE"}, "nationalities": ["DE", "FR"],
       "issuing_authority": "Test Authority", "issuing_country": "DE", "picture": "data:image/png;base64,iVBORw0KGgo="}
DATES = {"birth_date": "1984-08-12", "issue_date": "2026-01-02", "expiry_date": "2031-01-02"}
MDL = {"family_name": "Mustermann", "given_name": "Erika", **{name: round_trip.cbor.Tagged(1004, day) for name, day in DATES.items()},
       "issuing_country": "DE", "issuing_authority": "Test Authority", "document_number": "T-000-000", "portrait": bytes(range(16)),
       "driving_privileges": [{"vehicle_category_code": "B"}], "un_distinguishing_sign": "D"}
AGE = {"age_over_18": True, "age_birth_year": 1984}


def issue_pid(holder):
    """The PID with every member and element behind a disclosure of its own."""
    disclosures = []

    def disclose(*parts):
        disclosures.append(b64(json.dumps([b64(os.urandom(16)), *parts]).encode()))
        return b64(hashlib.sha256(disclosures[-1].encode()).digest())

    def hide(value):
        if isinstance(value, dict):
            return {"_sd": sorted(disclose(name, hide(member)) for name, member in value.items())}
        return [{"...": disclose(hide(one))} for one in value] if isinstance(value, list) else value
    now = int(round_trip.NOW.timestamp())
    header = {"alg": "ES256", "typ": "dc+sd-jwt", "x5c": [base64.b64encode(round_trip.der(round_trip.PID_SIGNER)).decode()]}
    payload = {"iss": round_trip.ISSUER, "vct": round_trip.PID, "iat": now, "exp": now + 20 * 86400, "cnf": {"jwk": holder},
               "_sd_alg": "sha-256", **hide(PID)}
    signed = b64(json.dumps(header).encode()) + "." + b64(json.dumps(payload).encode())
    return "~".join([signed + "." + b64(round_trip.es256(round_trip.ISSUER_KEY, signed.encode())), *disclosures, ""])


def issue_mdl(holder):
    return round_trip.issue_mdoc(holder, elements=MDL | AGE)


# The issuer's authority with the contact ISO/IEC 18013-5 asks of it. Its key and name are those of the one that signed.
ANCHOR = round_trip.certificate("Issuer CA", round_trip.ISSUER_CA, "Issuer CA", round_trip.ISSUER_CA, (
    x509.IssuerAlternativeName([x509.UniformResourceIdentifier(round_trip.ISSUER)]), False))


def revocation_list():
    """The authority's list, with nothing on it."""
    return (x509.CertificateRevocationListBuilder().issuer_name(ANCHOR.subject)
            .last_update(round_trip.NOW).next_update(round_trip.NOW + datetime.timedelta(days=30))
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(round_trip.ISSUER_CA.public_key()), critical=False)
            .add_extension(x509.CRLNumber(1), critical=False)
            .sign(round_trip.ISSUER_CA, hashes.SHA256()).public_bytes(serialization.Encoding.DER))


# ----------------------------------------------------------------------- the modules

FETCH, SENT = ["connection", "GET /request"], ["connection", "POST /response"]
LIST, BACK = ["connection", "GET /crl"], ["connection", "GET /callback", "connection", "POST /fragment"]


def pid(*names):
    return {(name,): [PID[name]] for name in names}


def mdl(*names):
    in_json = MDL | AGE | DATES | {"portrait": b64(MDL["portrait"])}
    return {(round_trip.MDL_NS, name): [in_json[name]] for name in names}


def own(w2, claims):
    """The modules one format alone has, and what the holder is shown."""
    return [("age-over-18", claims("age_over_18"))] if w2 else [
        ("pid-claims-path-array-index", {("nationalities", 0): ["DE"]}),
        ("pid-claims-path-array-all-elements", {("nationalities", None): ["DE", "FR"]}),
        ("pid-claims-path-object-member", {("place_of_birth", "locality"): ["Berlin"]})]


def modules(w2, claims):
    """The rows of one format: the module, the view or the refusal, what the front sees, the suite's result and
    those of its checks that are not content."""
    listed = LIST if w2 else []
    back = listed + (BACK if w2 else [])

    def yes(name, shown, asks=FETCH, back=back):
        return name, shown, asks + SENT + back, "PASSED", []

    def told(name, code):
        return "negative-test-" + name, code, FETCH + SENT, "PASSED", []

    def silent(name, code, asks=FETCH):
        return "negative-test-" + name, code, asks, "REVIEW", []
    names = claims("family_name", "given_name")
    return [
        yes("happy-flow", names),
        yes("alternate-happy-flow", names, back=listed + BACK),
        yes("request-uri-method-post", names, ["connection", "POST /request"]),
        yes("ignores-unusable-encryption-key", names),
        yes("optional-credential-set", names),
        yes("fewer-claims-than-available", claims("family_name" if w2 else "given_name")),
        yes("no-claims-in-dcql-query", {}),
        yes("all-mandatory-claims", claims(*(MDL if w2 else PID))),
        *(yes(*row) for row in own(w2, claims)),
        told("redirect-uri-with-direct-post", "ru_redirect_uri"),
        told("unknown-transaction-data-type", "td_present"),
        told("missing-nonce", "ns_nonce"),
        told("required-non-matching-credential", "dq_not_met"),
        told("claim-not-in-credential", "dq_not_met"),
        silent("invalid-client-id-prefix", "url_prefix", []),
        silent("invalid-request-object-signature", "ro_signature"),
        silent("invalid-request-object-typ", "ro_typ"),
        silent("missing-request-object-typ", "ro_typ"),
        silent("mismatched-client-id", "ci_mismatch"),
    ]


FORMATS = {
    "W1": ({"credential_format": "sd_jwt_vc", "credential_type": "eudi_pid"}, "dc+sd-jwt", round_trip.PID, issue_pid, modules(False, pid)),
    "W2": ({"credential_format": "iso_mdl", "credential_type": "mdl"}, "mso_mdoc", round_trip.MDL, issue_mdl, modules(True, mdl)),
}
# What the suite says of an answer to another nonce. For an mdoc it stops at the holder's signature, which covers the nonce:
# it asks for no revocation list then and gives no way back.
OTHER_NONCE = {"W1": (FETCH + SENT, "FAILED", ["failure CheckNonceInBindingJwt"]),
               "W2": (FETCH + SENT, "FAILED", ["failure ParseCredentialAsMdoc"])}


# ----------------------------------------------------------------------- the suite

class Suite:
    # release-v5.3.6, and what it says of itself.
    IMAGE = "registry.gitlab.com/openid/conformance-suite@sha256:d138e9c6001468a676446ae817573203f824788b85cda968b7a998428f887510"
    RELEASE = ("5.3.6", "20a8e95")
    PORT, UP, SECONDS = 8080, "/api/server", 180
    ANSWERS = (ISSUER_HOST,)
    # It takes no request that did not come in over HTTPS. The front says so for the engine's; these are the driver's own.
    HEADERS = {"Accept": "*/*", "X-Forwarded-Proto": "https", "X-Forwarded-Host": "verifier.example", "X-Forwarded-Port": "443"}
    BESIDE = ("mongodb", "mongo:6.0.13@sha256:b415b12f638e2685d06c58ab7fb5943577c50fadec6d9340ef67d21aeac72070",
              ["--user", "mongodb", "--tmpfs", "/data/db:mode=1777", "--tmpfs", "/data/configdb:mode=1777"])

    @staticmethod
    def options(_):
        """The developer's profile, which asks for no login. The two sign-in services it names are the suite's own
        placeholders, and nothing could reach them from here."""
        settings = {"BASE_URL": "https://verifier.example", "BASE_MTLS_URL": "https://verifier.example", "MONGODB_HOST": Suite.BESIDE[0],
                    "SPRING_PROFILES_ACTIVE": "dev", "OIDC_GOOGLE_CLIENTID": "google-client", "OIDC_GOOGLE_SECRET": "google-secret",
                    "OIDC_GITLAB_CLIENTID": "gitlab-client", "OIDC_GITLAB_SECRET": "gitlab-secret"}
        return [part for pair in settings.items() for part in ("-e", "%s=%s" % pair)]

    @staticmethod
    def place(path):
        """A module's addresses are /test/ID/PART and what follows."""
        part = (path.split("/") + [""] * 4)[3] if path.startswith("/test/") else ""
        return {"requesturi": "/request", "responseuri": "/response", "callback": "/callback", "implicit": "/fragment", "browser_api": "/page"}.get(
            part, path if path == "/crl" else "/elsewhere")


def signer(kid, key, leaf):
    """One signing key of the verifier's with its certificate, as the suite takes it."""
    numbers = key.private_numbers()
    point = {name: b64(number.to_bytes(32, "big")) for name, number in (
        ("x", numbers.public_numbers.x), ("y", numbers.public_numbers.y), ("d", numbers.private_value))}
    x5c = [base64.b64encode(round_trip.der(leaf)).decode()]
    return {"jwks": {"keys": [{"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid, "x5c": x5c, **point}]}}


def configuration():
    """What a tester would fill in: the verifier's signing key and certificate, and the authorities the suite is to trust."""
    return {
        "description": "a live run of the wallet engine",
        "server": {"authorization_endpoint": "haip-vp://authorize"},
        "client": signer("live", round_trip.REQUEST_KEY, round_trip.REQUEST_LEAF),
        # No credential here has a status, so nothing is ever checked against the second.
        "credential": {"trust_anchor_pem": round_trip.pem(ANCHOR).decode(), "status_list_trust_anchor_pem": round_trip.pem(ANCHOR).decode()}}


def answer(_, path, __):
    """What the driver answers under the issuer's name."""
    if path == "/crl":
        return 200, [["Content-Type", "application/pkix-crl"]], revocation_list()
    return 404, [], b""


class Plan:
    """One plan in the suite, and its modules by name."""
    MODE, WAITS = "direct_post.jwt", "urls"

    def __init__(self, rig, variant):
        self.rig = rig
        made = rig.call("POST", "/api/plan?" + urllib.parse.urlencode({
            "planName": PLAN, "variant": json.dumps(variant | {"response_mode": self.MODE})}), self.configuration())
        self.id = made["id"]
        self.names = sorted(map(self.name, made["modules"]))
        self.modules = {self.name(module): module for module in made["modules"]}

    @staticmethod
    def configuration():
        return configuration()

    @staticmethod
    def name(module):
        return module["testModule"].removeprefix(PREFIX)

    def start(self, name):
        """A new test of one module, taken to where the wallet's part is there: its id, and the wallet's URL or a page's call."""
        module = self.modules[name]
        test = self.rig.call("POST", "/api/runner?" + urllib.parse.urlencode({
            "test": module["testModule"], "plan": self.id, "variant": json.dumps(module.get("variant"))}))["id"]
        self.wait(test, "WAITING")
        one, = self.rig.call("GET", "/api/runner/" + test)["browser"][self.WAITS]
        return test, one

    def wait(self, test, *states):
        """Until the test is in one of `states`, or has ended."""
        for _ in range(3):
            said = self.rig.call("GET", "/api/runner/%s/wait-state?%s" % (test, urllib.parse.urlencode({
                "states": ",".join({*states, "FINISHED", "INTERRUPTED"}), "timeoutMs": 25000})))
            if said.get("state"):
                return said["state"]
        return "no state in 75 seconds"

    def pictures(self, test, png):
        """`png` in every place where the suite waits for a picture, once there is one. Says how many there were."""
        for _ in range(10):
            if places := [entry["upload"] for entry in self.rig.call("GET", "/api/log/" + test) if entry.get("upload")]:
                break
            time.sleep(1)
        for place in places:
            self.rig.http("POST", "/api/log/%s/images/%s" % (test, place), b"data:image/png;base64," + png, "text/plain")
        return len(places)

    def result(self, test):
        """The suite's result, and the names of its own checks that were not content."""
        state = self.wait(test, "FINISHED")
        if state not in ("FINISHED", "INTERRUPTED"):
            return state, []
        log = self.rig.call("GET", "/api/log/" + test)
        unhappy = {"%s %s" % (entry["result"].lower(), entry["src"]) for entry in log if entry.get("result") in ("FAILURE", "WARNING")}
        return self.rig.call("GET", "/api/info/" + test)["result"], sorted(unhappy)

    def keep(self, file):
        """The suite's own export of the plan, as it is handed to a person."""
        status, body = self.rig.http("GET", "/api/plan/exporthtml/" + self.id)
        if status != 200 or not body.startswith(b"PK"):
            raise SystemExit("the suite did not export the plan: %d" % status)
        file.touch(0o600)
        file.write_bytes(body)


PICTURE = """
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.*;
import java.util.Base64;
import javax.imageio.ImageIO;

public class Picture {
    public static void main(String[] none) throws IOException {
        var lines = new String(System.in.readAllBytes(), "UTF-8").split("\\n");
        var image = new BufferedImage(900, 40 + 24 * lines.length, BufferedImage.TYPE_INT_RGB);
        var paper = image.createGraphics();
        paper.setPaint(Color.WHITE);
        paper.fillRect(0, 0, image.getWidth(), image.getHeight());
        paper.setPaint(Color.BLACK);
        paper.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 16));
        for (int i = 0; i < lines.length; i++) paper.drawString(lines[i], 20, 36 + 24 * i);
        var png = new ByteArrayOutputStream();
        ImageIO.write(image, "png", png);
        System.out.print(Base64.getEncoder().encodeToString(png.toByteArray()));
    }
}
"""


DRAWN = "Drawn from what the engine printed. This is not a picture of an app.\n\n"


def picture(rig, refused):
    """What the engine printed for a refusal, drawn as text by the JDK it runs on: a PNG in base64. It says so on its face."""
    (pathlib.Path(rig.material) / "Picture.java").write_text(PICTURE)
    said = docker("run", "--rm", "-i", "--network", "none", *LIMITS, "-v", "%s:/a:ro" % rig.material, os.environ["ENGINE_IMAGE"],
                  "java", "-Djava.awt.headless=true", "-Duser.home=/tmp", "/a/Picture.java", input=DRAWN + json.dumps(refused, indent=2))
    return said.stdout.encode()


# The page behind the way back does one thing in a browser: it posts the address's fragment to a URL that it names.
FOLLOW = r"""
import json, re, ssl, sys, urllib.request as r
context = ssl.create_default_context(cafile="/a/root.pem")
address, _, fragment = sys.stdin.read().partition("#")
page = r.urlopen(address, timeout=20, context=context).read().decode()
submit, = re.findall(r"xhr\.open\('POST', (\"[^\"]*\"), true\)", page)
r.urlopen(r.Request(json.loads(submit), ("#" + fragment).encode(), {"Content-Type": "text/plain"}), timeout=20, context=context)
"""


def follow(rig, uri):
    """The holder's browser on the way back, from the engine's place on the network, after the engine has ended."""
    docker("run", "--rm", "-i", "--name", ENGINE, *rig.place(NETWORK), *LIMITS, "-v", "%s:/a:ro" % rig.material,
           PYTHON, "python", "-c", FOLLOW, input=uri)


def asked(view):
    """The claims a view shows as asked for, with their values; None if it shows anything beside them."""
    credential, = view["credentials"]
    if credential["bundled"] or credential["always"] or credential["others"]:
        return None
    return {tuple(claim["path"]): claim["values"] for claim in credential["asked"]}


def bring_in(op, event, form, kind, issue):
    """The one credential the holder has, and the unlocked wallet."""
    op("provision-begin", format=form, type=kind)
    made = event()
    op("provision-finish", ref=made["ref"], credential=issue(made["public_jwk"]))
    event()
    op("unlock")


def present(rig, plan, name, tag, expected, front, copy=None):
    """One module offered to one engine that holds one credential: what the engine did, what the front saw, the suite's
    result, its checks that were not content, and how long the way back took. The suite waits 30 seconds for that."""
    _, form, kind, issue, _ = FORMATS[tag]
    test, url = plan.start(name)
    rig.heard()
    way_back, took = None, ""
    with rig.engine(copy=copy) as (op, event):
        bring_in(op, event, form, kind, issue)
        op("open", url=url)
        came = event() or {"event": "ended"}
        if came["event"] != "view":
            did = came.get("code", came["event"])
            op("dismiss")
        elif (claims := asked(came["view"])) is not None and agreed(came["view"], claims, expected):
            did, granted = "answered", time.monotonic()
            op("grant", digest=came["digest"])
            if BACK[1] in front:
                after = event() or {}
                way_back, did = after.get("uri"), did if after.get("event") == "redirect" else "answered, and no way back"
        else:
            did = "view, no yes"
    if way_back:
        follow(rig, way_back)
        took = "way back followed within %.0f s of the yes" % (time.monotonic() - granted)
    if came["event"] != "view" and "POST /response" not in front:
        plan.pictures(test, picture(rig, came))
    result, unhappy = plan.result(test)
    return did, rig.heard(), result, unhappy, took


def judge(name, listed, got):
    """Whether a module came out as listed. A test that failed can have more to say than the check that is listed."""
    expected, front, result, checks = listed
    did = expected if isinstance(expected, str) else "answered"
    as_listed = got[:3] == (did, front, result) and (got[3] == checks or result == "FAILED" and set(checks) <= set(got[3]))
    print("%s  %-46s engine: %s | front: %s | suite: %s%s" % (
        "ok " if as_listed else "NOT", name, got[0], ", ".join(got[1]) or "nothing", got[2], "".join("; " + one for one in [*got[3], got[4]] if one)), flush=True)
    if not as_listed:
        print("       listed: %s | %s | %s" % (did, ", ".join(front) or "nothing", "; ".join([result, *checks])), flush=True)
    return as_listed


def choose(table, names):
    """The rows a run is to have, and the directory for the suite's result files."""
    chosen = [row for row in table if not names or row[0] in names]
    if unknown := set(names) - {row[0] for row in chosen}:
        raise SystemExit("no such module: %s" % ", ".join(sorted(unknown)))
    results = pathlib.Path(os.environ["RESULTS"])
    if not results.is_dir() or results.resolve().is_relative_to(pathlib.Path(__file__).resolve().parents[4]):
        raise SystemExit("RESULTS is not a directory outside the tree")
    return chosen, results


def planned(rig, kind, variant, table):
    """The plan the suite makes, once the suite is the release named here and the plan has the modules of `table`."""
    rig.answer = answer
    about = rig.call("GET", Suite.UP)
    print("engine built: sha256 %s\nsuite: %s, version %s, revision %s" % (rig.built, Suite.IMAGE, about["version"], about["revision"]))
    if (about["version"], about["revision"]) != Suite.RELEASE:
        raise SystemExit("that is not release %s, revision %s" % Suite.RELEASE)
    plan = kind(rig, variant)
    if plan.names != sorted(row[0] for row in table):
        raise SystemExit("the plan has other modules: %s" % ", ".join(plan.names))
    print("the plan has the %d modules listed, each once" % len(plan.names))
    return plan


def run(args):
    tag, *names = args or [""]
    if tag not in FORMATS:
        raise SystemExit("name a format: W1, W2, W3 or W4")
    variant, *_, table = FORMATS[tag]
    chosen, results = choose(table, names)
    if not names and rows.run(rows.RIG):
        return 1
    with Rig(Suite) as rig:
        plan = planned(rig, Plan, variant, table)
        control = Plan(rig, variant)
        name, expected, *passed = table[0]
        try:
            for copy, listed in (("lv-copy", passed), ("lv-nonce", OTHER_NONCE[tag])):
                if not judge("%s, %s" % (name, copy), (expected, *listed), present(rig, control, name, tag, expected, listed[0], copy)):
                    print("stopped: the suite does not tell the two copies apart as listed")
                    return 1
        finally:
            control.keep(results / ("%s-control-%s.zip" % (tag, control.id)))
        try:
            listed = [judge(row[0], row[1:], present(rig, plan, row[0], tag, *row[1:3])) for row in chosen]
        finally:
            plan.keep(results / ("%s-%s.zip" % (tag, plan.id)))
    print("%d of %d modules as listed%s" % (sum(listed), len(listed), "" if len(listed) == len(table) else "; the plan has %d" % len(table)))
    return 0 if all(listed) else 1
