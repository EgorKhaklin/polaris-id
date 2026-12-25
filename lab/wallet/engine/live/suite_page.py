# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The OpenID Foundation's conformance suite as a page that asks a wallet: its HAIP plan for a wallet, over dc_api.jwt.

usage: driver.py suite W3|W4 [GROUP/MODULE ...]

W3 is an EU PID as dc+sd-jwt and W4 a mobile driving license as mso_mdoc, each asked for by the suite's own page
through the Digital Credentials API. The suite, its release and the network are those of suite.py.

No browser has a part in this. The driver stands in for one: it reads the request the suite's page would make, gives it
to the engine with the origin that page has, and posts back what the page's script would post, the answer or an
exception; the suite asks only whether there is one. So a run shows what the suite says of the engine's answers, and
nothing about a browser, a system or an app.

The plan has three groups, by how the request comes: unsigned, signed, and signed twice. FORMATS says for every module
of a group what the holder is shown or why the engine refuses, what the front sees and what the suite's result is. The
front sees the page's one post and, for W4, the suite ask for the revocation list. The engine sends nothing over the
network here. A refusal gives the page the one word it always gets, and the suite then waits for a picture: REVIEW. The
pictures are drawn from what the engine printed, and say so.

Before the plan, its first module is run twice with the engine as it is and one thing changed in what the engine is
given: another origin, then another nonce. The engine cannot know, and answers. The suite has to fail both, or its other
results say nothing and the run ends.
"""

import json
import time

import rows
import suite
import test_round_trip as round_trip
from driver import ENGINE, LIMITS, NETWORK, PYTHON, Rig, agreed, docker
from suite import PREFIX, asked, judge

ORIGIN, OTHER_ORIGIN = "https://verifier.example", "https://other.example"
UNSIGNED, SIGNED, TWICE = "unsigned", "signed", "multisigned"
GROUPS = (UNSIGNED, SIGNED, TWICE)
PAGE = ["connection", "POST /page"]


def modules(w4, claims):
    """The rows of one format, group by group: the module, the view or the refusal, what the front sees, the suite's
    result and those of its checks that are not content."""
    names = claims("family_name", "given_name")
    shown = [
        ("happy-flow", names),
        ("alternate-happy-flow", names),
        ("ignores-unusable-encryption-key", names),
        ("optional-credential-set", names),
        ("fewer-claims-than-available", claims("family_name" if w4 else "given_name")),
        ("no-claims-in-dcql-query", {}),
        ("all-mandatory-claims", claims(*(suite.MDL if w4 else suite.PID))),
        *suite.own(w4, claims)]
    refused = [
        ("unknown-transaction-data-type", "td_present"),
        ("missing-nonce", "ns_nonce"),
        ("required-non-matching-credential", "dq_not_met"),
        ("claim-not-in-credential", "dq_not_met")]
    # What only a signed request can have wrong.
    signed = [
        ("invalid-client-id-prefix", "ci_prefix"),
        ("invalid-request-object-signature", "ro_signature"),
        ("invalid-request-object-typ", "ro_typ"),
        ("missing-request-object-typ", "ro_typ"),
        ("wrong-expected-origins", "eo_mismatch")]
    groups = {UNSIGNED: (shown, refused), SIGNED: (shown, refused + signed),
              TWICE: ([*shown, ("multisigned-one-invalid-signature", names)], refused + signed)}
    return [row for group, (yes, no) in groups.items() for row in (
        *(("%s/%s" % (group, name), view, PAGE + (suite.LIST if w4 else []), "PASSED", []) for name, view in yes),
        *(("%s/negative-test-%s" % (group, name), code, PAGE, "REVIEW", []) for name, code in no))]


FORMATS = {"W3": ("W1", modules(False, suite.pid)), "W4": ("W2", modules(True, suite.mdl))}

# What is changed in an unsigned request before the engine sees it, and the check of the suite's that has to say so. For an
# mdoc that is the holder's signature, which covers both.
CHANGES = {"another origin": lambda origin, data: (OTHER_ORIGIN, data),
           "another nonce": lambda origin, data: (origin, data | {"nonce": data["nonce"] + "x"})}
SAYS = {"W3": {"another origin": "CheckAudInBindingJwtDcApi", "another nonce": "CheckNonceInBindingJwt"},
        "W4": dict.fromkeys(CHANGES, "ParseCredentialAsMdoc")}


class PagePlan(suite.Plan):
    """The plan for a page's request. A module's name is there once in each group."""
    MODE, WAITS = "dc_api.jwt", "browserApiRequests"
    SECOND = round_trip.new_key()

    @classmethod
    def configuration(cls):
        leaf = round_trip.certificate("Second Verifier", cls.SECOND, "Request CA", round_trip.REQUEST_CA)
        return suite.configuration() | {"client2": suite.signer("second", cls.SECOND, leaf)}

    @staticmethod
    def name(module):
        method = module["variant"]["request_method"].removeprefix("request_uri_")
        return method + "/" + module["testModule"].removeprefix(PREFIX)


POST = r"""
import json, ssl, sys, urllib.request as r
said = json.load(sys.stdin)
context = ssl.create_default_context(cafile="/a/root.pem")
print(r.urlopen(r.Request(said["to"], said["body"].encode(), {"Content-Type": "text/plain;charset=UTF-8"}), timeout=20, context=context).status)
"""


def post(rig, call, said):
    """What the page's script does with the outcome of navigator.credentials.get(), from the engine's place on the network,
    after the engine has ended. The suite answers 204 to all of it."""
    done = docker("run", "--rm", "-i", "--name", ENGINE, *rig.place(NETWORK), *LIMITS, "-v", "%s:/a:ro" % rig.material,
                  PYTHON, "python", "-c", POST, input=json.dumps({"to": call["submitUrl"], "body": json.dumps(said)}))
    if done.stdout.strip() != "204":
        raise SystemExit("the suite answered %s to the page" % done.stdout.strip())


def present(rig, plan, name, tag, expected, change=None):
    """One module's request given to one engine that holds one credential: what the engine did, what the front saw, the
    suite's result and its checks that were not content."""
    _, form, kind, issue, _ = suite.FORMATS[FORMATS[tag][0]]
    test, call = plan.start(name)
    rig.heard()
    origin, request = ORIGIN, call["request"]["digital"]
    if change:
        one, = request["requests"]
        origin, data = change(origin, one["data"])
        request = {"requests": [one | {"data": data}]}
    said, did = None, "ended"
    with rig.engine() as (op, event):
        suite.bring_in(op, event, form, kind, issue)
        op("open-for-page", origin=origin, request=json.dumps(request))
        came = event() or {"event": "ended"}
        if came["event"] == "refused":
            did = came["code"]
            op("dismiss")
        elif came["event"] == "view" and came["view"]["origin"] == origin and (
                claims := asked(came["view"])) is not None and agreed(came["view"], claims, expected):
            did = "answered"
            op("grant", digest=came["digest"])
        elif came["event"] == "view":
            did = "view, no yes"
            op("deny")
        last = event() or {"event": "nothing for the page"}
        if last["event"] == "answer":
            said = {"data": last["data"], "protocol": last["protocol"]}
        elif last["event"] == "cancel":
            said = {"exception": {"name": "NotAllowedError", "message": "cancel"}}
        if last["event"] != ("answer" if did == "answered" else "cancel"):
            did = "%s, then %s" % (did, last["event"])
    if said:
        post(rig, call, said)
    if came["event"] == "refused" and said:
        plan.pictures(test, suite.picture(rig, came))
    # The suite answers the page before it looks at what came, so the record is complete only once it has a result.
    result, unhappy = plan.result(test)
    return did, rig.heard(), result, unhappy, ""


def run(args):
    tag, *names = args
    of, table = FORMATS[tag]
    variant = suite.FORMATS[of][0]
    chosen, results = suite.choose(table, names)
    if not names and rows.run(rows.RIG):
        return 1
    began = time.monotonic()
    with Rig(suite.Suite) as rig:
        plan = suite.planned(rig, PagePlan, variant, table)
        control = PagePlan(rig, variant)
        name, expected, *_ = table[0]
        try:
            for what, change in CHANGES.items():
                listed = expected, PAGE, "FAILED", ["failure " + SAYS[tag][what]]
                if not judge("%s, %s" % (name, what), listed, present(rig, control, name, tag, expected, change)):
                    print("stopped: the suite does not fail %s as listed" % what)
                    return 1
        finally:
            control.keep(results / ("%s-control-%s.zip" % (tag, control.id)))
        ended = {group: [] for group in GROUPS}
        listed = []
        try:
            for row in chosen:
                got = present(rig, plan, row[0], tag, row[1])
                listed.append(judge(row[0], row[1:], got))
                ended[row[0].split("/")[0]].append(got[2])
        finally:
            plan.keep(results / ("%s-%s.zip" % (tag, plan.id)))
    for group, said in ended.items():
        print("%-12s %s" % (group, ", ".join("%d %s" % (said.count(word), word) for word in sorted(set(said))) or "none run"))
    print("%d of %d modules as listed%s, %.0f minutes" % (
        sum(listed), len(listed), "" if len(listed) == len(table) else "; the plan has %d" % len(table), (time.monotonic() - began) / 60))
    return 0 if all(listed) else 1
