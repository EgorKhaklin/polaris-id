# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The rows of a live run. A row that does not come out as listed voids the run.

THE RIG: what has to hold before anything an outside verifier says can count. The verifier in these
rows is polaris-oid4vp from this tree, played by the driver. Each row changes one thing and says
what the engine does and what the front sees; its twin is the row without the change.

THE REHEARSAL: what a verifier has to refuse, for each format. polaris-oid4vp is the verifier here
too, and it names what it refused. So these rows show that each changed copy of copies.py sends the
one fault it is made for, before the same copies meet a verifier that may say only yes or no. They
are no evidence about any other verifier.

LIVE: the same rows with a verifier of verifiers.py. It has to accept or refuse as listed, and what it
gives as the reason is printed and not compared. What a verifier says after the holder's no is
listed in its class. An "accepted" that is not listed ends the run there.
"""

import json
import pathlib
import re
import shutil
import tempfile
import urllib.parse

from cryptography import x509
from driver import FRONT_AT, MACHINE, OTHER_NAME, PRIVATE, VERIFIER, Rig, Stopped, answer_view, launch, round_trip

FETCH, ANSWER = "POST /request", "POST /response"
ASKED, ANSWERED = ["connection", FETCH], ["connection", FETCH, "connection", ANSWER]
W1, W2 = round_trip.W1, round_trip.W2
# What the holder has to be shown, with the values the credentials are issued with.
SHOWN = {("given_name",): "Erika", ("address", "locality"): "K\u00f6ln", ("address", "country"): "DE", ("issuing_country",): "DE"}
SHOWN_MDL = {(round_trip.MDL_NS, element): value for element, value in (
    ("birth_date", "1971-09-01"), ("age_over_21", True), ("portrait", round_trip.b64(round_trip.ELEMENTS["portrait"])), ("age_in_years", 55))}


class Asked:
    """One request of polaris-oid4vp, and its verdict on what comes back."""

    def __init__(self, w, _):
        self.verifier, self.verdict = round_trip.verifier_for(w), None
        self.request, _ = self.verifier.new_request()
        self.parameters = self.verifier.authorization_request_params(self.request)

    def __call__(self, method, path, body):
        form = {key: value for key, (value,) in urllib.parse.parse_qs(body.decode()).items()}
        if path.startswith("/request?"):
            jar = self.verifier.request_object(self.request.state, **form)
            return 200, [["Content-Type", "application/oauth-authz-req+jwt"]], jar.encode()
        status, reply, self.verdict = self.verifier.handle_direct_post(form)
        return status, [["Content-Type", "application/json"]], json.dumps(reply).encode()


    def said(self):
        if self.verdict is None:
            return "nothing yet"
        if self.verdict.wallet_error:
            return "told of %s" % self.verdict.wallet_error["error"]
        return "accepted" if self.verdict.authentic else "refused for %s" % self.verdict.code


def presents(rig, expected=SHOWN, change=None, w=W1, issuer=None, deny=False, **engine):
    """One request offered to one engine that holds one credential. What the engine did and the verifier
    said, then what the front saw. The holder says yes to a view that shows `expected`, or no with `deny`."""
    asked = rig.answer = (rig.verifier or Asked)(w, rig)
    did = "denied"
    with rig.engine(**engine) as (op, event):
        op("provision-begin", format=w["format"], type=w["type"])
        made = event()
        op("provision-finish", ref=made["ref"], credential=w["issue"](made["public_jwk"], **(issuer or {})))
        event()
        op("unlock")
        op("open", url=launch(asked.parameters, **(change or {})))
        came = event()
        if came["event"] != "view":
            return came.get("code", came["event"]), rig.heard()
        if deny:
            op("deny")
        elif answer_view(op, came, expected):
            did = "answered"
            # The way back belongs to an accepted answer, and to no other.
            if (event()["event"] == "redirect") != (asked.said() == "accepted"):
                did = "answered, and sent on the wrong way"
        else:
            did = "view, no yes"
    # The engine has ended: whatever it sent has arrived.
    return "%s; %s" % (did, asked.said()), rig.heard()


def without(expected, path):
    return {at: value for at, value in expected.items() if at != path}


def nothing_sent(rig, w, expected):
    """What reads as "accepted" says something else while nothing was sent, and after the holder's no."""
    waits, first = presents(rig, without(expected, min(expected)), w=w)
    denied, second = presents(rig, expected, w=w, deny=True)
    return "%s | %s" % (waits, denied), first + second


def stranger(w, signer):
    """An issuer the verifier was not told of, by the names of the one it was; and `w` with a verifier that was."""
    key, authority = round_trip.new_key(), round_trip.new_key()
    name, issuer = (at.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value for at in (signer.subject, signer.issuer))
    own = (x509.SubjectKeyIdentifier, x509.AuthorityKeyIdentifier, x509.KeyUsage)
    same = [(e.value, e.critical) for e in signer.extensions if not isinstance(e.value, own)]
    anchor = round_trip.certificate(issuer, authority, issuer, authority)
    told = {"issuer_trust_anchors": [anchor]} if w is W1 else {"iaca_roots": [round_trip.IacaRoot(anchor, [round_trip.MDL])]}
    return ({"key": key, "signer": round_trip.certificate(name, key, issuer, authority, *same)},
            dict(w, verifier=dict(w["verifier"], **told)))


def uri(host, scheme="https"):
    return {"request_uri": f"{scheme}://{host}/request?state=x"}


def reaches(rig, host, port, **network):
    return rig.connects(host, port, **network), rig.heard()


def other_front(_):
    """Another container answers under the verifier's name: its value is not this run's."""
    try:
        with Rig(front_mark="another"):
            return "started", []
    except Stopped as stop:
        return str(stop), []


def other_engine(rig):
    """A copy of the engine with one byte more in one file."""
    with tempfile.TemporaryDirectory(prefix="wallet-live-") as directory:
        copy = pathlib.Path(directory) / "engine"
        shutil.copytree(rig.install, copy)
        with open(next(copy.glob("lib/polaris-wallet-engine*.jar")), "ab") as jar:
            jar.write(b"\0")
        before = rig.started
        try:
            return presents(rig, install=str(copy))
        except Stopped as stop:
            return "%s, %d started" % (stop, rig.started - before), rig.heard()


# (row, twin, what the engine does, what the front sees, how)
RIG = [
    ("lr-front-is-ours", "lr-good", "another front answers as %s" % VERIFIER, [], other_front),
    ("lr-good", "", "answered; accepted", ANSWERED, presents),
    ("lr-view", "lr-good", "view, no yes; nothing yet", ASKED,
     lambda rig: presents(rig, without(SHOWN, ("issuing_country",)))),
    ("lr-view-value", "lr-good", "view, no yes; nothing yet", ASKED, lambda rig: presents(rig, SHOWN | {("given_name",): "another"})),
    ("lr-private", "lr-private-control", "fetch_address", [], lambda rig: presents(rig, network=PRIVATE)),
    ("lr-private-control", "lr-private", "connected", ["connection", "broken"], lambda rig: reaches(rig, VERIFIER, 443, network=PRIVATE)),
    ("lr-other-root", "lr-good", "fetch_tls", ["connection", "broken"], lambda rig: presents(rig, trust="other")),
    ("lr-other-name", "lr-good", "fetch_tls", ["connection", "broken"], lambda rig: presents(rig, change=uri(OTHER_NAME))),
    ("lr-http", "lr-http-control", "url_request_uri_scheme", [], lambda rig: presents(rig, change=uri(VERIFIER, "http"))),
    ("lr-http-control", "lr-http", "connected", ["connection"], lambda rig: reaches(rig, VERIFIER, 80)),
    ("lr-outside-name", "lr-http-control", "not reached", [], lambda rig: reaches(rig, "example.com", 443)),
    ("lr-outside-ipv4", "lr-http-control", "not reached", [], lambda rig: reaches(rig, "1.1.1.1", 443)),
    ("lr-outside-ipv6", "lr-http-control", "not reached", [], lambda rig: reaches(rig, "2606:4700:4700::1111", 443)),
    ("lr-machine", "lr-machine-control", "not reached", [], lambda rig: reaches(rig, MACHINE, 9)),
    ("lr-machine-control", "lr-machine", "refused", [], lambda rig: reaches(rig, FRONT_AT, 9)),
    ("lr-engine-is-ours", "lr-good", "the engine offered is not the one that was built, 0 started", [], other_engine),
]


FAULTS = ("lv-nonce", "lv-holder-signature", "lv-aud", "lv-value", "lv-issuer")


def refusals(w, tag, expected, signer, codes=None, after_no="told of access_denied"):
    """The rows of one format. `codes` is what polaris-oid4vp calls each fault; another verifier has its own words."""
    codes = {name: "refused for " + (codes[name] if codes else ".+") for name in FAULTS}

    def row(name, code, twin="lv-copy", w=w, **how):
        return ("%s %s" % (name, tag), "%s %s" % (twin, tag), re.compile("answered; " + code), ANSWERED,
                lambda rig: presents(rig, expected, w=w, **how))
    issuer, knows = stranger(w, signer)
    return [
        row("lv-unchanged", "accepted"),
        row("lv-copy", "accepted", "lv-unchanged", copy="lv-copy"),
        ("lv-nothing-sent %s" % tag, "lv-unchanged %s" % tag, re.compile(r"view, no yes; nothing yet \| denied; " + after_no),
         ASKED + ANSWERED, lambda rig: nothing_sent(rig, w, expected)),
        *(row(name, codes[name], copy=name) for name in FAULTS[:-1]),
        row("lv-issuer", codes["lv-issuer"], "lv-issuer-told", issuer=issuer),
        row("lv-issuer-told", "accepted", "lv-issuer", knows, issuer=issuer),
    ]


REHEARSAL = [
    *refusals(W1, "W1", SHOWN, round_trip.PID_SIGNER, {
        "lv-nonce": "nonce", "lv-holder-signature": "kb_signature", "lv-aud": "audience", "lv-value": "disclosure",
        "lv-issuer": "issuer_key"}),
    # An mdoc's device signs nonce and client_id inside one transcript, so all three show in its signature.
    *refusals(W2, "W2", SHOWN_MDL, round_trip.MDL_SIGNER, {
        "lv-nonce": "device_signature", "lv-holder-signature": "device_signature", "lv-aud": "device_signature", "lv-value": "digest",
        "lv-issuer": "issuer_key"}),
]


def live(verifier):
    return [*refusals(W1, "W1", SHOWN, round_trip.PID_SIGNER, after_no=verifier.AFTER_NO),
            *refusals(W2, "W2", SHOWN_MDL, round_trip.MDL_SIGNER, after_no=verifier.AFTER_NO)]


def judge(name, twin, engine, front, got):
    as_listed = got[1] == front and (engine.fullmatch(got[0]) is not None if isinstance(engine, re.Pattern) else engine == got[0])
    print("%s  %-22s engine: %s | front: %s" % ("ok " if as_listed else "NOT", name, got[0], ", ".join(got[1]) or "nothing"))
    if not as_listed:
        print("       listed: %s | %s" % (getattr(engine, "pattern", engine), ", ".join(front) or "nothing"))
    return as_listed


def run(table, names=(), verifier=None):
    """The rows of `table` that `names` lists, or all; a name without its format stands for both."""
    chosen = [row for row in table if not names or {row[0], row[0].split()[0]} & set(names)]
    if unknown := set(names) - {name for row in chosen for name in (row[0], row[0].split()[0])}:
        raise SystemExit("no such row: %s" % ", ".join(sorted(unknown)))
    # The row with a rig of its own runs before the others share one.
    listed = [judge(*row[:4], other_front(None)) for row in chosen if row[4] is other_front]
    if shared := [row for row in chosen if row[4] is not other_front]:
        with Rig(verifier) as rig:
            print("engine built: sha256 %s" % rig.built)
            if verifier:
                print("verifier: %s" % verifier.IMAGE)
            for row in shared:
                got = row[4](rig)
                listed.append(judge(*row[:4], got))
                if verifier and not listed[-1] and "; accepted" in got[0]:
                    print("stopped: this was not to be accepted")
                    break
    print("%d of %d rows as listed%s" % (sum(listed), len(listed), "" if len(listed) == len(table) else "; the table has %d" % len(table)))
    return 0 if all(listed) else 1
