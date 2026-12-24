#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""polaris-accessibility-drill.py - the operator console's pages, audited (roadmap P6.5).

An identity system a person cannot operate is one that excludes them from identity. That is
the exclusion a trusted referee exists to prevent at enrollment, at a different layer,
and it lands on the same people. So this audits what a person actually gets: the rendered
DOM, in a real browser, of the pages a signed-out visitor meets (before signing in) and then of
the console's pages behind a real login, each in the dark and in the light theme.

WHICH PAGES. SURFACES lists them. NOT_AUDITED lists every other GET route with the reason. Both
are compared with the routes Flask's url_map serves from this tree, and a route in neither list
fails the drill. A page counts as audited only when it answers 200 at the address asked for
(or the one REDIRECTS names).

WHAT IT RUNS. axe-core, the engine behind most accessibility tooling, injected into each page
and run with the WCAG 2.0, 2.1 and 2.2 A and AA rule tags. The version is PINNED and current
(4.13.0), which matters more than it sounds: axe 4.4, which is what the convenient Python
wrapper bundles, predates WCAG 2.2 entirely and has none of its rules. Auditing with a 2022
engine and reporting "WCAG 2.2 AA" would be a claim about a standard the tool has never heard
of.

WHAT IT WILL NOT CLAIM, AND THIS IS THE IMPORTANT PART. Automated testing detects somewhere
around a third of WCAG failures. It finds a missing label, a bad contrast ratio, a broken ARIA
reference. It cannot tell you whether alt text is MEANINGFUL, whether a focus order makes
sense, whether an error message explains what to do, or whether a screen-reader user can
actually complete the task. A green run here is a floor, not conformance, and the document
says so in those words. Anything that reported "WCAG 2.2 AA conformant" off the back of this
would be lying by a third.

Serious violations fail the build. Moderate and minor ones are reported with counts so they
cannot accumulate unseen, and the ceiling on them is asserted, so a regression that adds twenty
minor issues fails even though no single one is serious.

Run: scripts/polaris-accessibility-drill.sh          (boots its own app)
     POLARIS_UI_URL=http://host:5077 python3 scripts/polaris-accessibility-drill.py
     (the routes are read by POLARIS_TEST_PYTHON, or by this python if it is unset)
Exit 0 iff no serious violation and the moderate/minor ceiling holds, 3 to skip.
"""
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

URL = os.environ.get("POLARIS_UI_URL", "http://127.0.0.1:5077")
USER = os.environ.get("POLARIS_UI_USER", "admin")
PASSWORD = os.environ.get("POLARIS_UI_PASS", "Admin@123!")
AXE = os.environ.get("POLARIS_AXE_JS",
                     os.path.join(ROOT, "scripts", "accessibility", "node_modules", "axe-core", "axe.min.js"))

# The rule tags. WCAG 2.2 AA is the target, and it is cumulative: a 2.2 AA claim includes
# every 2.0 and 2.1 A and AA criterion.
TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]

# With nothing stored, the console follows prefers-color-scheme. The sign-in page is always dark.
THEMES = ("dark", "light")

# What accumulates without anyone noticing. Serious and critical fail outright; the rest are
# counted and capped, so twenty new minor issues fail even though no single one is serious.
MODERATE_CEILING = int(os.environ.get("POLARIS_A11Y_MODERATE_CEILING", "0"))
MINOR_CEILING = int(os.environ.get("POLARIS_A11Y_MINOR_CEILING", "0"))

# The pages. A record page names a record the sample data holds (individual, credential,
# agency and recovery request number 1).
SURFACES = [
    ("/", "landing, signed out"),
    ("/login", "sign-in"),
    ("/demo", "public walkthrough"),
    ("/dashboard", "overview"),
    ("/atlas", "atlas"),
    ("/athena", "athena"),
    ("/individuals", "individuals list"),
    ("/individuals/new", "individual form"),
    ("/individuals/1/edit", "individual edit form"),
    ("/individuals/enrollment", "enrollment summary"),
    ("/investigate/individual/1", "investigate an individual"),
    ("/tokens", "credentials list"),
    ("/tokens/1", "credential detail"),
    ("/investigate/token/1", "investigate a credential"),
    ("/agencies", "agencies list"),
    ("/agencies/new", "agency form"),
    ("/agencies/1/edit", "agency edit form"),
    ("/verifications", "verifications"),
    ("/verifications/new", "verification form"),
    ("/epochs", "epochs"),
    ("/anchors", "anchors"),
    ("/duress", "duress queue"),
    ("/federation", "federation viewer"),
    ("/sql", "SQL console"),
    ("/settings/webauthn", "security keys"),
    ("/uc1/issue", "issue a credential"),
    ("/uc4/activate-reserve", "activate a reserve"),
    ("/uc5/bind-device", "bind a device"),
    ("/uc6/migrate", "migrate an algorithm"),
    ("/uc7/warrant-audit", "warrant audit"),
    ("/uc8/revoke", "revoke"),
    ("/uc9/initiate-recovery", "start a recovery"),
    ("/uc9/queue", "recovery queue"),
    ("/uc9/decide/1", "decide a recovery"),
]

#: Audited before signing in, as a visitor with no session meets them: the public pages. "/"
#: shows its own page only there; signed in it leads to the Overview.
SIGNED_OUT = ("/", "/login", "/demo")

#: A page whose address leads to another by design: asked address -> the one audited.
REDIRECTS: dict = {}

_API = "an API answer, not a page"
_META = "protocol metadata, not a page"
_TEXT = "a text file, not a page"

#: Every GET route that is not audited, as Flask writes the rule, with the reason.
NOT_AUDITED = {
    "/static/<path:filename>": "files the pages load, not a page",
    "/security.txt": _TEXT,
    "/.well-known/security.txt": _TEXT,
    "/metrics": "Prometheus text, not a page",
    "/auth/webauthn/assert": "shown only between a password and a security key; the sample "
                             "administrator has no key",
    "/.well-known/oauth-authorization-server/api/v1/oid4vci/<int:agency_id>": _META,
    "/.well-known/openid-credential-issuer/api/v1/oid4vci/<int:agency_id>": _META,
    "/api/anchor/<int:token_id>": _API,
    "/api/anchor/verify/<int:token_id>": _API,
    "/api/athena/affected-by-algorithm": _API,
    "/api/athena/authority-chain": _API,
    "/api/athena/explain-proof": _API,
    "/api/atlas/breakdown": _API,
    "/api/atlas/cache-stats": _API,
    "/api/atlas/crosstab": _API,
    "/api/atlas/facet/agencies": _API,
    "/api/atlas/geo/jurisdictions": _API,
    "/api/atlas/heatmap": _API,
    "/api/atlas/integrity": _API,
    "/api/atlas/series": _API,
    "/api/atlas/stacked": _API,
    "/api/atlas/stats": _API,
    "/api/duress/events": _API,
    "/api/health": _API,
    "/api/health/live": _API,
    "/api/health/ready": _API,
    "/api/metrics": _API,
    "/api/tokens/<int:tok_id>/authenticity-pack": _API,
    "/api/tokens/<int:tok_id>/export": _API,
    "/api/tokens/<int:tok_id>/verify": _API,
    "/api/v1/epoch-checkpoint/<int:agency_id>": _API,
    "/api/v1/epoch/<int:epoch_id>/leaves": _API,
    "/api/v1/exchange-receipt/inclusion/<receipt_hash>": _API,
    "/api/v1/federation-manifest/<int:agency_id>": _API,
    "/api/v1/federation-status-bundle/<int:agency_id>": _API,
    "/api/v1/oid4vci/<int:agency_id>/.well-known/oauth-authorization-server": _API,
    "/api/v1/oid4vci/<int:agency_id>/.well-known/openid-credential-issuer": _API,
    "/api/v1/oid4vci/<int:agency_id>/status/<day>/<int:list_no>": _API,
    "/api/v1/registry/<int:agency_id>": _API,
    "/api/v1/revocation-feed/<int:agency_id>": _API,
    "/api/v1/timestamp/inclusion/<timestamp_hash>": _API,
    "/api/v1/transparency/anchors": _API,
    "/api/v1/transparency/consistency/<int:m>/<int:n>": _API,
    "/api/v1/transparency/entries": _API,
    "/api/v1/transparency/proof/<int:index>": _API,
    "/api/v1/transparency/receipts/consistency/<int:m>/<int:n>": _API,
    "/api/v1/transparency/receipts/entries": _API,
    "/api/v1/transparency/receipts/proof/<int:index>": _API,
    "/api/v1/transparency/receipts/sth": _API,
    "/api/v1/transparency/sth": _API,
    "/api/v1/transparency/timestamps/consistency/<int:m>/<int:n>": _API,
    "/api/v1/transparency/timestamps/entries": _API,
    "/api/v1/transparency/timestamps/proof/<int:index>": _API,
    "/api/v1/transparency/timestamps/sth": _API,
    "/api/v1/trust-list/<int:agency_id>": _API,
    "/api/zk/epoch/<int:epoch_id>": _API,
}

# Run by the app's own python: the GET rules of this tree's url_map, and the rule each asked
# address reaches.
ROUTES_HELPER = """
import json, sys
sys.path.insert(0, '.')
from app import app
adapter = app.url_map.bind('localhost')
matched = {}
for path in sys.argv[1:]:
    try:
        matched[path] = adapter.match(path, method='GET', return_rule=True)[0].rule
    except Exception:
        matched[path] = None
rules = sorted({r.rule for r in app.url_map.iter_rules() if 'GET' in r.methods})
print('ROUTES ' + json.dumps({'rules': rules, 'matched': matched}))
"""

_ok_all = True


#: Cases this drill actually recorded. A drill whose cases are removed or
#: short-circuited in a refactor prints its whole summary and exits 0 anyway,
#: which is a guarantee reported by something that tested nothing (v9.403).
_cases_recorded = 0


def _row(label, got, want):
    global _cases_recorded
    _cases_recorded += 1
    global _ok_all
    ok = got == want
    _ok_all &= ok
    print("  %-56s %-14s %-14s %s" % (label[:56], str(got)[:14], str(want)[:14],
                                      "OK" if ok else "FAIL"))
    return ok


def _note(label, value):
    print("  %-56s %-14s %-14s %s" % (label[:56], str(value)[:14], "", "--"))


def _routes(paths):
    """The GET rules this tree serves, and the rule each of `paths` reaches."""
    python = os.environ.get("POLARIS_TEST_PYTHON") or sys.executable
    with tempfile.TemporaryDirectory() as state:
        env = dict(os.environ, POLARIS_DEMO_MODE="1", POLARIS_STATE_DIR=state,
                   POLARIS_SECRET_KEY=secrets.token_hex(32))
        done = subprocess.run([python, "-c", ROUTES_HELPER] + paths, env=env,
                              cwd=os.path.join(ROOT, "polaris_web"),
                              capture_output=True, text=True, timeout=120)
    for line in done.stdout.splitlines():
        if line.startswith("ROUTES "):
            return json.loads(line[len("ROUTES "):])
    raise RuntimeError(done.stderr.strip()[-800:] or "the helper printed no routes")


def _sign_in(page):
    page.goto(URL + "/login", timeout=15000)
    page.fill("input[name=username]", USER)
    page.fill("input[name=password]", PASSWORD)
    page.click("button[type=submit], input[type=submit]")
    page.wait_for_load_state("networkidle", timeout=15000)


def _audit_pages(page, surfaces, axe_source, findings, failed):
    """Load each page once per theme and audit it, if it is the page that was asked for."""
    for path, label in surfaces:
        for theme in THEMES:
            expected = REDIRECTS.get(path, path)
            error = None
            # A slow machine: a load that times out is tried once more. Nothing else is, and
            # an answer that did arrive is judged as it is, below.
            for attempt in (1, 2):
                try:
                    page.emulate_media(color_scheme=theme)
                    response = page.goto(URL + path, timeout=20000)
                    page.wait_for_load_state("networkidle", timeout=20000)
                    error = None
                    break
                except Exception as e:  # noqa: BLE001
                    error = e
                    if type(e).__name__ != "TimeoutError":
                        break
                    if attempt == 1:
                        print("      load timed out, trying once more: %s (%s)" % (path, theme))
            if error is not None:
                failed.append("%s (%s): %s" % (path, theme, str(error)[:120]))
                continue
            final = urlsplit(page.url).path
            if response is None or response.status != 200 or final != expected:
                failed.append("%s (%s): answered %s at %s, expected 200 at %s"
                              % (path, theme, response and response.status, final, expected))
                continue
            page.evaluate(axe_source)
            result = page.evaluate(
                """async (tags) => await axe.run(document, {
                       runOnly: {type: 'tag', values: tags},
                       resultTypes: ['violations']
                   })""", TAGS)
            findings[(path, theme)] = result.get("violations", [])


def main():
    started = time.monotonic()
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:  # noqa: BLE001
        print("accessibility drill needs playwright: %s" % e, file=sys.stderr)
        return 3
    if not os.path.exists(AXE):
        print("accessibility drill needs axe-core at %s "
              "(npm ci in scripts/accessibility installs axe-core@4.13.0)" % AXE, file=sys.stderr)
        return 3
    with open(AXE) as fh:
        axe_source = fh.read()
    import re
    version = re.search(r"axe v([0-9.]+)", axe_source[:400])

    print("the operator console's pages, audited")
    print()
    print("  %-56s %-14s %-14s %s" % ("case", "got", "expected", "ok"))
    _note("axe-core version", version.group(1) if version else "unknown")
    _note("rule tags", ",".join(t.replace("wcag", "") for t in TAGS))

    # A 2022 engine has no WCAG 2.2 rules at all, so auditing with one and reporting 2.2 would
    # be a claim about a standard the tool never heard of.
    major_minor = tuple(int(x) for x in version.group(1).split(".")[:2]) if version else (0, 0)
    _row("the engine is new enough to HAVE the WCAG 2.2 rules",
         major_minor >= (4, 8), True)

    # The list against the routes. This reads the tree, whichever server is audited.
    try:
        served = _routes([path for path, _label in SURFACES])
    except Exception as e:  # noqa: BLE001
        print("FAIL: could not read the app's routes: %s" % e, file=sys.stderr)
        return 1
    rules, matched = served["rules"], served["matched"]
    unlisted = sorted(set(rules) - set(matched.values()) - set(NOT_AUDITED))
    unrouted = sorted(path for path, rule in matched.items() if rule is None)
    _note("GET routes served", len(rules))
    _row("every GET route is audited or named as not audited", unlisted, [])
    for rule in unlisted:
        print("      in neither SURFACES nor NOT_AUDITED: %s" % rule)
    _row("every listed page is a route", unrouted, [])
    for path in unrouted:
        print("      no route serves: %s" % path)

    findings = {}
    failed = []
    signed_out = [s for s in SURFACES if s[0] in SIGNED_OUT]
    signed_in = [s for s in SURFACES if s[0] not in SIGNED_OUT]
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1280, "height": 900})
            try:
                page.goto(URL + "/login", timeout=15000)
            except Exception as e:  # noqa: BLE001
                print("accessibility drill needs the app serving at %s: %s" % (URL, e),
                      file=sys.stderr)
                browser.close()
                return 3
            # Before signing in: the sign-in page is the one page every operator meets and the
            # only one an unauthenticated user can be stuck on.
            _audit_pages(page, signed_out, axe_source, findings, failed)
            _sign_in(page)
            _audit_pages(page, signed_in, axe_source, findings, failed)
            browser.close()
    except Exception as e:  # noqa: BLE001
        print("accessibility drill could not drive a browser: %s" % e, file=sys.stderr)
        return 3

    _row("every listed page answered 200 at its own address", failed, [])
    for line in failed:
        print("      not audited: %s" % line)
    _note("pages listed", len(SURFACES))
    wanted = len(SURFACES) * len(THEMES)
    _note("page audits (each page in each theme)", "%d of %d" % (len(findings), wanted))
    _row("every listed page was audited in every theme",
         wanted > 0 and len(findings) == wanted, True)

    totals = {"critical": 0, "serious": 0, "moderate": 0, "minor": 0}
    print()
    print("  violations by page and theme (clean means no automated finding)")
    for path, label in SURFACES:
        for theme in THEMES:
            name = "  %s (%s)" % (label, theme)
            if (path, theme) not in findings:
                print("  %-56s %s" % (name, "NOT AUDITED"))
                continue
            violations = findings[(path, theme)]
            print("  %-56s %s" % (name, "clean" if not violations else "%d rule(s)" % len(violations)))
            for v in violations:
                impact = v.get("impact") or "minor"
                nodes = v.get("nodes", [])
                totals[impact] = totals.get(impact, 0) + len(nodes)
                for node in nodes:
                    print("      %s %s on %s: %s" % (impact, v["id"], path,
                                                     " ".join(map(str, node.get("target", [])))))
    print()

    _row("no CRITICAL violation on any surface", totals["critical"], 0)
    _row("no SERIOUS violation on any surface", totals["serious"], 0)
    _row("moderate violations within the ceiling", totals["moderate"] <= MODERATE_CEILING, True)
    _row("minor violations within the ceiling", totals["minor"] <= MINOR_CEILING, True)
    _note("moderate / minor found", "%d / %d" % (totals["moderate"], totals["minor"]))

    _note("audit took", "%.1f s" % (time.monotonic() - started))
    print()
    if not _cases_recorded:
        print("FAIL: this drill recorded NO cases. It tested nothing and would "
              "have printed its summary regardless.", file=sys.stderr)
        return 1
    if _ok_all:
        print("OK: every listed page renders clean under axe-core %s at the WCAG 2.0, 2.1 "
              "and 2.2 A and AA rule tags, in a real browser, in the dark and the light theme, "
              "and every GET route is listed or named as not audited. That is a "
              "FLOOR and not conformance: automated testing detects roughly a third of WCAG "
              "failures. It finds a missing label, a contrast ratio, a broken ARIA reference. "
              "It cannot tell whether alt text is meaningful, whether a focus order makes "
              "sense, whether an error message explains what to do, or whether a screen-reader "
              "user can complete the task, and this drill claims none of those. What it does "
              "guarantee is that the mechanical third cannot regress unnoticed, including the "
              "moderate and minor findings that otherwise accumulate below the threshold anyone "
              "is watching." % (version.group(1) if version else "?"))
        return 0
    print("FAIL: see the rows marked FAIL above", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
