# Accessibility

**Reader:** an engineer changing an operator surface, or an assessor asking what "accessible"
means here. **Job:** what is audited and what the audit establishes.

An identity system a person cannot operate excludes them from identity, so this is not a
polish item.

---

## 1. What runs, on every push

[`scripts/polaris-accessibility-drill.sh`](../../scripts/polaris-accessibility-drill.sh) boots
the app and drives a real headless Chromium, running **axe-core** against the rendered DOM with
the WCAG 2.0, 2.1 and 2.2 A and AA rule tags. It audits the pages a signed-out visitor meets (the
landing page, the sign-in page and the public walkthrough) before signing in, then signs in as an administrator and
audits the pages in its list, record pages with a record the sample data holds. Each page is
audited in the dark and in the light theme (the sign-in page is always dark).

The list is compared with the routes Flask serves: every GET route is either audited or named in
the drill as not audited, with the reason (an API answer, a file, a page shown only halfway through
a sign-in with a security key). A route in neither list fails the build. A page counts as audited only when it
answers 200 at the address asked for, and the build fails unless every listed page was audited
in both themes.

**Serious and critical violations fail the build.** Moderate and minor ones are counted against
a ceiling that is currently **zero**, so a change that adds twenty small issues fails even
though no single one is serious. That is the category which otherwise accumulates below the
threshold anybody is watching.

**The axe version is pinned at 4.13.0, and that pin is load-bearing.** The convenient Python
wrapper bundles axe 4.4.3, which is from 2022 and predates WCAG 2.2 entirely: it has none of
the 2.2 rules. Auditing with it and reporting "WCAG 2.2 AA" would be a claim about a standard
the tool has never heard of. The drill asserts its own engine is new enough to have the rules it
claims to be testing.

## 2. What a green run means

A green run is a floor, not conformance; conformance needs manual testing with assistive
technology, and Polaris does not claim WCAG 2.2 AA conformance.

## 3. What the first audit found

Fifteen of sixteen surfaces were already clean. The Atlas had three real defects, each a
barrier rather than a technicality:

**Contrast, seven nodes.** `--ink-faint` was `#6e8299`, which is **4.43:1** on the panel ground
against the 4.5:1 AA floor for text that size. The Atlas renders its KPI labels at 10px, so
this was the label under every number an operator reads. Failing by 0.07 is still failing; the
token is now `#7b8fa6` at 5.26:1 and is still visibly a faint tone.

**A scrollable region no keyboard could reach.** The Overview panel scrolls, and nothing inside
it takes focus, so there was no way to scroll it without a mouse. Fixed with `tabindex="0"`, and
only that: the element is already a `tabpanel` named by its tab, and adding `role="region"`
would have *replaced* the correct role with a vaguer one.

**Two charts with no accessible name.** Both hero charts carry `role="img"` and no label, so a
screen-reader operator was told "graphic" and nothing else. They are now named from their own
data ("Verification volume over time: 24 intervals, peak 1,203 per interval"), so the label says
what the picture says and cannot go stale the way a static string would.

## 4. Adding a surface

When you add a GET route, add its page to `SURFACES` in
[`scripts/polaris-accessibility-drill.py`](../../scripts/polaris-accessibility-drill.py), or add
the route to `NOT_AUDITED` there with the reason. The drill fails, and names the route, when it
is in neither.

## 5. Scope

- **The public site** (`site/`) is built and deployed separately and is not driven by this
  drill.
- **The CLI** is a different accessibility surface with different rules (screen-reader
  behaviour in a terminal, colour as the only signal). `NO_COLOR` is honoured.

## Proven by

`scripts/polaris-accessibility-drill.sh` in CI on every push, and `check_accessibility`, which
pins the pinned-and-current engine, the rule tags, the zero ceilings, the surface list, the audit
of the sign-in page before signing in, the judging of each answer's status and address, the
comparison with the routes, and this document's statement of what automation cannot establish.
