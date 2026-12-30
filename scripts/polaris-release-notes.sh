#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# polaris-release-notes.sh: render the GitHub release body for one version from its
# CHANGELOG.md entry, in the fixed shape every release uses:
#   summary, Highlights (when the block has the group), Breaking changes, Upgrade, Verify
#   this release, Details.
#
# Usage:
#   scripts/polaris-release-notes.sh 9.205            # prints the body to stdout
#   scripts/polaris-release-notes.sh 9.205 > notes.md
#   git push origin v9.205 && gh release create v9.205 --draft --verify-tag --notes-file notes.md
#   gh workflow run sbom.yml -f tag=v9.205    # attaches the SBOMs and publishes the draft
#
# The summary and the item list come from the CHANGELOG block, the list with its
# group headings and folded in <details>, unless the page would be longer than GitHub
# takes; relative links are rewritten to the file
# at the release's tag, since a release page resolves them against itself. A
# "### Highlights" group is printed under the summary and left out of the folded list. The
# Breaking changes section is "None" unless the block contains a line that
# starts with "- **Breaking" (case-insensitive). The Upgrade section names
# the roadmap row when the block's title carries one.
set -euo pipefail
VERSION="${1:?usage: $0 MAJOR.MINOR}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHANGELOG="${ROOT}/CHANGELOG.md"
REPO="EgorKhaklin/polaris-id"

python3 - "$CHANGELOG" "$VERSION" "$REPO" <<'PY'
import re, sys
path, version, repo = sys.argv[1:4]
import os
block = r"^## v" + re.escape(version) + r" — (\d{4}-\d{2}-\d{2}) \((.*?)\)\n(.*?)(?=^## v|\Z)"
source = "CHANGELOG.md"
text = open(path, encoding="utf-8").read()
m = re.search(block, text, re.M | re.S)
if not m:
    # Older entries move to the archive, split by major, unchanged; a release note for
    # one renders from there.
    archive = os.path.join(os.path.dirname(path), "docs", "history", "CHANGELOG-v%s.md" % version.split(".")[0])
    if os.path.isfile(archive):
        source = "docs/history/" + os.path.basename(archive)
        m = re.search(block, open(archive, encoding="utf-8").read(), re.M | re.S)
if not m:
    sys.exit(f"no CHANGELOG entry for v{version} in CHANGELOG.md or docs/history/")
date, title, body = m.group(1), m.group(2).strip(), m.group(3).strip()


def absolute(s):
    # A release page is not the repository: a relative link resolved against
    # .../releases/tag/vX and 404ed. Point it at the file as it was at this tag.
    return re.sub(r"\]\((?!https?://|#|mailto:)([^)\s]+)\)",
                  lambda l: "](https://github.com/%s/blob/v%s/%s)" % (repo, version, l.group(1)), s)


paras = [p.strip() for p in re.split(r"\n\s*\n", body) if p.strip()]
# The one-sentence intro, when the block has one; a heading is not a summary.
summary = paras[0] if paras and not paras[0].startswith(("- ", "#")) else ""
# A "### Highlights" group goes under the summary, not into the folded list.
highlights, listed, group = [], [], ""
for p in paras:
    if p.startswith("### "):
        group = p[4:].strip()
    (highlights if group == "Highlights" else listed).append(p)
details = ["**%s**" % p[4:].strip() if p.startswith("### ") else p
           for p in listed if p != summary and p.startswith(("- ", "### "))]
breaking = [ln for ln in body.splitlines() if re.match(r"^- \*\*breaking", ln, re.I)]
row = re.search(r"\b(P\d+\.\d+)\b", title)
# GitHub takes 125,000 characters in a release body and refuses a longer one. The list of every change is the
# part that grows with a release: where it does not fit it is left out, and the page's last line, which links
# to the entry, stands for it.
LIMIT = 124_000
page = []
page.append(f"**{title}**\n")
if summary:
    page.append(absolute(summary) + "\n")
if highlights:
    page.append(absolute("\n\n".join(highlights)) + "\n")
page.append("### Breaking changes\n")
page.append((absolute("\n".join(breaking)) if breaking else "None.") + "\n")
page.append("### Upgrade\n")
# The procedure OPERATIONS.md and LINUX-SERVER.md give. A restart of polaris.service only starts
# the images already built: no migration, no database objects, none of a release's new secrets.
page.append("In the install's checkout (on a Linux host, `/opt/polaris`, as root):\n\n"
      "```bash\ngit fetch --tags && git checkout v" + version + "\n"
      "bash scripts/polaris-generate-secrets.sh   # writes only the secret files a release adds\n"
      "scripts/polaris-deploy.sh prod --no-pull   # a tag checkout has no branch to pull\n```\n\n"
      "The deploy refuses to start while a secret file the stack mounts is missing, rebuilds "
      "every image, applies the migrations and the database objects, and smoke-tests the app "
      "(the expand-contract migration policy keeps the running app safe during the roll). "
      + absolute("The procedure: [OPERATIONS.md](docs/operator/OPERATIONS.md#polaris-version-upgrade). ")
      + (f"This release closes roadmap row {row.group(1)}." if row else "")
      + "\n")
page.append("### Verify this release\n")
page.append("Every release carries SPDX SBOMs with signed SLSA build provenance "
      "(`sbom-python.spdx.json` and `sbom-image-{app,caddy,pgbouncer,postgres,etcd}.spdx.json`, "
      "attached before publication with their provenance bundle, `sbom-provenance.intoto.jsonl`):\n")
page.append("```bash\ngh attestation verify sbom-python.spdx.json --repo " + repo + "\n"
      "gh attestation verify sbom-python.spdx.json --repo " + repo
      + " --bundle sbom-provenance.intoto.jsonl\n```\n")
# Measured with gh 2.92.0: on a terminal it prints the line below and names the workflow; with no
# terminal (a script or a pipe) it prints nothing on success (a failure prints its error).
page.append("In a terminal each prints `✓ Verification succeeded!` and names `.github/workflows/sbom.yml@refs/heads/main` "
      "as the workflow that built and signed it. With no terminal a success prints nothing (a failure prints its "
      "error): in a script, read its exit status or pass `--format json`.\n")
page.append("### Details\n")
fold = "<details><summary>Every change in this release</summary>\n\n" + absolute("\n\n".join(details)) + "\n\n</details>\n"
if details and len("\n".join(page)) + len(fold) < LIMIT:
    page.append(fold)
anchor = "v" + version.replace(".", "") + "-" + date + "-" + re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
page.append(f"The full entry is in [{source}](https://github.com/{repo}/blob/main/{source}) under `v{version}`, dated {date}.")
if len("\n".join(page)) > LIMIT:
    sys.exit("the page is %d characters without its list, and GitHub takes 125,000: shorten the entry's highlights "
             "and breaking lines" % len("\n".join(page)))
print("\n".join(page))
PY
