# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""test_ship_tool.py — the triage tool's flake classifier (roadmap P1.16, v9.377).

`triage` exists so a red CI run gets one of two answers quickly: this is a known flake, rerun
it; or this is real, here are the first failing lines. Both answers are load-bearing, and the
expensive failure is the third one it used to give by accident, which is a confident
"investigate" over a log it never actually read.

These are unit tests over the pure classifier, so a new signature is verified against the log
line it was written for rather than by pushing and waiting twenty minutes to find out.
"""
import contextlib
import importlib.util
import io
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))


# Run from a git hook, the environment names the repository being committed (GIT_INDEX_FILE,
# GIT_DIR, GIT_WORK_TREE). A scratch repository's `git add` or `git commit` here then writes into
# THAT index: from a linked worktree, where its path is absolute, the tool-tests hook replaced a
# 1680-entry index with a scratch repository's one file (2026-10-10). No test here sees any of it.
_HOOK_GIT_ENV = {}


def setUpModule():
    _HOOK_GIT_ENV.update({k: os.environ.pop(k) for k in list(os.environ) if k.startswith("GIT_")})


def tearDownModule():
    os.environ.update(_HOOK_GIT_ENV)


sys.path.insert(0, _HERE)
import polaris_sql_self_tests  # noqa: E402  (after the path line)


def _load():
    spec = importlib.util.spec_from_file_location(
        "polaris_ship_tool", os.path.join(_HERE, "polaris-ship.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ship = _load()

# The real line, from the run that prompted the signature. Kept verbatim: a signature tested
# against a paraphrase of its log is a signature tested against nothing.
ALPINE_PIP = (
    'Docker image build\t\t2026-09-10T22:17:12.4862682Z ERROR: failed to build: failed to '
    'solve: process "/bin/sh -c apk add --no-cache python3     && apk add --no-cache '
    '--virtual .pip py3-pip     && pip3 install --no-cache-dir --break-system-packages -r '
    '/tmp/requirements-patroni.txt     && apk del .pip     && rm -f '
    '/tmp/requirements-patroni.txt     && patroni --version" did not complete successfully: '
    'exit code: 1')


#: Run 35110741726's rolling drill, verbatim: the preflight refused because
#: `docker compose config --services` listed no app-green, seconds after the boot step had
#: printed both colours healthy. The rerun passed unchanged.
COMPOSE_CONFIG_EMPTY = (
    'Rolling deploy under traffic drops zero requests (blue-green profile + control)\t'
    'Rolling deploy under traffic, then the negative control\t'
    '2026-09-16T14:55:06.6743947Z == preflight: both colours up and the edge answers ==\n'
    'Rolling deploy under traffic drops zero requests (blue-green profile + control)\t'
    'Rolling deploy under traffic, then the negative control\t'
    '2026-09-16T14:55:06.8123496Z ##[error]the blue-green overlay is not active (set POLARIS_COMPOSE_EXTRA)\n'
    'Rolling deploy under traffic drops zero requests (blue-green profile + control)\t'
    'Rolling deploy under traffic, then the negative control\t'
    '2026-09-16T14:55:06.8139171Z ##[error]Process completed with exit code 1.')

#: v9.446's DR drill, verbatim. The build died resolving the dockerfile FRONTEND from
#: Docker Hub, so it never read the Dockerfile and the tree had nothing to do with it.
BUILDKIT_FRONTEND = (
    'DR drill\t\t2026-09-12T19:01:12.0000000Z == 0. build the pgbackrest-enabled postgres image ==\n'
    'DR drill\t\t2026-09-12T19:01:13.0000000Z ERROR: failed to build: failed to solve: '
    'DeadlineExceeded: DeadlineExceeded: failed to resolve source metadata for '
    'docker.io/docker/dockerfile:1: failed to do request\n'
    'DR drill\t\t2026-09-12T19:01:13.6923120Z ##[error]Process completed with exit code 1.')

#: Run 35174791045, verbatim. Dependabot proposed ydiff==1.5 into requirements-patroni.txt;
#: patroni 4.1.5 forbids it; the postgres image stopped building and nine container jobs went
#: down. pip has answered here, so no rerun can help.
PIP_RESOLUTION_IMPOSSIBLE = (
    'Docker image build + boot smoke test\tpgBackRest archive + backup + restore round-trip\t'
    '2026-09-17T02:35:03.9593736Z #10 4.566 ERROR: Cannot install patroni and ydiff==1.5 '
    'because these package versions have conflicting dependencies.\n'
    'Docker image build + boot smoke test\tpgBackRest archive + backup + restore round-trip\t'
    '2026-09-17T02:35:03.9595255Z #10 4.566     patroni 4.1.5 depends on ydiff!=1.4.0, '
    '!=1.4.1, <1.5 and >=1.2.0')

#: The line BuildKit prints when it STARTS the caddy builder step, verbatim from the same run.
#: It is the RUN command's own text, and the retry loop inside it echoes the words
#: "checksum-database stream error". Nothing has failed at this point. The old
#: caddy-module-proxy pattern matched the bare words `stream error`, so this line alone made
#: every container log in the tree look like a known Caddy flake.
CADDY_RETRY_LOOP_ECHO = (
    'Linux server install (systemd on this host; Debian 12 + Rocky 9 package stages)\t'
    'full install on this host (real systemd) to a healthy stack through the TLS edge\t'
    '2026-09-17T02:35:19.0342028Z Sep 17 02:35:18 runnervmlun5p docker[10721]: '
    '#26 [caddy builder 2/2] RUN for attempt in 1 2 3 4; do         xcaddy build '
    '            --with github.com/mholt/caddy-ratelimit             --replace '
    'golang.org/x/crypto=golang.org/x/crypto@v0.55.0         && break;         '
    'if [ "$attempt" = 4 ]; then echo "xcaddy build failed 4 times; giving up" >&2; exit 1; '
    'fi;         echo "xcaddy build attempt $attempt failed (a module fetch or a '
    'checksum-database stream error); retrying in $((attempt * 20))s" >&2;         '
    'sleep $((attempt * 20));     done')


#: The same package-index failure in the pgbouncer image, which runs `apk upgrade && apk add`
#: with no pip. Its failure marker comes BEFORE the step text rather than after it, which is
#: why the pip-shaped pattern missed it: on 2026-09-19 it came back as "investigate" and cost a
#: hand investigation for a class this table already documented.
ALPINE_APK_NO_PIP = (
    'target pgbouncer: failed to solve: process "/bin/sh -c apk upgrade --no-cache     '
    '&& apk add --no-cache pgbouncer netcat-openbsd openssl" did not complete successfully: '
    'exit code: 1')

#: BuildKit ECHOES a RUN step when it starts. Matching the bare step text is how the Caddy
#: retry loop's own message made every container log look like a Caddy flake until 2026-09-16,
#: so the apk signature must require a real failure marker and this must NOT classify.
ALPINE_APK_ECHO_ONLY = '#8 [stage-1 3/7] RUN /bin/sh -c apk add --no-cache pgbouncer'

#: Run 43398751023, job 131796156715, lines 52-77 of its log, verbatim: the postgres service
#: container's three pulls, each failing at a layer fetch from Docker Hub's blob CDN with
#: `connection reset by peer`. The rerun passed unchanged. `--log-failed` puts the job and
#: step names in front of each line; the pattern reads neither.
DOCKERHUB_BLOB_FETCH = (
    '2026-11-13T09:08:56.9972890Z ##[command]/usr/bin/docker pull postgres:16-alpine@sha256:72187'
    '3c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea\n'
    '2026-11-13T09:08:57.5120203Z docker.io/library/postgres@sha256:721873c34ceb9f8d8fc265984940d'
    'c982404c105f19ad51be9fdc5970a6080ea: Pulling from library/postgres\n'
    '2026-11-13T09:08:57.6967387Z failed to copy: httpReadSeeker: failed open: failed to do reque'
    'st: Get "https://production.cloudfront.docker.com/registry-v2/docker/registry/v2/blobs/sha25'
    '6/81/81bd698b4594e751a3269e4dcd3e03a4a0ec0daf7b72e7aa1abd43cce9887542/data?Expires=179456393'
    '7&Signature=QG18MYVVpjvBF-wvAvwQn7vXRBVESAJJfhB0r~SOhReiKoDhBvPcUbBT4~sG7VhkspO8ObnXsR-~WsW7'
    'sFoJhENpwlZUP9QPr4uZI02lYc8D9QpEjUhnxkTqNNVCb4hgsnvG8ULT2rdFeFeNmUHECHHzxWs6IIH9qVnAFGkNLnXE'
    'Qg4pxp1WEr2Iyt6PDOSWRRJA8Xyj-L8NA5sNqSs3XhqBBj0AnP6V2MUT1tM1jcAY2twd~U7sGEDg5nQcgUOHUHKWmtPz'
    'r-Wqc90jIwe42RrbmDOMq3Akj2Ro9jnANIWkZY3L6oI6gXflf7TtvDWtSZH6pTR8UHESL1P3K-56tQ__&Key-Pair-Id'
    '=K31B9XRZB58O8Z": read tcp 10.1.0.125:45982->3.167.183.100:443: read: connection reset by pe'
    'er\n'
    '2026-11-13T09:08:57.7001225Z ##[warning]Docker pull failed with exit code 1, back off 9.743 '
    'seconds before retry.\n'
    '2026-11-13T09:09:07.4440224Z ##[command]/usr/bin/docker pull postgres:16-alpine@sha256:72187'
    '3c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea\n'
    '2026-11-13T09:09:07.9405637Z docker.io/library/postgres@sha256:721873c34ceb9f8d8fc265984940d'
    'c982404c105f19ad51be9fdc5970a6080ea: Pulling from library/postgres\n'
    '2026-11-13T09:09:08.1641011Z 509688edf37b: Pulling fs layer\n'
    '2026-11-13T09:09:08.1641637Z 6c25da34e03f: Pulling fs layer\n'
    '2026-11-13T09:09:08.1642014Z 81717818649a: Pulling fs layer\n'
    '2026-11-13T09:09:08.1642315Z 3ae6141cfd99: Pulling fs layer\n'
    '2026-11-13T09:09:08.1642584Z 210b280f9556: Pulling fs layer\n'
    '2026-11-13T09:09:08.1642886Z 1b7f9cd581ee: Pulling fs layer\n'
    '2026-11-13T09:09:08.1643197Z 25b77f59fd95: Pulling fs layer\n'
    '2026-11-13T09:09:08.1643522Z d8d21be4bf02: Pulling fs layer\n'
    '2026-11-13T09:09:08.1644552Z a88782f92806: Pulling fs layer\n'
    '2026-11-13T09:09:08.1644959Z 6117bd39f23f: Pulling fs layer\n'
    '2026-11-13T09:09:08.2603017Z 509688edf37b: Download complete\n'
    '2026-11-13T09:09:08.2606217Z 6c25da34e03f: Download complete\n'
    '2026-11-13T09:09:08.4021792Z e6b147246a89: Download complete\n'
    '2026-11-13T09:09:08.4023474Z 021b01ea4cc2: Download complete\n'
    '2026-11-13T09:09:08.4052937Z failed to copy: httpReadSeeker: failed open: failed to do reque'
    'st: Get "https://production.cloudfront.docker.com/registry-v2/docker/registry/v2/blobs/sha25'
    '6/3a/3ae6141cfd99b452b6681c53b7ad98794795232fd103f21aff66d2551310b767/data?Expires=179456394'
    '8&Signature=XVb9nlt7bOqRkprM0QmRn6SyieaJjbH2CfG8h~gUyk4sA4kQy8ddTVN5AJKpf6KUEzSaJ8HkJai2N-TU'
    'i7SDkE4EYzukFIC-9DCq6bfcP1eoI3xAvJSOL4SZcCCEs-fggCPoDFhfvZEuFnjtH7sjbD4CFVGh3eZYUDxwl4QMXD9m'
    'h5fDOpd0pog-tlimcZ3lZsmx1eDJHJU1W-chf2iabemXqLCYwYZ59HNhQ40t8G8HLfFGiHr8wx~DMwsCSPDdol-E3I~t'
    'sKy6AmraWPN4fu0mpL4bfkbUfwxZtN6mmwZdoNfOg~1mcP8sFRUWwNdwi-GiynCv1oI9zEEPSdYcJg__&Key-Pair-Id'
    '=K31B9XRZB58O8Z": read tcp 10.1.0.125:33338->3.167.183.62:443: read: connection reset by pee'
    'r\n'
    '2026-11-13T09:09:08.4064496Z ##[warning]Docker pull failed with exit code 1, back off 1.387 '
    'seconds before retry.\n'
    '2026-11-13T09:09:09.7940022Z ##[command]/usr/bin/docker pull postgres:16-alpine@sha256:72187'
    '3c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea\n'
    '2026-11-13T09:09:10.2114860Z docker.io/library/postgres@sha256:721873c34ceb9f8d8fc265984940d'
    'c982404c105f19ad51be9fdc5970a6080ea: Pulling from library/postgres\n'
    '2026-11-13T09:09:10.3857845Z failed to copy: httpReadSeeker: failed open: failed to do reque'
    'st: Get "https://production.cloudfront.docker.com/registry-v2/docker/registry/v2/blobs/sha25'
    '6/81/81bd698b4594e751a3269e4dcd3e03a4a0ec0daf7b72e7aa1abd43cce9887542/data?Expires=179456395'
    '0&Signature=PylET2tRh2TOON64W5d68rbMQMHsN4LzjKfEjqfs2zsl8DXUXMI1CWvhcO7ik8JE0b6VvWLBi6dpShvB'
    'UznMm0qqe5aP0QqZiEhjhhjbxgUhITSbTKKoMcExq4bTnfteizGe3-eDJMvdhHHSBzdA2GVbtQ0wPDJ1cXFwOPFpWYjk'
    'JZy7s-bXcvyZpyQjFpyfYYnoWIhJsI94XORRMJUHH70nuuCN8~1ktxdL-dgy~Jp0rypz~KB-u3seAk5UfmQdH2Ma9b9X'
    '07Igzr7GbhyQ8A5UXcWmjnlGhCPENNfxa9IQFwF6B8tplXSoPvxndpdV7hCsD3coxbnlMAJBV9Pk0A__&Key-Pair-Id'
    '=K31B9XRZB58O8Z": read tcp 10.1.0.125:33574->3.167.183.100:443: read: connection reset by pe'
    'er\n'
    '2026-11-13T09:09:10.3943135Z ##[error]Docker pull failed with exit code 1')

#: Job 135639532621 (2026-11-19, procedure drill shard 3 of 6), as its log has it: an apt-get update
#: that listed packages.microsoft.com and no Ubuntu archive, then the install that found no package.
APT_NO_UBUNTU_SOURCES = (
    '2026-11-19T14:44:05.8405241Z ##[endgroup]\n'
    '2026-11-19T14:44:05.9755670Z Get:1 https://packages.microsoft.com/ubuntu/26.04/prod resolute InRelease [3964 B]\n'
    '2026-11-19T14:44:06.1237905Z Get:2 https://packages.microsoft.com/ubuntu/26.04/prod resolute/main arm64 Packages [151 kB]\n'
    '2026-11-19T14:44:06.1758382Z Get:3 https://packages.microsoft.com/ubuntu/26.04/prod resolute/main amd64 Packages [165 kB]\n'
    '2026-11-19T14:44:07.0107126Z Fetched 320 kB in 0s (1071 kB/s)\n'
    '2026-11-19T14:44:07.0367531Z Reading package lists...\n'
    '2026-11-19T14:44:07.0482480Z Reading package lists...\n'
    '2026-11-19T14:44:07.0575606Z Building dependency tree...\n'
    '2026-11-19T14:44:07.0580007Z Reading state information...\n'
    '2026-11-19T14:44:07.0597576Z E: Unable to locate package age\n'
    '2026-11-19T14:44:07.0614722Z ##[error]Process completed with exit code 100.')

#: Run 44565122170's failing line (2026-11-19, the eudi-issuer canary job), as the lab fetch now writes
#: it: the same 429 with the URL it was fetching.
GITHUB_RAW_RATE_LIMIT = (
    '2026-11-19T16:21:41.5824411Z could not fetch https://raw.githubusercontent.com/eu-digital-identity-'
    'wallet/eudi-srv-pid-issuer/9177177071157b20724b04eed619049e40679bbb/docker-compose/docker-compose.yaml: '
    'HTTP Error 429: Too Many Requests\n'
    '2026-11-19T16:21:41.6324557Z ##[error]Process completed with exit code 1.')

#: Run 46782916451, job 143125439829 (2026-12-02, the wallet canary's EUDI OpenID4VP library lane), the
#: end of its Gradle failure as the job's log gives it; the run's attempt 2 passed.
GRADLE_PORTAL_KOTLIN_BOM = (
    "2026-12-02T00:55:49.7139366Z > Could not resolve all artifacts for configuration 'classpath'.\n"
    "2026-12-02T00:55:49.7142839Z    > Could not resolve org.jetbrains.kotlin:kotlin-gradle-plugin:2.4.21.\n"
    "2026-12-02T00:55:49.7149069Z       > Could not resolve org.jetbrains.kotlin:kotlin-gradle-plugin:2.4.21.\n"
    "2026-12-02T00:55:49.7153027Z          > Could not parse POM https://plugins.gradle.org/m2/org/jetbrains/"
    "kotlin/kotlin-gradle-plugin/2.4.21/kotlin-gradle-plugin-2.4.21.pom\n"
    "2026-12-02T00:55:49.7154061Z             > Could not find org.jetbrains.kotlin:kotlin-gradle-plugins-bom:2.4.21.\n"
    "2026-12-02T00:55:49.7154666Z               Searched in the following locations:\n"
    "2026-12-02T00:55:49.7155343Z                 - https://plugins.gradle.org/m2/org/jetbrains/kotlin/"
    "kotlin-gradle-plugins-bom/2.4.21/kotlin-gradle-plugins-bom-2.4.21.pom\n"
    "2026-12-02T00:55:49.7155827Z \n"
    "2026-12-02T00:55:49.7155939Z * Try:\n"
    "2026-12-02T00:55:49.7159333Z BUILD FAILED in 14s\n"
    "2026-12-02T00:55:49.9314842Z ##[error]Process completed with exit code 1.")

#: Run 44569876571 (2026-11-19, Pages on main), its deploy step as gh run view --log-failed gives it:
#: attempt 1, the artifact not listed yet, and attempt 2, the re-run that then held two.
_PAGES_STEP = ('Redirect the old GitHub Pages address to the project site\tRun actions/deploy-pages@'
               '368f82528645a54fb793d4d04e342629a3f51346\t')
PAGES_ARTIFACT_NOT_LISTED = "\n".join(_PAGES_STEP + line for line in (
    '2026-11-19T16:48:23.9820646Z Fetching artifact metadata for "github-pages" in this workflow run',
    '2026-11-19T16:48:24.2126367Z Found 0 artifact(s)',
    '2026-11-19T16:48:24.2146385Z ##[error]Fetching artifact metadata failed. Is githubstatus.com reporting '
    'issues with API requests, Pages, or Actions? Please re-run the deployment at a later time.',
    '2026-11-19T16:48:24.3963336Z ##[error]Error: No artifacts named "github-pages" were found for this '
    'workflow run. Ensure artifacts are uploaded with actions/upload-artifact@v4 or later.'))
PAGES_ARTIFACT_TWICE = "\n".join(_PAGES_STEP + line for line in (
    '2026-11-19T17:13:51.0797557Z Fetching artifact metadata for "github-pages" in this workflow run',
    '2026-11-19T17:13:51.3378062Z Found 2 artifact(s)',
    '2026-11-19T17:13:51.3403523Z ##[error]Fetching artifact metadata failed. Is githubstatus.com reporting '
    'issues with API requests, Pages, or Actions? Please re-run the deployment at a later time.',
    '2026-11-19T17:13:51.5043395Z ##[error]Error: Multiple artifacts named "github-pages" were unexpectedly '
    'found for this workflow run. Artifact count is 2.'))

#: A Pages run since #629, as gh run view gives it. The attempts run with continue-on-error, so
#: --log-failed holds only the last step (run 45674121986: 19 lines, all of them its own), and the
#: attempts' lines are in the whole log (gh run view --log: job, step, line). Shapes from run
#: 45673317681 (attempts 1 and 2 not listed, attempt 3 deployed) and run 45674121986 (drill=all); the
#: job and step columns are as gh run view --log printed them for those runs and for 45674839399.
_PAGES_JOB = 'Redirect the old GitHub Pages address to the project site'
PAGES_LAST_STEP_FAILED = "\n".join("%s\tExactly one attempt deployed\t%s" % (_PAGES_JOB, line) for line in (
    '2026-11-25T18:23:58.4303339Z ##[error]0 of the deploy attempts succeeded (outcomes: failure, failure, '
    'failure); exactly one must. When each attempt\'s log says no artifact named github-pages was found, '
    'GitHub never listed this run\'s upload: start a fresh Pages run (Run workflow), not a re-run.',
    '2026-11-25T18:23:58.4307842Z ##[error]Process completed with exit code 1.'))
_NOT_LISTED = (
    '2026-11-25T18:17:47.0876026Z Fetching artifact metadata for "github-pages" in this workflow run',
    '2026-11-25T18:17:47.2877116Z Found 0 artifact(s)',
    '2026-11-25T18:17:47.2894993Z ##[error]Fetching artifact metadata failed. Is githubstatus.com reporting '
    'issues with API requests, Pages, or Actions? Please re-run the deployment at a later time.',
    '2026-11-25T18:17:47.3960051Z ##[error]Error: No artifacts named "github-pages" were found for this '
    'workflow run. Ensure artifacts are uploaded with actions/upload-artifact@v4 or later.')
_TWICE = (
    '2026-11-19T17:13:51.0797557Z Fetching artifact metadata for "github-pages" in this workflow run',
    '2026-11-19T17:13:51.3378062Z Found 2 artifact(s)',
    '2026-11-19T17:13:51.3403523Z ##[error]Fetching artifact metadata failed. Is githubstatus.com reporting '
    'issues with API requests, Pages, or Actions? Please re-run the deployment at a later time.',
    '2026-11-19T17:13:51.5043395Z ##[error]Error: Multiple artifacts named "github-pages" were unexpectedly '
    'found for this workflow run. Artifact count is 2.')
_DEPLOYED = (
    '2026-11-25T18:18:18.9265178Z Fetching artifact metadata for "github-pages" in this workflow run',
    '2026-11-25T18:18:19.0997130Z Found 1 artifact(s)',
    '2026-11-25T18:18:20.2609930Z Created deployment for afb70eb0bcd19a57695e9371fbb7d0ca170a9e18, ID: '
    'afb70eb0bcd19a57695e9371fbb7d0ca170a9e18',
    '2026-11-25T18:18:24.7120628Z Reported success!')
_DRILL = (
    '2026-11-25T18:23:23.0477939Z Fetching artifact metadata for "drill-no-such-artifact" in this workflow run',
    '2026-11-25T18:23:23.1713717Z Found 1 artifact(s)',
    '2026-11-25T18:23:23.1740709Z ##[error]Fetching artifact metadata failed. Is githubstatus.com reporting '
    'issues with API requests, Pages, or Actions? Please re-run the deployment at a later time.',
    '2026-11-25T18:23:23.3611298Z ##[error]Error: No artifacts named "drill-no-such-artifact" were found for '
    'this workflow run. Ensure artifacts are uploaded with actions/upload-artifact@v4 or later.')
#: Made up for the test: every attempt fails on a known flake that a re-run would answer, which a
#: Pages run must never be told (a re-run uploads a second github-pages artifact).
_NETWORK = (
    '2026-11-25T18:17:48.2547920Z Fetching artifact metadata for "github-pages" in this workflow run',
    '2026-11-25T18:17:48.4466739Z curl: (56) Recv failure: Connection reset by peer')
#: Made up for the test: an attempt that fails on something other than the listing.
_FORBIDDEN = (
    '2026-11-25T18:17:48.2547920Z Fetching artifact metadata for "github-pages" in this workflow run',
    '2026-11-25T18:17:48.4466739Z ##[error]Error: HttpError: Resource not accessible by integration')


def pages_full_log(*attempts):
    """The whole log of a Pages run whose deploy attempts printed these lines, one tuple each."""
    rows = ["%s\tRun actions/upload-pages-artifact@fc324d3547104276b827a68afc52ff2a11cc49c9\t"
            "2026-11-25T18:17:46.7471064Z Artifact github-pages successfully finalized." % _PAGES_JOB]
    for n, lines in enumerate(attempts, 1):
        rows += ["%s\tDeploy, attempt %d\t%s" % (_PAGES_JOB, n, line) for line in lines]
    rows += PAGES_LAST_STEP_FAILED.split("\n")
    return "\n".join(rows)


class FlakeClassifierTests(unittest.TestCase):
    def test_the_alpine_apk_layer_is_a_known_flake(self):
        verdict, name, advice = ship.classify_failure_log(ALPINE_PIP)
        self.assertEqual((verdict, name), ("flake", "alpine-apk-layer"))
        self.assertIn("docker build --no-cache", advice,
                      "the advice must say how to CONFIRM it is a flake, not just assert it")

    def test_the_apk_layer_classifies_in_an_image_that_does_not_pip(self):
        """The signature was scoped to the image somebody was looking at.

        It required `apk add ... pip3 install`, which is the postgres image's layer. The
        pgbouncer image installs no Python, so an identical package-index failure returned
        "investigate"."""
        verdict, name, _advice = ship.classify_failure_log(ALPINE_APK_NO_PIP)
        self.assertEqual((verdict, name), ("flake", "alpine-apk-layer"))

    def test_a_buildkit_echo_of_an_apk_step_is_not_a_flake(self):
        verdict, name, _advice = ship.classify_failure_log(ALPINE_APK_ECHO_ONLY)
        self.assertNotEqual(name, "alpine-apk-layer",
                            "BuildKit echoes a RUN step when it starts; classifying on the "
                            "step text rather than on a failure marker is how the Caddy "
                            "signature matched every container log until 2026-09-16")

    def test_a_curl_network_error_in_a_package_stage_is_a_known_flake(self):
        """Run 35510591888: the Linux server install job exited 35 on a commit that touched
        one drill script and nothing that job runs. Underneath was a TLS reset from a CDN
        during the Rocky Linux package stage."""
        verdict, name, advice = ship.classify_failure_log(
            "Importing GPG key 0x350D275D:\n"
            "curl: (35) OpenSSL SSL_connect: Connection reset by peer in connection to "
            "download.docker.com:443\n"
            "##[error]Process completed with exit code 35.\n")
        self.assertEqual((verdict, name), ("flake", "transient-fetch-network"))
        self.assertIn("rerun", advice)

    def test_a_tool_download_timeout_is_the_same_flake(self):
        """Run 35516415530, hours after the signature was written: the formal-specs step
        fetches tla2tools from github.com and curl timed out. Different host, different step,
        different curl code. A signature naming download.docker.com would have missed it."""
        verdict, name, _advice = ship.classify_failure_log(
            "curl: (28) Failed to connect to github.com port 443 after 135276 ms: "
            "Couldn't connect to server\ntla drill could not fetch tla2tools v1.7.4\n"
            "##[error]Process completed with exit code 3.\n")
        self.assertEqual((verdict, name), ("flake", "transient-fetch-network"))

    def test_the_curl_signature_is_not_scoped_to_one_host(self):
        """The alpine-apk entry above is here because a signature written for the image
        somebody was looking at missed the identical failure in a sibling. Every package
        stage in this tree fetches over curl from somewhere."""
        verdict, name, _advice = ship.classify_failure_log(
            "curl: (6) Could not resolve host: deb.debian.org\n")
        self.assertEqual((verdict, name), ("flake", "transient-fetch-network"))

    def test_an_http_error_from_curl_is_not_a_flake(self):
        """`curl: (22)` is a 4xx under --fail: a URL that moved or a credential that
        expired. Rerunning that fails forever, which is the whole distinction this table
        draws."""
        for line in ("curl: (22) The requested URL returned error: 404\n",
                     "curl: (22) The requested URL returned error: 403 Forbidden\n"):
            with self.subTest(line=line):
                _verdict, name, _advice = ship.classify_failure_log(line)
                self.assertNotEqual(name, "transient-fetch-network",
                                    "an HTTP status is not a dropped connection")

    def test_a_registry_5xx_during_a_pull_is_a_known_flake(self):
        """Run 35473066452: `docker compose up` got a 502 and created nothing.

        The commit touched two Markdown files under lab/strategy/. The commit after it,
        carrying the same content plus a package change, passed the same job.
        """
        for line in ("pg-router Error received unexpected HTTP status: 502 Bad Gateway",
                     "Error response from daemon: received unexpected HTTP status: 502 Bad Gateway",
                     "received unexpected HTTP status: 503 Service Unavailable"):
            with self.subTest(line=line[:40]):
                verdict, name, advice = ship.classify_failure_log(line)
                self.assertEqual((verdict, name), ("flake", "registry-5xx"))
                self.assertIn("rerun", advice)

    def test_a_missing_container_alone_is_not_a_registry_flake(self):
        """The signature is anchored on the HTTP status, not on the daemon's error prefix.

        `Error response from daemon:` also prefixes `No such container`, which is what a
        genuinely dead service prints. Matching the prefix would have classified every one
        of those as a registry flake and told the reader to rerun."""
        verdict, name, _advice = ship.classify_failure_log(
            "Error response from daemon: No such container: polaris-postgres")
        self.assertNotEqual(name, "registry-5xx",
                            "a container that is absent for any other reason must not be "
                            "answered 'known flake, rerun'")

    def test_a_registry_4xx_is_not_this_flake(self):
        """A definite answer from a registry that is up. Rerunning never clears it."""
        verdict, name, _advice = ship.classify_failure_log(
            "pull access denied for polaris/nope, repository does not exist")
        self.assertNotEqual(name, "registry-5xx")

    def test_a_docker_hub_rate_limit_is_a_known_flake(self):
        """Runs 37988431584 and 37988697783: every image build died on Docker Hub's 429.

        The BuildKit line is copied from the log; the daemon line is how `docker pull` and
        `docker compose` print the same refusal. Before the signature both said
        'investigate'."""
        for line in (
                "ERROR: failed to build: failed to solve: failed to copy: httpReadSeeker: failed "
                "open: unexpected status code https://registry-1.docker.io/v2/library/postgres/"
                "manifests/sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea"
                ": 429 Too Many Requests - Server message: toomanyrequests: You have reached your "
                "unauthenticated pull rate limit. https://www.docker.com/increase-rate-limit",
                "Error response from daemon: toomanyrequests: You have reached your "
                "unauthenticated pull rate limit. https://www.docker.com/increase-rate-limit",
                # An authenticated account's own limit: the same flake, another remedy.
                "Error response from daemon: toomanyrequests: You have reached your pull rate "
                "limit as 'polarisbot': 0123abcd. You may increase the limit by upgrading. "
                "https://www.docker.com/increase-rate-limit"):
            with self.subTest(line=line[60:100]):
                verdict, name, advice = ship.classify_failure_log(line)
                self.assertEqual((verdict, name), ("flake", "dockerhub-rate-limit"))
                self.assertIn("wait, then rerun", advice)
                self.assertIn("docker login", advice)
                self.assertIn("higher tier", advice)

    def test_a_removed_image_beats_the_rate_limit(self):
        """A log carrying both answers is the definite one: registry-removal, not a flake.

        One job's 429 must not turn another job's removed image into "wait and rerun"."""
        verdict, name, _advice = ship.classify_failure_log(
            "Error response from daemon: toomanyrequests: You have reached your "
            "unauthenticated pull rate limit. https://www.docker.com/increase-rate-limit\n"
            "pull access denied for minio/minio, repository does not exist or may require "
            "'docker login'")
        self.assertEqual((verdict, name), ("upstream", "registry-removal"))

    def test_a_reset_fetching_a_docker_hub_blob_is_a_known_flake(self):
        """Run 43398751023: three pulls of the postgres service image, each reset at a layer
        fetch from the blob CDN. Before the signature it said 'investigate'."""
        verdict, name, advice = ship.classify_failure_log(DOCKERHUB_BLOB_FETCH)
        self.assertEqual((verdict, name), ("flake", "dockerhub-blob-fetch"))
        self.assertIn("rerun the failed jobs once", advice)
        self.assertIn("do not rerun again", advice)

    def test_a_blob_fetch_timeout_is_the_same_flake(self):
        """The two other transport endings, on the run's own Get line: a dial that timed out,
        and a TLS handshake that did not finish."""
        line = [entry for entry in DOCKERHUB_BLOB_FETCH.split("\n") if "production.cloudfront" in entry][0]
        get = line[:line.index('": read tcp')]
        for ending in ('": dial tcp 3.167.183.100:443: i/o timeout',
                       '": net/http: TLS handshake timeout'):
            with self.subTest(ending=ending[-21:]):
                self.assertEqual(ship.classify_failure_log(get + ending)[:2], ("flake", "dockerhub-blob-fetch"))

    def test_the_wrapper_line_alone_is_not_this_flake(self):
        """GitHub prints `Docker pull failed with exit code 1` for every failed service pull, a
        removed image's included. The wrapper says nothing about why."""
        wrappers = "\n".join(entry for entry in DOCKERHUB_BLOB_FETCH.split("\n") if "Docker pull failed" in entry)
        self.assertEqual(wrappers.count("Docker pull failed"), 3, "the premise: the run's three wrapper lines")
        self.assertEqual(ship.classify_failure_log(wrappers), ("investigate", None, None))

    def test_a_blob_fetch_that_got_an_http_status_is_not_this_flake(self):
        """An answer from the CDN is not a dropped connection, and the same Get to another host
        is not Docker Hub's blob store."""
        line = [entry for entry in DOCKERHUB_BLOB_FETCH.split("\n") if "production.cloudfront" in entry][0]
        get = line[:line.index('": read tcp')]
        for log in (get + '": 403 Forbidden',
                    get.replace("production.cloudfront.docker.com", "objects.githubusercontent.com")
                    + '": read tcp 10.1.0.125:45982->3.167.183.100:443: read: connection reset by peer'):
            with self.subTest(log=log[-30:]):
                self.assertNotEqual(ship.classify_failure_log(log)[1], "dockerhub-blob-fetch")

    def test_the_wrapper_with_a_removed_image_is_registry_removal(self):
        verdict, name, _advice = ship.classify_failure_log(
            "2026-11-13T09:08:57.6967387Z Error response from daemon: pull access denied for "
            "polaris/nope, repository does not exist or may require 'docker login': denied: "
            "requested access to the resource is denied\n"
            "2026-11-13T09:09:10.3943135Z ##[error]Docker pull failed with exit code 1")
        self.assertEqual((verdict, name), ("upstream", "registry-removal"))

    def test_a_removed_image_beats_a_blob_fetch_reset_in_the_same_log(self):
        """One job's reset must not turn another job's removed image into 'rerun', whichever
        comes first in the log."""
        removed = ("pull access denied for minio/minio, repository does not exist or may require "
                   "'docker login'")
        for label, log in (("reset first", DOCKERHUB_BLOB_FETCH + "\n" + removed),
                           ("reset last", removed + "\n" + DOCKERHUB_BLOB_FETCH)):
            with self.subTest(label):
                self.assertEqual(ship.classify_failure_log(log)[:2], ("upstream", "registry-removal"))

    def test_the_apt_index_flake_still_classifies(self):
        for line in ("E: Failed to fetch http://azure.archive.ubuntu.com",
                     "Hash Sum mismatch",
                     "Some index files failed to download"):
            with self.subTest(line=line[:30]):
                self.assertEqual(ship.classify_failure_log(line)[1], "apt-index")

    def test_an_apt_update_with_no_ubuntu_archive_is_a_known_flake(self):
        verdict, name, advice = ship.classify_failure_log(APT_NO_UBUNTU_SOURCES)
        self.assertEqual((verdict, name), ("flake", "apt-no-ubuntu-sources"))
        self.assertIn("rerun", advice)
        prefixed = "\n".join("procedure drill (3/6)\tInstall\t" + line
                             for line in APT_NO_UBUNTU_SOURCES.split("\n"))
        self.assertEqual(ship.classify_failure_log(prefixed)[1], "apt-no-ubuntu-sources",
                         "as gh run view --log-failed prefixes each line")

    def test_a_missing_package_on_a_runner_with_an_ubuntu_archive_is_investigated(self):
        """The same block with an Ubuntu archive among its index lines, first or after the
        Microsoft ones, is a package that does not exist, which no rerun clears; and the
        install's line alone says nothing about the update."""
        ubuntu = '2026-11-19T14:44:05.9000000Z Hit:%d http://azure.archive.ubuntu.com/ubuntu resolute InRelease\n'
        lines = APT_NO_UBUNTU_SOURCES.split("\n")
        first = "\n".join([lines[0], ubuntu.rstrip("\n") % 1] + lines[1:])
        after = "\n".join(lines[:4] + [ubuntu.rstrip("\n") % 4] + lines[4:])
        alone = "\n".join(lines[-2:])
        for label, log in (("ubuntu first", first), ("ubuntu after", after), ("install alone", alone)):
            with self.subTest(label):
                self.assertEqual(ship.classify_failure_log(log), ("investigate", None, None))

    def test_a_429_from_raw_githubusercontent_is_a_known_flake(self):
        verdict, name, advice = ship.classify_failure_log(GITHUB_RAW_RATE_LIMIT)
        self.assertEqual((verdict, name), ("flake", "github-raw-rate-limit"))
        self.assertIn("rerun", advice)

    def test_a_429_from_another_host_or_with_no_url_is_investigated(self):
        """The verifier under test answers 429 too (its control endpoint at capacity), and a
        traceback from a script read from stdin names no URL."""
        for label, log in (
                ("another host", GITHUB_RAW_RATE_LIMIT.replace("raw.githubusercontent.com", "127.0.0.1:9443")),
                ("404 from the same host", GITHUB_RAW_RATE_LIMIT.replace("HTTP Error 429: Too Many Requests",
                                                                          "HTTP Error 404: Not Found")),
                ("traceback without the URL", "urllib.error.HTTPError: HTTP Error 429: Too Many Requests")):
            with self.subTest(label):
                self.assertEqual(ship.classify_failure_log(log), ("investigate", None, None))

    def test_the_plugin_portal_missing_the_kotlin_bom_is_a_known_flake(self):
        """As the job's log gives it, and as gh run view --log-failed gives it (job and step first)."""
        failed = "\n".join("The EUDI OpenID4VP library presents to polaris-oid4vp from PyPI\tRun the lane\t" + line
                           for line in GRADLE_PORTAL_KOTLIN_BOM.split("\n"))
        for label, log in (("job log", GRADLE_PORTAL_KOTLIN_BOM), ("--log-failed", failed)):
            with self.subTest(label):
                verdict, name, advice = ship.classify_failure_log(log)
                self.assertEqual((verdict, name), ("flake", "gradle-portal-kotlin-bom"))
                self.assertIn("rerun", advice)

    def test_another_artifact_or_another_repository_is_investigated(self):
        """Another artifact the portal lacks may not exist at all; the BOM missing from a repository the
        build names, alone or beside the portal, is not the portal's lag; and the miss without the
        locations Gradle searched says nothing about where it looked."""
        portal = "https://plugins.gradle.org/m2/org/jetbrains/kotlin/kotlin-gradle-plugins-bom/"
        central = "https://repo.maven.apache.org/maven2/org/jetbrains/kotlin/kotlin-gradle-plugins-bom/"
        location = ("2026-12-02T00:55:49.7155343Z                 - " + portal
                    + "2.4.21/kotlin-gradle-plugins-bom-2.4.21.pom\n")
        for label, log in (
                ("another artifact", GRADLE_PORTAL_KOTLIN_BOM.replace("kotlin-gradle-plugins-bom", "kotlin-stdlib-bom")),
                ("another repository", GRADLE_PORTAL_KOTLIN_BOM.replace(portal, central)),
                ("the portal and another repository", GRADLE_PORTAL_KOTLIN_BOM.replace(
                    location, location + location.replace(portal, central))),
                ("no locations", GRADLE_PORTAL_KOTLIN_BOM.replace(
                    "2026-12-02T00:55:49.7154666Z               Searched in the following locations:\n" + location, ""))):
            with self.subTest(label):
                self.assertEqual(ship.classify_failure_log(log), ("investigate", None, None))

    def test_a_pages_artifact_not_listed_or_held_twice_is_a_known_flake(self):
        for log, want in ((PAGES_ARTIFACT_NOT_LISTED, "pages-artifact-not-listed"),
                          (PAGES_ARTIFACT_TWICE, "pages-artifact-twice")):
            with self.subTest(want):
                verdict, name, advice = ship.classify_failure_log(log)
                self.assertEqual((verdict, name), ("flake", want))
                self.assertIn("fresh run", advice)
                self.assertIn(name, ship.FRESH_RUN_FLAKES)

    def test_a_missing_pages_artifact_without_the_empty_listing_or_of_another_name_is_investigated(self):
        """The error line alone does not say the upload passed and was not listed yet; a deploy of
        another artifact name is not this workflow's."""
        lines = PAGES_ARTIFACT_NOT_LISTED.split("\n")
        for label, log in (
                ("the error alone", lines[-1]),
                ("a listing of one", PAGES_ARTIFACT_NOT_LISTED.replace("Found 0 artifact(s)", "Found 1 artifact(s)")),
                ("another name, twice", PAGES_ARTIFACT_TWICE.replace('named "github-pages"', 'named "site"'))):
            with self.subTest(label):
                self.assertEqual(ship.classify_failure_log(log), ("investigate", None, None))

    def test_the_caddy_module_proxy_flake_still_classifies(self):
        self.assertEqual(
            ship.classify_failure_log("verifying sum.golang.org: stream error")[1],
            "caddy-module-proxy")

    def test_the_buildkit_frontend_timeout_is_a_known_flake(self):
        verdict, name, advice = ship.classify_failure_log(BUILDKIT_FRONTEND)
        self.assertEqual((verdict, name), ("flake", "buildkit-frontend"))
        self.assertIn("rerun", advice)

    def test_an_empty_compose_config_in_the_rolling_preflight_is_a_known_flake(self):
        verdict, name, advice = ship.classify_failure_log(COMPOSE_CONFIG_EMPTY)
        self.assertEqual((verdict, name), ("flake", "compose-config-empty"))
        self.assertIn("boot step", advice,
                      "the advice must say what to CONFIRM before calling it a flake")
        self.assertIn("rerun", advice)

    def test_the_drill_refusing_an_unhealthy_edge_is_still_investigated(self):
        """The preflight has two refusals. Only the compose-config one has been chased; the
        other is the edge not answering, which nobody has shown to be transient."""
        verdict, name, _ = ship.classify_failure_log(
            "Rolling deploy under traffic drops zero requests (blue-green profile + control)\t"
            "Rolling deploy under traffic, then the negative control\t"
            "2026-09-16T14:55:06.8123496Z ##[error]edge not healthy before the drill")
        self.assertEqual((verdict, name), ("investigate", None))

    def test_a_registry_REMOVAL_is_not_read_as_a_frontend_timeout(self):
        """The two look alike and the advice is opposite: rerunning clears a registry that
        did not answer and never clears a repository that is gone."""
        verdict, name, _ = ship.classify_failure_log(
            "ERROR: pull access denied for minio/minio, repository does not exist or may "
            "require 'docker login'")
        self.assertEqual((verdict, name), ("upstream", "registry-removal"))

    def test_a_real_failure_is_not_excused_as_a_flake(self):
        # The direction that matters most. A classifier that called real failures flakes
        # would turn a red build into a rerun loop, and the defect would ship.
        for line in ("AssertionError: the drill found a defect",
                     "✗ [some_check] the tree does not hold",
                     "FAIL: at least one case did not hold",
                     "psycopg2.errors.CheckViolation: token has zero active signatures",
                     "ModuleNotFoundError: No module named 'cbor2'"):
            with self.subTest(line=line[:30]):
                self.assertEqual(ship.classify_failure_log(line)[0], "investigate")

    def test_an_empty_log_is_not_a_flake(self):
        self.assertEqual(ship.classify_failure_log("")[0], "investigate")

    def test_a_pip_requirement_set_with_no_solution_is_upstream_not_a_flake(self):
        """pip has ANSWERED: these versions cannot be installed together. Rerunning cannot
        change that, so the verdict must not be the one that says to rerun."""
        verdict, name, advice = ship.classify_failure_log(PIP_RESOLUTION_IMPOSSIBLE)
        self.assertEqual((verdict, name), ("upstream", "pip-resolution-impossible"))
        self.assertIn("dependabot", advice.lower(),
                      "a bot-proposed bump comes back unless the bound is recorded; say so")

    def test_the_caddy_retry_loop_being_PRINTED_is_not_the_caddy_flake(self):
        """BuildKit echoes a RUN step's command text when the step starts, and this one
        contains the retry loop's own words "checksum-database stream error". Reading that as
        the flake made every container log in the tree look transient, which is how a hard
        dependency conflict was answered "rerun the failed jobs"."""
        verdict, name, _ = ship.classify_failure_log(CADDY_RETRY_LOOP_ECHO)
        self.assertEqual((verdict, name), ("investigate", None))

    def test_a_definite_failure_beats_a_flake_signature_in_the_same_log(self):
        """The failure that made this matter. A CI run is many jobs in one log: one job can
        hit a real network flake while another hits something no rerun will fix. The definite
        answer has to win whichever order they appear in, or the verdict is decided by which
        job happened to run first."""
        for label, log in (
                ("flake first", CADDY_RETRY_LOOP_ECHO + "\nsum.golang.org: stream error\n"
                                + PIP_RESOLUTION_IMPOSSIBLE),
                ("flake last", PIP_RESOLUTION_IMPOSSIBLE
                               + "\nsum.golang.org: stream error\n" + CADDY_RETRY_LOOP_ECHO)):
            with self.subTest(label):
                verdict, name, _ = ship.classify_failure_log(log)
                self.assertEqual((verdict, name), ("upstream", "pip-resolution-impossible"))

    def test_every_upstream_signature_says_not_to_rerun(self):
        """The whole point of the second table: its advice is the opposite of a flake's. A
        signature that landed here without saying so would read as a flake to the reader."""
        for name, pattern, advice in ship.UPSTREAM_SIGNATURES:
            with self.subTest(name=name):
                self.assertTrue(pattern, "%s has no pattern" % name)
                self.assertGreater(len(advice), 30, "%s: advice must say what to DO" % name)
                self.assertRegex(
                    advice, r"(?i)NOT a flake|will not clear|do not rerun",
                    "%s: say plainly that rerunning cannot help" % name)

    def test_every_signature_carries_advice(self):
        for name, pattern, advice in ship.FLAKE_SIGNATURES:
            with self.subTest(name=name):
                self.assertTrue(pattern, "%s has no pattern" % name)
                self.assertGreater(len(advice), 30,
                                   "%s: advice must say what to DO, not name the flake" % name)
                if name in ship.FRESH_RUN_FLAKES:
                    self.assertIn("fresh run", advice.lower(),
                                  "%s: its remedy is a fresh run; say so" % name)
                else:
                    self.assertIn("rerun", advice.lower(),
                                  "%s: a flake's advice is to rerun; say so" % name)
        self.assertTrue(ship.FRESH_RUN_FLAKES <= {name for name, _, _ in ship.FLAKE_SIGNATURES},
                        "a fresh-run flake that is not a signature names nothing")


class TriageHonestyTests(unittest.TestCase):
    """The verdict a tool gives when it could not look at anything."""

    def test_triage_distinguishes_no_log_from_nothing_found(self):
        # gh refuses --log-failed while any job in the run is still going, so a run whose
        # failure has already landed returns a refusal string rather than a log. Reporting
        # "investigate (no known flake signature matched)" over that reads as a considered
        # verdict about evidence nobody saw.
        with open(os.path.join(_HERE, "polaris-ship.py")) as fh:
            source = fh.read()
        self.assertIn("still in progress", source,
                      "triage must recognise gh's refusal to hand over a log")
        self.assertIn("UNKNOWN, no log to read yet", source,
                      "and say so, rather than reporting a conclusion it did not reach")
        triage = source.split("def triage")[1]
        unknown_at = triage.find("UNKNOWN, no log to read yet")
        classify_at = triage.find("classify_failure_log(log)")
        self.assertGreater(classify_at, 0)
        self.assertLess(unknown_at, classify_at,
                        "the no-log case must be handled BEFORE classification, or the "
                        "classifier runs over a refusal string and reports on it")

    def _triage_with(self, jobs, log, annotations):
        """triage() against a stand-in for gh: the run's jobs, the failed-job log, annotations
        (one list for every job, or a dict of each job's own by its databaseId)."""
        import io
        import json
        from unittest import mock
        calls = []

        def fake_gh(*args):
            calls.append(args)
            if args[:2] == ("run", "view"):
                return json.dumps(jobs)
            if args[0] == "api" and args[1].endswith("/annotations"):
                if isinstance(annotations, dict):
                    return json.dumps(annotations[int(args[1].split("/")[-2])])
                return json.dumps(annotations)
            raise AssertionError("unexpected gh call %r" % (args,))
        out = io.StringIO()
        with mock.patch.object(ship, "_gh", fake_gh), \
                mock.patch.object(ship.subprocess, "run", return_value=mock.Mock(stdout=log)):
            rc = ship.triage("123", out=out)
        return rc, out.getvalue(), calls

    def test_a_job_that_never_got_a_runner_is_named_not_left_unknown(self):
        # Run 36712294233, 2026-09-30: finished, one job failed without ever starting, no log.
        jobs = {"conclusion": "failure", "jobs": [
            {"name": "Full prod compose", "conclusion": "failure", "steps": [], "databaseId": 9}]}
        note = [{"message": "The job was not started because it repeatedly failed to be "
                            "acquired (5 attempts)."}]
        rc, text, _ = self._triage_with(jobs, "", note)
        self.assertIn("known flake [runner-not-acquired]", text)
        self.assertIn("gh run rerun 123 --failed", text)
        self.assertEqual(rc, 0)

    def test_a_job_whose_runner_was_lost_is_named_not_left_unknown(self):
        # Run 44682384966, attempt 1, 2026-11-20 (PR #583): the HA failover drill had started, so
        # it has steps; GitHub lost its runner, `--log-failed` printed nothing to stdout ("log not
        # found: 136108679515" on stderr), and the reason was only the check run's annotation.
        jobs = {"conclusion": "failure", "jobs": [
            {"name": "HA profile survives a leader crash", "conclusion": "failure",
             "steps": [{"name": "Failover drill"}], "databaseId": 9}]}
        note = [{"message": "The hosted runner lost communication with the server. Anything in "
                            "your workflow that terminates the runner process, starves it for "
                            "CPU/Memory, or blocks its network access can cause this error."}]
        rc, text, calls = self._triage_with(jobs, "", note)
        self.assertIn("known flake [runner-lost]", text)
        self.assertIn("gh run rerun 123 --failed", text)
        self.assertEqual(rc, 0)
        self.assertIn(("api", "repos/{owner}/{repo}/check-runs/9/annotations"), calls)

    def test_a_started_job_with_no_log_and_an_ordinary_reason_is_not_rerun(self):
        # A job that failed in a step and left no log is annotated with its exit code. Reading
        # that annotation must give "investigate", never a rerun and never "no log to read yet".
        jobs = {"conclusion": "failure", "jobs": [
            {"name": "x", "conclusion": "failure", "steps": [{"name": "s"}], "databaseId": 9}]}
        rc, text, _ = self._triage_with(jobs, "", [{"message": "Process completed with exit "
                                                               "code 1."}])
        self.assertIn("verdict: investigate", text)
        self.assertIn("x: Process completed with exit code 1.", text)
        self.assertNotIn("gh run rerun", text)
        self.assertNotIn("UNKNOWN", text)
        self.assertEqual(rc, 1)

    def test_a_lost_runner_beside_a_real_failure_is_not_called_a_flake(self):
        # Two failed jobs and no failed-job log: job A lost its runner, job B failed in a step.
        # Each job is judged on its own annotations, so A's flake does not explain B's failure:
        # the verdict is investigate, B's reason is printed and nothing is rerun. The twin: when
        # B lost its runner too, every failed job is a flake and the run is rerun.
        lost = ("The hosted runner lost communication with the server. Anything in your workflow "
                "that terminates the runner process, starves it for CPU/Memory, or blocks its "
                "network access can cause this error.")
        jobs = {"conclusion": "failure", "jobs": [
            {"name": "A", "conclusion": "failure", "steps": [{"name": "s"}], "databaseId": 7},
            {"name": "B", "conclusion": "failure", "steps": [{"name": "s"}], "databaseId": 8}]}
        rc, text, calls = self._triage_with(jobs, "", {7: [{"message": lost}],
                                                       8: [{"message": "Process completed with exit code 1."}]})
        self.assertIn("verdict: investigate", text)
        self.assertIn("B: Process completed with exit code 1.", text)
        self.assertNotIn("verdict: known flake", text)
        self.assertNotIn("gh run rerun", text)
        self.assertEqual(rc, 1)
        for job in (7, 8):
            self.assertIn(("api", "repos/{owner}/{repo}/check-runs/%d/annotations" % job), calls)
        rc, text, _ = self._triage_with(jobs, "", {7: [{"message": lost}], 8: [{"message": lost}]})
        self.assertIn("known flake [runner-lost]", text)
        self.assertIn("gh run rerun 123 --failed", text)
        self.assertEqual(rc, 0)
        # A failed job with no annotation at all is a reason nobody read: no rerun either.
        rc, text, _ = self._triage_with(jobs, "", {7: [{"message": lost}], 8: []})
        self.assertIn("B: (no annotation)", text)
        self.assertNotIn("gh run rerun", text)
        self.assertEqual(rc, 1)
        # Nor is a failed job whose annotations cannot be asked for (no id): it is not skipped.
        unread = {"conclusion": "failure", "jobs": [jobs["jobs"][0], {"name": "C", "conclusion": "failure"}]}
        rc, text, calls = self._triage_with(unread, "", {7: [{"message": lost}]})
        self.assertIn("C: (no annotation)", text)
        self.assertNotIn("gh run rerun", text)
        self.assertEqual(rc, 1)
        self.assertEqual([c for c in calls if c[0] == "api"],
                         [("api", "repos/{owner}/{repo}/check-runs/7/annotations")])

    def test_a_pages_flake_is_answered_with_a_fresh_run_never_a_rerun(self):
        jobs = {"conclusion": "failure", "workflowName": "Pages", "headBranch": "main", "jobs": [
            {"name": "Redirect the old GitHub Pages address to the project site",
             "conclusion": "failure", "steps": [{"name": "deploy"}], "databaseId": 9}]}
        for log in (PAGES_ARTIFACT_NOT_LISTED, PAGES_ARTIFACT_TWICE):
            with self.subTest(log.split("\n")[1][-24:]):
                rc, text, _ = self._triage_with(jobs, log, [])
                self.assertIn("gh workflow run Pages --ref main", text)
                self.assertNotIn("gh run rerun", text)
                self.assertEqual(rc, 0)
        bare = {k: v for k, v in jobs.items() if k not in ("workflowName", "headBranch")}
        rc, text, _ = self._triage_with(bare, PAGES_ARTIFACT_TWICE, [])
        self.assertIn("start a fresh run", text)
        self.assertNotIn("gh run rerun", text)

    def _triage_pages(self, full_log, full_rc=0):
        """triage() on a Pages run since #629: --log-failed holds only the last step, and the whole
        log (gh run view --log) answers with full_log and exit code full_rc."""
        import io
        import json
        from unittest import mock
        jobs = {"conclusion": "failure", "workflowName": "Pages", "headBranch": "main", "jobs": [
            {"name": _PAGES_JOB, "conclusion": "failure", "steps": [{"name": "deploy"}], "databaseId": 9}]}
        reads = []

        def run(argv, **kw):
            reads.append(argv[-1])
            if argv[-1] == "--log-failed":
                return mock.Mock(stdout=PAGES_LAST_STEP_FAILED, stderr="", returncode=0)
            if argv[-1] == "--log":
                return mock.Mock(stdout=full_log, stderr="" if full_rc == 0 else "HTTP 404", returncode=full_rc)
            raise AssertionError("unexpected command %r" % (argv,))
        out = io.StringIO()
        with mock.patch.object(ship, "_gh", lambda *a: json.dumps(jobs)), \
                mock.patch.object(ship.subprocess, "run", run):
            rc = ship.triage("123", out=out)
        return rc, out.getvalue(), reads

    def test_a_pages_run_whose_attempts_all_failed_on_one_flake_is_answered_with_a_fresh_run(self):
        for label, attempt, want in (("not listed", _NOT_LISTED, "pages-artifact-not-listed"),
                                     ("twice", _TWICE, "pages-artifact-twice")):
            with self.subTest(label):
                rc, text, reads = self._triage_pages(pages_full_log(attempt, attempt, attempt))
                self.assertIn("known flake [%s]" % want, text)
                self.assertIn("gh workflow run Pages --ref main", text)
                self.assertNotIn("gh run rerun", text)
                self.assertEqual(rc, 0)
                self.assertEqual(reads, ["--log-failed", "--log"])

    def test_a_pages_run_is_a_flake_only_when_every_attempt_failed_on_the_same_signature(self):
        for label, attempts in (
                ("not listed, then another error", (_NOT_LISTED, _FORBIDDEN, _FORBIDDEN)),
                ("not listed, then twice", (_NOT_LISTED, _TWICE, _TWICE)),
                ("a drill's name", (_DRILL, _DRILL, _DRILL)),
                ("another known flake on every attempt", (_NETWORK, _NETWORK, _NETWORK)),
                ("no attempt in the log", ())):
            with self.subTest(label):
                rc, text, reads = self._triage_pages(pages_full_log(*attempts))
                self.assertIn("verdict: investigate", text)
                self.assertNotIn("verdict: known flake", text)
                self.assertNotIn("gh run rerun", text)
                self.assertEqual(rc, 1)
                self.assertEqual(reads, ["--log-failed", "--log"])

    def test_a_pages_run_whose_whole_log_cannot_be_read_is_unknown_never_a_flake(self):
        for label, full, code in (("empty", "", 0), ("blank", "\n \n", 0),
                                  ("the read failed", pages_full_log(_NOT_LISTED, _NOT_LISTED, _NOT_LISTED), 1)):
            with self.subTest(label):
                rc, text, reads = self._triage_pages(full, code)
                self.assertEqual(reads, ["--log-failed", "--log"])
                self.assertIn("verdict: UNKNOWN", text)
                self.assertNotIn("verdict: known flake", text)
                self.assertNotIn("investigate", text)
                self.assertEqual(rc, 1)

    def test_an_attempt_that_deployed_is_never_a_flake(self):
        """A green run is never triaged, but the function is called on text."""
        for attempts in ((_TWICE, _DEPLOYED), (_NOT_LISTED, _NOT_LISTED, _DEPLOYED), (_NOT_LISTED + _DEPLOYED,)):
            with self.subTest(len(attempts)):
                self.assertEqual(ship.classify_pages_attempts(pages_full_log(*attempts)),
                                 ("investigate", None, None))

    def test_a_finished_run_with_no_log_and_no_reason_stays_unknown(self):
        jobs = {"conclusion": "failure", "jobs": [
            {"name": "x", "conclusion": "failure", "steps": [], "databaseId": 9}]}
        rc, text, _ = self._triage_with(jobs, "", [])
        self.assertIn("UNKNOWN, no log to read yet", text)
        self.assertEqual(rc, 1)

    def test_a_run_still_going_reads_no_annotations_and_stays_unknown(self):
        jobs = {"conclusion": None, "jobs": [
            {"name": "x", "conclusion": "failure", "steps": [], "databaseId": 9}]}
        rc, text, calls = self._triage_with(jobs, "", [{"message": "was not started because it "
                                                          "repeatedly failed to be acquired"}])
        self.assertIn("UNKNOWN, no log to read yet", text)
        self.assertEqual([c for c in calls if c[0] == "api"], [])
        self.assertEqual(rc, 1)


def _write(path, text):
    with open(path, "w") as fh:
        fh.write(text)


class ShipBaselineTests(unittest.TestCase):
    """What the drill gate diffs against. 2026-09-23: a committed, unpushed change in a tree
    holding one unrelated untracked file read as "dirty", the baseline became HEAD, and the
    gate reported READY with the commit's drills unrun."""

    def setUp(self):
        # Run from a git hook, the environment names the repository being committed
        # (GIT_INDEX_FILE, GIT_DIR, GIT_WORK_TREE). Inherited by the git commands below and by
        # the ship tool's own, they act on THAT repository: from a linked worktree, where the
        # index path is absolute, `git add a.txt` in the scratch repository added a.txt to the
        # index of the commit being made, and the scratch commit failed (2026-09-28). The
        # scratch repositories must see none of it.
        self._git_env = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("GIT_")}

    def tearDown(self):
        os.environ.update(self._git_env)

    def _repo(self):
        import subprocess
        import tempfile
        root = tempfile.mkdtemp(prefix="polaris-ship-baseline-")
        remote, work = os.path.join(root, "remote.git"), os.path.join(root, "work")
        # The scratch identity rides in the environment and is never written to a config file.
        # Before setUp dropped GIT_*, a hook's GIT_DIR sent `git config user.name t` into the
        # real repository's config, and 69 commits were authored t <t@example.invalid>.
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        git = lambda *a, cwd=work: subprocess.run(["git", *a], cwd=cwd, check=True, env=env,  # noqa: E731
                                                  capture_output=True, text=True).stdout.strip()
        subprocess.run(["git", "init", "--bare", "-q", remote], check=True)
        subprocess.run(["git", "clone", "-q", remote, work], check=True, capture_output=True)
        _write(os.path.join(work, "a.txt"), "1")
        git("add", "a.txt"); git("commit", "-q", "-m", "base"); git("push", "-q", "origin", "HEAD")
        git("branch", "--set-upstream-to=origin/%s" % git("rev-parse", "--abbrev-ref", "HEAD"))
        return work, git

    def _baseline(self, work):
        saved = ship.ROOT
        ship.ROOT = work
        try:
            return ship._ship_baseline()
        finally:
            ship.ROOT = saved

    def test_an_unpushed_commit_is_measured_against_the_upstream_even_with_a_stray_file(self):
        work, git = self._repo()
        upstream = git("rev-parse", "HEAD")
        _write(os.path.join(work, "a.txt"), "2")
        git("commit", "-q", "-am", "the change the gate must see")
        _write(os.path.join(work, "stray.png"), "x")
        self.assertEqual(self._baseline(work), upstream)

    def test_uncommitted_work_on_a_pushed_head_is_measured_against_head(self):
        work, git = self._repo()
        _write(os.path.join(work, "a.txt"), "2")
        self.assertEqual(self._baseline(work), "HEAD")

    # 2026-09-28: CI names the commit a push started from (POLARIS_CHANGED_BASE), because HEAD~1
    # sees only a push's last commit. A push of three commits whose procedure change was the
    # middle one ran the procedure drill as a no-op in under a second.

    def _push_of_three(self):
        work, git = self._repo()
        before = git("rev-parse", "HEAD")
        os.makedirs(os.path.join(work, "polaris_sql"))
        _write(os.path.join(work, "polaris_sql", "05_procedures.sql"), "-- a refusal moved")
        git("add", "polaris_sql"); git("commit", "-q", "-m", "the procedure change")
        _write(os.path.join(work, "CHANGELOG.md"), "a line")
        git("add", "CHANGELOG.md"); git("commit", "-q", "-m", "a changelog line")
        git("checkout", "-q", "--detach")          # CI checks out a commit, with no upstream
        return work, git, before

    def _named(self, value):
        from unittest import mock
        return mock.patch.dict(os.environ, {"POLARIS_CHANGED_BASE": value})

    def test_ci_measures_a_push_from_the_commit_it_started_from(self):
        import polaris_changed_base as cb
        work, git, before = self._push_of_three()
        parent = git("rev-parse", "HEAD~1")
        self.assertNotIn("05_procedures.sql", git("diff", "--name-only", parent),
                         "the miss this closes: HEAD~1 does not see the middle commit")
        with self._named(before):
            self.assertEqual(cb.changed_base(work), before)
            self.assertEqual(self._baseline(work), before)
        self.assertIn("polaris_sql/05_procedures.sql", git("diff", "--name-only", before))

    def test_unnamed_and_detached_is_head_parent(self):
        import polaris_changed_base as cb
        work, git, _ = self._push_of_three()
        saved = os.environ.pop("POLARIS_CHANGED_BASE", None)
        try:
            self.assertEqual(cb.changed_base(work), git("rev-parse", "HEAD~1"))
        finally:
            if saved is not None:
                os.environ["POLARIS_CHANGED_BASE"] = saved

    def test_a_named_commit_the_checkout_cannot_reach_is_not_nothing_changed(self):
        import polaris_changed_base as cb
        work, git, _ = self._push_of_three()
        with self._named("f" * 40):
            self.assertIsNone(cb.changed_base(work), "unreachable must read as 'could not tell'")
            self.assertNotEqual(self._baseline(work), git("rev-parse", "HEAD~1"),
                                "the ship tool must not fall back to the narrow baseline")

    def test_a_first_push_names_the_zero_commit_and_falls_back(self):
        import polaris_changed_base as cb
        work, git, _ = self._push_of_three()
        with self._named("0" * 40):
            self.assertEqual(cb.changed_base(work), git("rev-parse", "HEAD~1"))



class ClassSkipTests(unittest.TestCase):
    """A class skipped whole in setUpClass never counts in "Ran N tests"; run names it."""

    def test_a_whole_class_skip_is_named_with_its_reason(self):
        log = ("test_c (test_app.Fine.test_c) ... ok\n"
               "setUpClass (test_app.ZKSnarkTests) ... skipped 'polaris-zk binary not built at /x. "
               "Run `cargo build --release` in polaris_zk/ first.'\n\n"
               "Ran 1 test in 0.100s\n\nOK (skipped=1)\n")
        self.assertEqual(ship.class_skips(log), [
            ("ZKSnarkTests", "polaris-zk binary not built at /x. Run `cargo build --release` in polaris_zk/ first.")])

    def test_a_per_test_skip_is_not_a_class_skip(self):
        log = ("test_d (test_app.Fine.test_d) ... skipped 'per-test reason'\n\n"
               "Ran 1 test in 0.100s\n\nOK (skipped=1)\n")
        self.assertEqual(ship.class_skips(log), [])



class DrillReceiptsLiveInTheClonesGitDirectory(unittest.TestCase):
    """A worktree's .git is a file: receipts go to the git directory the clone's worktrees share."""

    def test_a_worktree_and_its_clone_share_one_receipt_store(self):
        import subprocess, tempfile, shutil
        root = tempfile.mkdtemp(prefix="polaris-receipts-")
        self.addCleanup(shutil.rmtree, root, True)
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org")
        clone, tree = os.path.join(root, "clone"), os.path.join(root, "tree")
        os.makedirs(clone)
        for args in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "x"], ["worktree", "add", "-q", "--detach", tree]):
            subprocess.run(["git", "-C", clone, *args], env=env, check=True, capture_output=True)
        self.assertTrue(os.path.isfile(os.path.join(tree, ".git")), "fixture: a worktree's .git is a file")
        in_clone, in_tree = ship._receipts_dir(clone), ship._receipts_dir(tree)
        self.assertEqual(os.path.realpath(in_clone), os.path.realpath(os.path.join(clone, ".git", "polaris-drill-receipts")))
        self.assertEqual(os.path.realpath(in_tree), os.path.realpath(in_clone))
        os.makedirs(in_tree, exist_ok=True)  # what `drills --run` does first; it raised in a worktree


class AShardedDrillRunsItsShardsAtOnce(unittest.TestCase):
    """`drills --run` deals the SDK mutation drill across three processes started together, and
    records its receipt only when every shard passed (2026-10-29: one process took 106 minutes)."""

    SDK = "python3 scripts/polaris-sdk-mutation-drill.py"

    def run_drills(self, cmd, codes):
        import contextlib, shutil, tempfile
        from unittest import mock
        receipts = tempfile.mkdtemp(prefix="polaris-sharded-")
        self.addCleanup(shutil.rmtree, receipts, True)
        events, started, called = [], [], []
        self.popen_kw = []

        def popen(command, **kw):
            k = len(started)
            started.append(command)
            self.popen_kw.append(kw)
            events.append("start")
            return mock.Mock(wait=lambda: (events.append("wait"), codes[k])[1])

        with mock.patch.object(ship, "RECEIPTS", receipts), \
                mock.patch.object(ship, "_drill_jobs", return_value=[(cmd, ["sdk/python/polaris_verify/__init__.py"])]), \
                mock.patch.object(ship.subprocess, "Popen", side_effect=popen), \
                mock.patch.object(ship.subprocess, "call", side_effect=lambda c, **kw: called.append(c) or codes[0]), \
                contextlib.redirect_stdout(io.StringIO()):
            rc = ship.drills(["--run"])
        return rc, started, called, events, os.listdir(receipts)

    def test_the_sdk_mutation_drill_runs_as_three_shards_started_together(self):
        import sys
        rc, started, called, events, receipts = self.run_drills(self.SDK, [0, 0, 0])
        self.assertEqual(rc, 0)
        self.assertEqual(called, [], "the drill ran in one process")
        self.assertEqual(started, ["%s scripts/polaris-sdk-mutation-drill.py --shard %d/3" % (sys.executable, i)
                                   for i in (1, 2, 3)])
        self.assertEqual(events, ["start"] * 3 + ["wait"] * 3, "a shard was waited on before the next started")
        self.assertEqual([kw.get("cwd") for kw in self.popen_kw], [ship.ROOT] * 3)
        self.assertEqual(len(receipts), 1)

    def test_one_failed_shard_fails_the_drill_and_writes_no_receipt(self):
        for codes in ([0, 1, 0], [0, 0, 2], [3, 0, 0]):
            rc, started, _, events, receipts = self.run_drills(self.SDK, codes)
            self.assertEqual(rc, 1, codes)
            self.assertEqual(events.count("wait"), 3, "every shard runs to its end")
            self.assertEqual(receipts, [], codes)

    def test_a_drill_that_is_not_sharded_runs_once(self):
        rc, started, called, _, receipts = self.run_drills("python3 scripts/polaris-contract-reach-drill.py", [0])
        self.assertEqual((rc, started, len(called), len(receipts)), (0, [], 1, 1))

    def test_the_plan_names_each_sharded_drill_by_a_script_that_exists(self):
        # The tests above hand drills() its jobs. The real plan reaches SHARDED_DRILLS only through
        # the command _expand_drill_line makes of a row, so a script renamed in a row or on disk
        # would leave the key behind and the drill would run whole.
        made = [c for _, run, _ in ship.VERIFICATION for line in run for c in ship._expand_drill_line(line)]
        self.assertTrue(made, "the plan names no drill")
        for cmd in made:
            self.assertTrue(os.path.isfile(os.path.join(ship.ROOT, cmd.split()[1])), cmd)
        self.assertIn(self.SDK, ship.SHARDED_DRILLS)
        for cmd in ship.SHARDED_DRILLS:
            self.assertIn(cmd, made)


class ZkProverStale(unittest.TestCase):
    """A run refuses a ZK prover built before its source last changed: ZKSnarkTests would check the
    old circuit (2026-10-10, a worktree linked to a 09-23 binary)."""

    CHANGED = 1_800_000_000  # the commit to polaris_zk/src, as a Unix time

    def setUp(self):
        import subprocess, tempfile
        self.root = tempfile.mkdtemp(prefix="polaris-zk-stale-")
        self.addCleanup(__import__("shutil").rmtree, self.root, True)
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org",
                   GIT_AUTHOR_DATE="@%d +0000" % self.CHANGED, GIT_COMMITTER_DATE="@%d +0000" % self.CHANGED)
        def git(*args):
            subprocess.run(["git", "-C", self.root, *args], env=env, check=True, capture_output=True)
        git("init", "-q")
        os.makedirs(os.path.join(self.root, "polaris_zk", "src"))
        with open(os.path.join(self.root, "polaris_zk", "src", "lib.rs"), "w") as f:
            f.write("// the circuit\n")
        git("add", "-A")
        git("commit", "-q", "-m", "circuit")
        self.binary = os.path.join(self.root, "polaris_zk", "target", "release", "polaris-zk")

    def build(self, at):
        os.makedirs(os.path.dirname(self.binary), exist_ok=True)
        with open(self.binary, "w") as f:
            f.write("binary\n")
        os.utime(self.binary, (at, at))

    def test_a_binary_built_before_the_source_changed_is_refused(self):
        self.build(self.CHANGED - 3600)
        why = ship.zk_prover_stale(self.root, {})
        self.assertIsNotNone(why)
        self.assertIn("old circuit", why)
        self.assertIn("cargo build --release", why)

    def test_a_binary_built_after_it_is_current(self):
        self.build(self.CHANGED + 3600)
        self.assertIsNone(ship.zk_prover_stale(self.root, {}))

    def test_no_binary_is_left_to_the_tests_skip(self):
        self.assertIsNone(ship.zk_prover_stale(self.root, {}))

    def test_the_binary_named_in_the_environment_is_the_one_judged(self):
        self.build(self.CHANGED + 3600)
        other = os.path.join(self.root, "old-polaris-zk")
        with open(other, "w") as f:
            f.write("binary\n")
        os.utime(other, (self.CHANGED - 3600, self.CHANGED - 3600))
        self.assertIn("old circuit", ship.zk_prover_stale(self.root, {"POLARIS_ZK_BINARY": other}))

    def test_a_run_refuses_a_stale_prover_before_it_touches_a_database(self):
        import io
        import sys
        calls = []
        saved = ship.zk_prover_stale, ship.hold_run_lock, ship._python
        ship.zk_prover_stale = lambda root, env: "the prover is stale (stand-in)"
        ship.hold_run_lock = lambda env, *a, **k: calls.append("lock") or (None, "stand-in")
        # run() first requires an interpreter with flask and psycopg2; the hook's python3 has
        # neither, and the refusal under test comes before anything uses it.
        ship._python = lambda: sys.executable
        try:
            out = io.StringIO()
            rc = ship.run(["--shards", "1"], out)
        finally:
            ship.zk_prover_stale, ship.hold_run_lock, ship._python = saved
        self.assertEqual(rc, 2)
        self.assertIn("run: refused: the prover is stale (stand-in).", out.getvalue())
        self.assertEqual(calls, [], "the run went on to take the database lock")

    def test_a_change_merged_later_counts_from_its_merge(self):
        # A side branch's commit to the circuit, dated before the binary, reaches this branch with a
        # merge dated after it: the binary in between was built from the earlier circuit.
        import subprocess
        def git(when, *args):
            env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org",
                       GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org",
                       GIT_AUTHOR_DATE="@%d +0000" % when, GIT_COMMITTER_DATE="@%d +0000" % when)
            subprocess.run(["git", "-C", self.root, *args], env=env, check=True, capture_output=True)
        main = subprocess.run(["git", "-C", self.root, "rev-parse", "--abbrev-ref", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip()
        git(self.CHANGED, "checkout", "-q", "-b", "side")
        with open(os.path.join(self.root, "polaris_zk", "src", "lib.rs"), "a") as f:
            f.write("// the zero-knowledge configuration\n")
        git(self.CHANGED + 1000, "commit", "-q", "-am", "circuit change on a side branch")
        git(self.CHANGED + 1000, "checkout", "-q", main)
        git(self.CHANGED + 9000, "merge", "-q", "--no-ff", "-m", "merge the circuit change", "side")
        self.build(self.CHANGED + 5000)
        why = ship.zk_prover_stale(self.root, {})
        self.assertIsNotNone(why, "a binary built before the merge passed as current")
        self.assertIn("old circuit", why)

    def test_an_uncommitted_change_newer_than_the_binary_is_refused(self):
        self.build(self.CHANGED + 3600)
        src = os.path.join(self.root, "polaris_zk", "src", "lib.rs")
        with open(src, "a") as f:
            f.write("// edited, not committed\n")
        os.utime(src, (self.CHANGED + 7200, self.CHANGED + 7200))
        why = ship.zk_prover_stale(self.root, {})
        self.assertIsNotNone(why)
        self.assertIn("uncommitted change", why)
        os.utime(src, (self.CHANGED + 60, self.CHANGED + 60))
        self.assertIsNone(ship.zk_prover_stale(self.root, {}), "an edit older than the binary was refused")

    def stamped(self, at, tree):
        """A prover that reports the source tree build.rs stamped into it, built at `at`."""
        os.makedirs(os.path.dirname(self.binary), exist_ok=True)
        with open(self.binary, "w") as f:
            f.write('#!/bin/sh\n[ "$1" = source-tree ] && { echo %s; exit 0; }\nexit 2\n' % tree)
        os.chmod(self.binary, 0o755)
        os.utime(self.binary, (at, at))

    def test_a_binary_stamped_with_the_working_copy_s_source_is_current_whatever_its_time(self):
        self.stamped(self.CHANGED - 3600, ship.zk_source_tree(self.root))
        self.assertIsNone(ship.zk_prover_stale(self.root, {}), "an exact stamp was overruled by a file time")

    def test_a_binary_stamped_with_other_source_is_refused_whatever_its_time(self):
        self.stamped(self.CHANGED + 3600, "0" * 40)
        why = ship.zk_prover_stale(self.root, {})
        self.assertIsNotNone(why, "a newer file time hid a binary built from other source")
        self.assertIn("built from source tree 000000000000", why)
        self.assertIn("old circuit", why)

    def test_an_uncommitted_edit_makes_an_exact_stamp_stale(self):
        self.stamped(self.CHANGED + 3600, ship.zk_source_tree(self.root))
        with open(os.path.join(self.root, "polaris_zk", "src", "lib.rs"), "a") as f:
            f.write("// edited, not committed\n")
        self.assertIn("built from source tree", ship.zk_prover_stale(self.root, {}))

    def test_a_binary_built_outside_git_falls_back_to_file_times(self):
        self.stamped(self.CHANGED - 3600, "unknown")
        self.assertIn("old circuit", ship.zk_prover_stale(self.root, {}))
        self.stamped(self.CHANGED + 3600, "unknown")
        self.assertIsNone(ship.zk_prover_stale(self.root, {}))

    def test_the_stamp_and_the_gate_read_the_same_paths(self):
        import re
        build_rs = open(os.path.join(_HERE, "..", "polaris_zk", "build.rs")).read()
        m = re.search(r"const SOURCES: \[&str; \d+\] = \[([^\]]*)\]", build_rs)
        self.assertIsNotNone(m, "build.rs no longer lists the paths it stamps")
        stamped = re.findall(r'"([^"]+)"', m.group(1))
        self.assertTrue(stamped, "build.rs's list parsed empty")
        self.assertEqual(stamped, [p[len("polaris_zk/"):] for p in ship.ZK_SOURCES])

    def test_a_stamp_the_gate_cannot_compare_is_refused(self):
        from unittest import mock
        self.stamped(self.CHANGED + 3600, "0" * 40)
        with mock.patch.object(ship, "zk_source_tree", return_value=None):
            why = ship.zk_prover_stale(self.root, {})
        self.assertIsNotNone(why, "an unreadable source tree passed a stamped binary as current")
        self.assertIn("could not be read", why)

    def test_the_tree_is_the_one_build_rs_writes(self):
        """build.rs stamps polaris_zk/'s own subtree (write-tree --prefix): the same object, or every stamp differs."""
        import subprocess
        tree = ship.zk_source_tree(self.root)
        r = subprocess.run(["git", "-C", self.root, "ls-tree", "-r", "--name-only", tree], capture_output=True, text=True)
        self.assertEqual(r.stdout.split(), ["src/lib.rs"])

    def test_the_gate_s_tree_ignores_a_hook_s_git_environment(self):
        """A hook exports GIT_DIR and GIT_INDEX_FILE; read under them, the tree would be another repository's."""
        from unittest import mock
        clean = ship.zk_source_tree(self.root)
        self.assertIsNotNone(clean)
        hook = {"GIT_DIR": "/nonexistent", "GIT_INDEX_FILE": "/nonexistent/index", "GIT_OBJECT_DIRECTORY": "/nonexistent"}
        with mock.patch.dict(os.environ, hook):
            self.assertEqual(ship.zk_source_tree(self.root), clean)

    def test_an_unreadable_history_is_not_a_current_binary(self):
        import shutil
        self.build(self.CHANGED + 3600)
        shutil.rmtree(os.path.join(self.root, ".git"))
        why = ship.zk_prover_stale(self.root, {})
        self.assertIsNotNone(why)
        self.assertIn("could not be read", why)


class VerificationSelectionTests(unittest.TestCase):
    """`plan` decides what a ship has to verify. Until v9.379 that decision was untested.

    A classifier that mis-selects does not fail loudly: it prints a shorter list, the ship
    passes the checks it was told to run, and the suite that would have caught the defect was
    simply never named. That is the quiet half of a verification tool, and it is the half worth
    testing."""

    def test_a_changed_path_selects_its_verification(self):
        picked = ship.verification_for(["polaris_sql/01_schema.sql"])
        self.assertTrue(picked, "a schema change must select something to run")
        self.assertTrue(all("run" in entry and "why" in entry for entry in picked),
                        "every entry must say what to run and why")

    def test_an_unrelated_path_selects_nothing_spurious(self):
        # Over-selection is not harmless: a plan that names everything is one an operator
        # learns to skim, and then the entry that mattered is skimmed with it.
        picked = ship.verification_for(["README.md"])
        for entry in picked:
            self.assertIn("README", " ".join(entry["paths"]))

    def test_no_changes_selects_nothing(self):
        self.assertEqual(ship.verification_for([]), [])

    def test_each_package_names_the_drill_that_inverts_its_refusals(self):
        def runs(path):
            return " ".join(" ".join(e["run"]) for e in ship.verification_for([path]))
        for path in ("packages/polaris-verify/polaris_verify_cli/verifier.py",
                     "scripts/test_verify_refusals.py"):
            self.assertIn("polaris-sdk-mutation-drill.py", runs(path), path)
        for path in ("packages/polaris-oid4vp/polaris_oid4vp/status.py",
                     "packages/polaris-oid4vp/test_verifier.py"):
            self.assertIn("polaris-oid4vp-mutation-drill.py", runs(path), path)

    def test_the_edge_configurations_and_ci_installs_name_their_tests(self):
        def runs(path):
            return " ".join(" ".join(e["run"]) for e in ship.verification_for([path]))
        for path in ("polaris_web/Caddyfile", "polaris_web/Caddyfile.citest",
                     "deploy/helm/polaris/templates/configmap-caddy.yaml", "vex.openvex.json",
                     "scripts/test_caddy_vex_premise.py"):
            self.assertIn("python3 -m unittest test_caddy_vex_premise", runs(path), path)
        self.assertIn("test_govulncheck_gate", runs("vex.openvex.json"))
        for path in ("scripts/ci-install-age.sh", ".github/workflows/ci.yml",
                     ".github/workflows/throughput.yml", "polaris_web/test_secretstore.py"):
            self.assertIn("python3 -m unittest test_ci_installs", runs(path), path)
        self.assertNotIn("test_caddy_vex_premise", runs("polaris_web/app.py"))
        for path in ("deploy/helm/polaris/templates/app.yaml", "docs/operator/KUBERNETES.md",
                     "scripts/polaris-helm-upgrade-drill.sh", "scripts/test_helm_chart.py",
                     "polaris_web/config_schema.py", "polaris_web/custody.py"):
            self.assertIn("python3 -m unittest test_helm_chart", runs(path), path)


class TheOid4vpRowFindsTheLabTestsThatReachThePackage(unittest.TestCase):
    """2026-12-10: a polaris-oid4vp change went red in CI on lab/interop/swiyu's pin test, and about twenty
    lab files import the package. The row for a package change finds, when the plan is made, every lab
    test that imports polaris_oid4vp or names a module beside it that does, and the status-list attack
    harness; an empty search fails, it never reads as "none"."""

    @staticmethod
    def _write(root, rel, text):
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_a_package_change_names_every_lab_test_that_imports_the_package(self):
        import pathlib
        import re
        root = pathlib.Path(ship.ROOT)
        listed = sorted(path.relative_to(root).as_posix() for path in (root / "lab").rglob("test_*.py"))
        self.assertTrue(listed, "the premise: lab holds tests")
        direct = [rel for rel in listed
                  if re.search(r"^\s*(?:from|import)\s+polaris_oid4vp\b", (root / rel).read_text(encoding="utf-8"), re.M)]
        self.assertIn("lab/interop/swiyu/test_swiyu.py", direct, "the premise: the test that went red imports it")
        self.assertGreaterEqual(len(direct), 7, direct)
        rows = ship.verification_for(["packages/polaris-oid4vp/polaris_oid4vp/sdjwt.py"])
        runs = [cmd for row in rows for cmd in row["run"]]
        for rel in direct + ["lab/interop/mdoc/witness-oid4vcgo/test_agree.py"]:
            self.assertEqual(runs.count("python3 -m unittest " + rel), 1, rel)
        self.assertEqual(runs.count("python3 lab/strategy/attack_status_list.py"), 1)
        # the drill row, which shares the pattern, still names only its drill
        self.assertIn(["python3 scripts/polaris-oid4vp-mutation-drill.py"], [row["run"] for row in rows])

    def test_the_search_takes_a_test_that_reaches_the_package_and_no_other(self):
        import tempfile
        root = tempfile.mkdtemp(prefix="polaris-ship-oid4vp-")
        self._write(root, "lab/a/test_direct.py", "import unittest\nfrom polaris_oid4vp import sdjwt\n")
        self._write(root, "lab/a/test_unrelated.py", "import unittest\n# polaris_oid4vp is only named here\n")
        self._write(root, "lab/b/helper.py", "import polaris_oid4vp\n")
        self._write(root, "lab/b/test_via_string.py", "spec = load(os.path.join(HERE, 'helper.py'))\n")
        self._write(root, "lab/b/test_via_import.py", "import helper\n")
        self._write(root, "lab/c/test_other_dir.py", "spec = load(os.path.join(HERE, 'helper.py'))\nimport helper\n")
        self._write(root, "lab/strategy/attack_status_list.py", "from polaris_oid4vp.status import SAME_KEY\n")
        self.assertEqual(ship.oid4vp_lab_runs(root), [
            "python3 -m unittest lab/a/test_direct.py",
            "python3 -m unittest lab/b/test_via_import.py",
            "python3 -m unittest lab/b/test_via_string.py",
            "python3 lab/strategy/attack_status_list.py",
        ])

    def test_an_empty_search_or_a_missing_harness_fails(self):
        import tempfile
        root = tempfile.mkdtemp(prefix="polaris-ship-oid4vp-")
        self._write(root, "lab/a/test_none.py", "import unittest\n")
        self._write(root, "lab/strategy/attack_status_list.py", "from polaris_oid4vp.status import SAME_KEY\n")
        with self.assertRaises(RuntimeError) as caught:
            ship.oid4vp_lab_runs(root)
        self.assertIn("the search is broken", str(caught.exception))
        with self.assertRaises(RuntimeError):
            ship.oid4vp_lab_runs(os.path.join(root, "nowhere"))
        self._write(root, "lab/a/test_direct.py", "from polaris_oid4vp import sdjwt\n")
        os.remove(os.path.join(root, "lab/strategy/attack_status_list.py"))
        with self.assertRaises(RuntimeError) as caught:
            ship.oid4vp_lab_runs(root)
        self.assertIn("attack_status_list.py is gone", str(caught.exception))


class PlanReadsEveryChangedPath(unittest.TestCase):
    """2026-11-13: `plan` matched VERIFICATION against the product paths only, so a lab path's rows
    were dropped before they were read. #547 changed lab/interop/swiyu/run.sh, whose row names
    lab/interop/test_exit_trap.py; the plan printed only its product paths' rows, and CI ran
    test_exit_trap.py and went red. These run `plan` itself, in a scratch repository, on one change."""

    def setUp(self):
        self._git_env = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("GIT_")}

    def tearDown(self):
        os.environ.update(self._git_env)

    def _plan(self, changes):
        import subprocess
        import tempfile
        work = tempfile.mkdtemp(prefix="polaris-ship-plan-")
        self.addCleanup(__import__("shutil").rmtree, work, True)
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        git = lambda *a: subprocess.run(["git", *a], cwd=work, check=True, env=env,  # noqa: E731
                                        capture_output=True, text=True)
        git("init", "-q")
        _write(os.path.join(work, "a.txt"), "1")
        git("add", "a.txt"); git("commit", "-q", "-m", "base"); git("tag", "v1.0.0")
        for path in changes:
            os.makedirs(os.path.dirname(os.path.join(work, path)), exist_ok=True)
            _write(os.path.join(work, path), "changed")
        git("add", "-A"); git("commit", "-q", "-m", "the change")
        saved, out = ship.ROOT, io.StringIO()
        ship.ROOT = work
        try:
            rc = ship.plan(out=out)
        finally:
            ship.ROOT = saved
        text = out.getvalue()
        self.assertIn("plan for the %d path(s) changed since v1.0.0" % len(changes), text,
                      "the plan must have read this change, or nothing below is measured")
        return rc, text

    def test_a_lab_only_change_prints_its_rows(self):
        rc, text = self._plan(["lab/interop/swiyu/run.sh"])
        self.assertEqual(rc, 0)
        self.assertIn("run: python3 -m unittest lab/interop/test_exit_trap.py", text)
        self.assertIn("run: python3 -m unittest lab/interop/swiyu/test_swiyu.py", text)
        self.assertNotIn("no product path moved", text, "a lab row was selected: the gate is not the whole verification")

    def test_a_lab_and_a_product_path_print_the_rows_of_both(self):
        rc, text = self._plan(["lab/interop/test_exit_trap.py", ".github/workflows/ci.yml"])
        self.assertEqual(rc, 0)
        self.assertIn("run: python3 -m unittest lab/interop/test_exit_trap.py", text)
        self.assertIn("run: the deploy jobs in CI", text)

    def test_a_change_no_row_names_says_no_product_path_moved(self):
        self.assertEqual(ship.verification_for(["NOTES.txt"]), [], "the premise: no row names NOTES.txt")
        rc, text = self._plan(["NOTES.txt"])
        self.assertEqual(rc, 0)
        self.assertIn("✓ no product path moved", text)
        self.assertNotIn("run:", text)

    def test_a_product_path_no_row_names_is_still_said(self):
        self.assertEqual(ship.verification_for(["scripts/zz_unlisted.txt"]), [],
                         "the premise: no row names scripts/zz_unlisted.txt")
        rc, text = self._plan(["scripts/zz_unlisted.txt"])
        self.assertEqual(rc, 0)
        self.assertIn("no listed verification for scripts/zz_unlisted.txt", text)
        self.assertNotIn("no product path moved", text)


class RouteChangeDetectionTests(unittest.TestCase):
    """`changed_routes` is how a ship learns which drills exercise what it touched."""

    BASE = (
        "@app.route('/a')\n"
        "def handler_a():\n"
        "    return helper()\n"
        "\n"
        "@app.route('/b')\n"
        "def handler_b():\n"
        "    return 2\n"
        "\n"
        "def helper():\n"
        "    return 1\n")

    def test_an_unchanged_module_changes_no_route(self):
        self.assertEqual(ship.changed_routes(self.BASE, self.BASE), [])

    def test_a_changed_handler_selects_its_own_route(self):
        now = self.BASE.replace("    return 2\n", "    return 3\n")
        self.assertEqual(ship.changed_routes(self.BASE, now), ["/b"])

    def test_a_changed_HELPER_selects_every_route_that_calls_it(self):
        # The case a naive diff misses, and the reason this function exists: the handler's own
        # source is untouched, so nothing about /a looks changed, and /a is exactly what broke.
        now = self.BASE.replace("def helper():\n    return 1\n",
                                "def helper():\n    return 99\n")
        self.assertEqual(ship.changed_routes(self.BASE, now), ["/a"])

    def test_a_new_route_is_selected(self):
        now = self.BASE + "\n@app.route('/c')\ndef handler_c():\n    return 3\n"
        self.assertIn("/c", ship.changed_routes(self.BASE, now))

    def test_top_level_defs_captures_decorators_and_bodies(self):
        defs = ship.top_level_defs(self.BASE)
        self.assertEqual(set(defs), {"handler_a", "handler_b", "helper"})
        self.assertEqual(defs["handler_a"]["routes"], ["/a"])
        self.assertEqual(defs["helper"]["routes"], [])


class DrillSelectionTests(unittest.TestCase):
    def test_a_drill_mentioning_a_route_is_selected(self):
        drills = {"d1.py": "client.get('/api/v1/thing')", "d2.py": "nothing here"}
        self.assertEqual(ship.drills_for_routes(["/api/v1/thing"], drills),
                         {"d1.py": ["/api/v1/thing"]})

    def test_a_parameterised_route_matches_a_concrete_call(self):
        # The route is declared with a placeholder and called with a value; a literal match
        # would select nothing and the drill that covers it would go unrun.
        drills = {"d.py": "client.get('/api/v1/epoch-checkpoint/7')"}
        self.assertEqual(
            ship.drills_for_routes(["/api/v1/epoch-checkpoint/<int:agency_id>"], drills),
            {"d.py": ["/api/v1/epoch-checkpoint/<int:agency_id>"]})

    def test_a_route_that_is_a_PREFIX_of_another_does_not_over_match(self):
        # '/api/v1/thing' must not match '/api/v1/thing-else', or every ship drags in drills
        # for routes it did not touch and the plan stops meaning anything.
        drills = {"d.py": "client.get('/api/v1/thing-else')"}
        self.assertEqual(ship.drills_for_routes(["/api/v1/thing"], drills), {})


class ShardingTests(unittest.TestCase):
    """`run` shards the suites across processes. A unit lost in sharding is a test that
    silently never ran, which is the one sharding bug that does not announce itself."""

    UNITS = [("test_app", "ClassA", 30), ("test_app", "ClassB", 20),
             ("test_app", "ClassC", 10), ("test_cli", "ClassD", 5),
             ("test_cli", "ClassE", 1)]

    def test_every_unit_lands_in_exactly_one_shard(self):
        shards = ship.distribute(self.UNITS, 3, serial=set())
        flat = [u for shard in shards for u in shard]
        self.assertEqual(sorted(flat), sorted(self.UNITS),
                         "no unit may be dropped or duplicated by sharding")

    def test_serial_classes_all_land_in_shard_zero(self):
        # Process-spawning classes must not run beside each other in parallel shards; the
        # convention is that shard 0 takes them and runs them serially.
        serial = {("test_app", "ClassA"), ("test_cli", "ClassD")}
        shards = ship.distribute(self.UNITS, 3, serial=serial)
        for unit in self.UNITS:
            if (unit[0], unit[1]) in serial:
                self.assertIn(unit, shards[0],
                              "%s is serial and must be in shard 0" % (unit,))

    def test_the_heaviest_units_are_spread_rather_than_stacked(self):
        # Heaviest-first onto the least-loaded shard. Without it the wall clock is the sum of
        # the two slowest classes landing together, which is the whole point of sharding.
        shards = ship.distribute(self.UNITS, 2, serial=set())
        loads = [sum(u[2] for u in shard) for shard in shards]
        self.assertLessEqual(max(loads) - min(loads), 30,
                             "the biggest class alone may dominate, but not stack with the next")

    def test_one_unit_and_many_shards_still_runs_that_unit(self):
        shards = ship.distribute([("test_app", "Only", 1)], 8, serial=set())
        flat = [u for shard in shards for u in shard]
        self.assertEqual(flat, [("test_app", "Only", 1)])


class MachinePartTests(unittest.TestCase):
    """2026-10-15: CI's coverage runs the sharded suites on three machines, each taking
    `--part I/3` of the classes. A class no part takes is a test that never ran under coverage,
    and one two parts take is counted twice; neither announces itself."""

    UNITS = ShardingTests.UNITS + [("test_app", "ClassF", 7), ("test_check_constraints", "ClassG", 12)]

    def test_the_parts_cover_every_unit_exactly_once(self):
        for n in (1, 2, 3, 4, 7, 9):
            parts = [ship.machine_part(self.UNITS, (i, n), set()) for i in range(1, n + 1)]
            flat = [u for part in parts for u in part]
            self.assertEqual(sorted(flat), sorted(self.UNITS), "parts of %d drop or repeat a unit" % n)

    def test_serial_classes_all_land_on_machine_one(self):
        serial = {("test_app", "ClassA"), ("test_cli", "ClassE")}
        first = ship.machine_part(self.UNITS, (1, 3), serial)
        for unit in self.UNITS:
            if (unit[0], unit[1]) in serial:
                self.assertIn(unit, first)

    def test_the_deal_does_not_depend_on_who_asks(self):
        # Three machines compute the deal separately; they must agree.
        a = [ship.machine_part(self.UNITS, (i, 3), set()) for i in (1, 2, 3)]
        b = [ship.machine_part(list(self.UNITS), (i, 3), set()) for i in (1, 2, 3)]
        self.assertEqual(a, b)

    def test_parse_part(self):
        self.assertEqual(ship.parse_part("2/3"), (2, 3))
        self.assertEqual(ship.parse_part("1/1"), (1, 1))
        for bad in ("", "3", "0/3", "4/3", "1/0", "a/b", "1/3/2"):
            self.assertIsNone(ship.parse_part(bad), bad)

    def test_run_refuses_a_part_without_no_unsharded(self):
        out = io.StringIO()
        self.assertEqual(ship.run(["--part", "1/3"], out=out), 2)
        self.assertIn("--part needs --no-unsharded", out.getvalue())
        out = io.StringIO()
        self.assertEqual(ship.run(["--no-unsharded", "--part", "4/3"], out=out), 2)
        self.assertIn("--part takes I/N", out.getvalue())


class FailureBlockTests(unittest.TestCase):
    """2026-09-24. A CI failure in a test with a docstring printed the test's name and its
    docstring and nothing else: _failure_blocks ended the block at the first dashed line,
    which in unittest's format separates the header from the TRACEBACK, so the assertion that
    says what went wrong never reached the log. A test without a docstring was unaffected,
    which is why it went unnoticed."""

    LOG = (
        "..F.\n"
        "======================================================================\n"
        "FAIL: test_race (test_app.ConcurrencyTests.test_race)\n"
        "Two concurrent calls must not both succeed.\n"
        "----------------------------------------------------------------------\n"
        "Traceback (most recent call last):\n"
        "  File \"test_app.py\", line 9, in test_race\n"
        "AssertionError: 2 != 1 : exactly one should win: {'success': 2}\n"
        "\n"
        "======================================================================\n"
        "ERROR: test_other (test_app.X.test_other)\n"
        "----------------------------------------------------------------------\n"
        "Traceback (most recent call last):\n"
        "RuntimeError: boom\n"
        "\n"
        "----------------------------------------------------------------------\n"
        "Ran 4 tests in 1.000s\n"
        "\n"
        "FAILED (failures=1, errors=1)\n")

    def test_a_block_carries_its_assertion_whether_or_not_the_test_has_a_docstring(self):
        blocks = ship._failure_blocks(self.LOG)
        self.assertEqual(len(blocks), 2)
        self.assertIn("Two concurrent calls", blocks[0])
        self.assertIn("AssertionError: 2 != 1", blocks[0])
        self.assertIn("RuntimeError: boom", blocks[1])

    def test_a_block_ends_before_the_summary(self):
        blocks = ship._failure_blocks(self.LOG)
        self.assertNotIn("Ran 4 tests", blocks[1])
        self.assertNotIn("FAIL: test_race", blocks[1])


class RunLockTests(unittest.TestCase):
    """One `run` per server (2026-09-30): two runs drop and reload the same shard databases, and a
    coverage run beside a gate lost its real-signer stage to "database does not exist". The lock
    is tested against the real server under its own key, because a gate running this suite holds
    the run's key; that run() refuses is tested with the lock's answer given and every process
    start forbidden, so a run that failed to refuse stops here instead of dropping databases."""

    KEY = ship.RUN_LOCK ^ 0x5EED

    def setUp(self):
        self.env = dict(os.environ, POLARIS_DB_HOST=os.environ.get("POLARIS_DB_HOST", "localhost"))

    def test_a_second_holder_is_refused_until_the_first_lets_go(self):
        first, why = ship.hold_run_lock(self.env, self.KEY)
        if first is None:
            self.skipTest("no PostgreSQL to hold the lock on: %s" % why)
        self.addCleanup(ship.release_run_lock, first)
        second, why = ship.hold_run_lock(self.env, self.KEY)
        self.assertIsNone(second, "a second holder must be refused while the first holds it")
        self.assertIn("another polaris-ship run holds the shard databases", why)
        ship.release_run_lock(first)
        third, why = ship.hold_run_lock(self.env, self.KEY)
        self.assertIsNotNone(third, "released with its session, the lock is free again: %s" % why)
        ship.release_run_lock(third)

    def test_a_run_refuses_before_it_starts_anything(self):
        import io
        from unittest import mock

        def no_process(*args, **kwargs):
            raise AssertionError("run() started a process while refused: %r" % (args[:1],))

        out = io.StringIO()
        refused = (None, "another polaris-ship run holds the shard databases (polaris_test_s*) on this server")
        # The prover check comes first and reads git history where a built prover exists (a worktree
        # linking polaris_zk/target): ZkProverStale holds that refusal; this one holds the lock's.
        with mock.patch.dict(os.environ, {"POLARIS_DB_USER": "drill"}), \
                mock.patch.object(ship, "_python", return_value="python3"), \
                mock.patch.object(ship, "zk_prover_stale", return_value=None), \
                mock.patch.object(ship, "hold_run_lock", return_value=refused), \
                mock.patch.object(ship.subprocess, "Popen", side_effect=no_process), \
                mock.patch.object(ship.subprocess, "run", side_effect=no_process):
            rc = ship.run(["--shards", "1"], out=out)
        self.assertEqual(rc, 75, out.getvalue())
        self.assertIn("run: refused: another polaris-ship run holds the shard databases", out.getvalue())
        self.assertNotIn("loading", out.getvalue())


_SUITE_WORDS = ("unittest", "pytest", "cargo", "polaris_checks.run", "--probe-route")
_SUBPROCESS_CALLS = ("run", "Popen", "call", "check_call", "check_output")


def _suite_calls(source, name):
    """Each subprocess call in one drill's source that runs a suite, as [(line, bounded)].

    A call runs a suite when a suite word is in the text that builds its command: the call itself,
    and one step behind its command. The command is the first argument or args=. Its parts are the
    command, the operands of its `+` and the elements of its list or tuple. Behind a part that calls
    a function of the same file is that function; behind a part that is a name is each value the
    name is assigned, in the calling function or else at module level, and the function of the same
    file such a value calls. bounded says whether the call carries timeout=."""
    import ast
    tree = ast.parse(source, name)
    parent = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    functions = {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}

    def text(node):
        return ast.get_source_segment(source, node) or ""

    def function_of(node):
        while node in parent:
            node = parent[node]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return node
        return None

    def assigned(ident, statements):
        values = []
        for n in statements:
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == ident for t in n.targets):
                values.append(n.value)
            elif (isinstance(n, (ast.AnnAssign, ast.AugAssign)) and isinstance(n.target, ast.Name)
                    and n.target.id == ident and n.value is not None):
                values.append(n.value)
        return values

    def parts(command):
        if isinstance(command, ast.BinOp) and isinstance(command.op, ast.Add):
            return parts(command.left) + parts(command.right)
        if isinstance(command, (ast.List, ast.Tuple)):
            return [p for e in command.elts for p in parts(e.value if isinstance(e, ast.Starred) else e)]
        return [command]

    def behind(command, function, names=True):
        found = []
        for part in parts(command):
            if isinstance(part, ast.Call) and isinstance(part.func, ast.Name) and part.func.id in functions:
                found.append(text(functions[part.func.id]))
            elif isinstance(part, ast.Name) and names:
                values = assigned(part.id, ast.walk(function)) if function is not None else []
                for value in values or assigned(part.id, tree.body):
                    found.append(text(value))
                    found.append(behind(value, function, names=False))
        return "\n".join(found)

    calls = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess"
                and node.func.attr in _SUBPROCESS_CALLS):
            continue
        own = text(node)
        # The interpreter probe (`-c` with __import__) only imports; it is not a suite.
        if "__import__" in own:
            continue
        command = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "args"), None)
        built = own if command is None else own + "\n" + behind(command, function_of(node))
        if any(word in built for word in _SUITE_WORDS):
            calls.append((node.lineno, any(k.arg == "timeout" for k in node.keywords)))
    return calls


def _unbounded_suite_runs(paths):
    """Over drill files: how many suite calls _suite_calls sees, and "file:line" for each with no bound."""
    seen, unbounded = 0, []
    for path in paths:
        with open(path, encoding="utf-8") as f:
            calls = _suite_calls(f.read(), path)
        seen += len(calls)
        unbounded += ["%s:%d" % (os.path.basename(path), line) for line, bounded in calls if not bounded]
    return seen, unbounded


class BoundedSuiteRunTests(unittest.TestCase):
    """scripts/polaris_bounded_run.py: a drill's suite run has a bound, and hitting it is reported.

    These assert the effect: the run returns inside the bound, it reads as not passing, and what
    the suite started is gone too, which subprocess.run(timeout=...) alone does not do."""

    def setUp(self):
        import tempfile
        self.dir = tempfile.mkdtemp(prefix="polaris-bounded-")
        self.saved = os.environ.pop("POLARIS_DRILL_SUITE_TIMEOUT", None)

    def tearDown(self):
        import shutil
        import polaris_bounded_run as br
        shutil.rmtree(self.dir, ignore_errors=True)
        if self.saved is not None:
            os.environ["POLARIS_DRILL_SUITE_TIMEOUT"] = self.saved
        br.TIMEOUTS.clear()      # these timeouts are the tests' own; the exit line is a drill's

    @staticmethod
    def _alive(pid):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        # A killed child of a reaped parent can linger as a zombie until init reaps it; a
        # zombie runs nothing.
        import subprocess
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True,
                               text=True).stdout.strip()
        return bool(state) and not state.startswith("Z")

    def test_a_suite_that_finishes_is_passed_through(self):
        import polaris_bounded_run as br
        r = br.run(["sh", "-c", "echo out; echo err >&2; exit 3"], capture_output=True, text=True,
                   timeout=30)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (3, "out\n", "err\n"))
        r = br.run(["sh", "-c", "echo ok"], capture_output=True, timeout=30)
        self.assertEqual((r.returncode, r.stdout), (0, b"ok\n"))

    def test_a_hung_suite_comes_back_inside_the_bound_and_reads_as_not_passing(self):
        import time
        import polaris_bounded_run as br
        pidfile = os.path.join(self.dir, "grandchild.pid")
        # The shell starts a long sleep (what a suite starts: a server, a test binary) and
        # waits on it, as a hung suite would. The sleep writes nowhere, so the pipes close when
        # the shell dies and the only thing left to show a group-less kill is the sleep itself.
        script = "sleep 300 >/dev/null 2>&1 & echo $! > %s; echo started; wait" % pidfile
        t0 = time.monotonic()
        r = br.run(["sh", "-c", script], capture_output=True, text=True, timeout=2)
        took = time.monotonic() - t0
        self.assertLess(took, 20, "the bound did not bound the run")
        self.assertEqual(r.returncode, br.TIMED_OUT)
        self.assertNotEqual(r.returncode, 0, "a timed-out suite must never read as green")
        self.assertIn("started", r.stdout, "what the suite wrote before the bound is kept")
        self.assertIn("TIMED OUT after 2 s", r.stderr.splitlines()[-1])
        with open(pidfile) as fh:
            grandchild = int(fh.read().strip())
        for _ in range(50):
            if not self._alive(grandchild):
                break
            time.sleep(0.1)
        self.assertFalse(self._alive(grandchild),
                         "the suite's own child outlived the bound: only the direct child "
                         "was killed, which is what subprocess.run(timeout=...) does")

    def test_a_process_that_left_the_group_cannot_hold_the_run_open(self):
        import sys
        import time
        import polaris_bounded_run as br
        pidfile = os.path.join(self.dir, "escaped.pid")
        # A test that starts a server in a session of its own: the bound cannot kill it, and it
        # still holds the run's stdout, so reading to end-of-file would wait for it forever.
        child = ("import subprocess, time\n"
                 "p = subprocess.Popen(['sleep', '300'], start_new_session=True)\n"
                 "open(%r, 'w').write(str(p.pid))\n"
                 "time.sleep(300)\n" % pidfile)
        t0 = time.monotonic()
        try:
            r = br.run([sys.executable, "-c", child], capture_output=True, text=True, timeout=2)
            took = time.monotonic() - t0
        finally:
            if os.path.exists(pidfile):
                try:
                    os.kill(int(open(pidfile).read().strip()), 9)
                except (ProcessLookupError, ValueError):
                    pass
        self.assertEqual(r.returncode, br.TIMED_OUT)
        self.assertLess(took, 30, "a process outside the group held the run open")
        self.assertIn("TIMED OUT", r.stderr)

    def test_bytes_output_carries_the_note_too(self):
        import polaris_bounded_run as br
        r = br.run(["sh", "-c", "sleep 300"], capture_output=True, timeout=1)
        self.assertEqual(r.returncode, br.TIMED_OUT)
        self.assertIn(b"TIMED OUT after 1 s", r.stderr)

    def test_the_exit_line_names_every_run_that_hit_the_bound(self):
        """A drill's verdict counts mutants; this line is what says some were noticed by hanging."""
        import contextlib
        import io
        import polaris_bounded_run as br
        br.run(["sh", "-c", "exit 1"], capture_output=True, timeout=30)
        self.assertEqual(br.TIMEOUTS, [], "a run that ended is not a timeout")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            br._say_timeouts()
        self.assertEqual(buf.getvalue(), "", "nothing timed out, so nothing is said")
        br.run(["sh", "-c", "sleep 300"], capture_output=True, timeout=1)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            br._say_timeouts()
        self.assertIn("1 suite run(s) hit the time bound", buf.getvalue())
        self.assertIn("after 1 s: sh -c sleep 300", buf.getvalue())

    def test_the_environment_sets_the_bound_and_nonsense_does_not(self):
        import polaris_bounded_run as br
        from unittest import mock
        for raw, want in (("45", 45.0), ("0.5", 0.5), ("", br.DEFAULT_S), ("soon", br.DEFAULT_S),
                          ("0", br.DEFAULT_S), ("-3", br.DEFAULT_S)):
            with mock.patch.dict(os.environ, {"POLARIS_DRILL_SUITE_TIMEOUT": raw}):
                self.assertEqual(br.bound(), want, raw)
        with mock.patch.dict(os.environ, {"POLARIS_DRILL_SUITE_TIMEOUT": "1"}):
            r = br.run(["sh", "-c", "sleep 300"], capture_output=True)
            self.assertEqual(r.returncode, br.TIMED_OUT, "run() without timeout= must use bound()")

    def test_every_drill_suite_run_is_bounded(self):
        """Each subprocess call in a mutation drill that runs a suite goes through the helper or
        carries its own timeout=. A new drill written the old way fails here, by name."""
        import glob
        drills = sorted(glob.glob(os.path.join(_HERE, "polaris-*-mutation-drill.py")))
        self.assertGreaterEqual(len(drills), 10, "the drill glob found almost nothing")
        seen, unbounded = _unbounded_suite_runs(drills)
        self.assertGreater(seen, 0, "no suite call was recognised; the scan is broken")
        self.assertEqual(unbounded, [], "suite runs with no bound; use polaris_bounded_run.run")

    def test_an_unbounded_suite_run_is_reported_by_file_and_line(self):
        """Two drill files, one suite run each: the bounded one is counted, the other is named."""
        import tempfile
        bounded = ("import subprocess\nimport sys\n"
                   "def go():\n"
                   "    subprocess.run([sys.executable, '-m', 'unittest'], timeout=60)\n")
        unbounded = ("import subprocess\nimport sys\n\n"
                     "def go():\n"
                     "    cmd = [sys.executable, '-m', 'pytest']\n"
                     "    subprocess.run(cmd)\n")
        with tempfile.TemporaryDirectory(prefix="polaris-scan-") as d:
            paths = []
            for name, source in (("polaris-a-mutation-drill.py", bounded), ("polaris-b-mutation-drill.py", unbounded)):
                paths.append(os.path.join(d, name))
                with open(paths[-1], "w", encoding="utf-8") as f:
                    f.write(source)
            self.assertEqual(_unbounded_suite_runs(paths), (2, ["polaris-b-mutation-drill.py:6"]))
            self.assertEqual(_unbounded_suite_runs(paths[:1]), (1, []))

    def suite_calls(self, body):
        return _suite_calls("import subprocess\nimport sys\n" + body, "a-drill.py")

    def test_the_scan_sees_a_suite_command_however_it_is_built(self):
        """The same unbounded suite run written five ways: in the call, in a name of the calling
        function, in a name at module level, by a function of the file, and in a name such a function
        fills. Each is reported with its line; with timeout= each is seen and bounded."""
        forms = {
            "in the call": (
                "def go():\n"
                "    subprocess.run([sys.executable, '-m', 'unittest', 't']%s)\n", 4),
            "a name in the function": (
                "def go():\n"
                "    cmd = [sys.executable, '-m', 'pytest', '-q']\n"
                "    subprocess.run(cmd, cwd='.'%s)\n", 5),
            "a name at module level": (
                "SUITE = [sys.executable, '-m', 'unittest']\n"
                "def go(module):\n"
                "    subprocess.run(SUITE + [module]%s)\n", 5),
            "a function of the file": (
                "def suite_command(module):\n"
                "    return [sys.executable, '-m', 'unittest', module]\n"
                "def go():\n"
                "    subprocess.run(suite_command('t')%s)\n", 6),
            "a name a function fills": (
                "def suite_command(module):\n"
                "    return [sys.executable, '-m', 'unittest', module]\n"
                "def go():\n"
                "    cmd = suite_command('t')\n"
                "    subprocess.check_call(cmd%s)\n", 7),
        }
        for form, (body, line) in forms.items():
            with self.subTest(form=form):
                self.assertEqual(self.suite_calls(body % ""), [(line, False)])
                self.assertEqual(self.suite_calls(body % ", timeout=60"), [(line, True)])

    def test_the_scan_leaves_what_is_not_a_suite_run(self):
        """A git command in a name is not a suite run, a name is read in its own function and not in
        another's, and the interpreter probe is still left out."""
        self.assertEqual(self.suite_calls(
            "def go(paths):\n"
            "    cmd = ['git', 'status', '--porcelain', '--']\n"
            "    subprocess.run(cmd + [str(p) for p in paths])\n"), [])
        self.assertEqual(self.suite_calls(
            "def suite():\n"
            "    cmd = [sys.executable, '-m', 'unittest']\n"
            "    subprocess.run(cmd, timeout=5)\n"
            "def status():\n"
            "    cmd = ['git', 'status']\n"
            "    subprocess.run(cmd)\n"), [(5, True)])
        self.assertEqual(self.suite_calls(
            "def probe():\n"
            "    subprocess.run([sys.executable, '-c', \"__import__('unittest')\"])\n"), [])


class CheckLayerDrillVoidTests(unittest.TestCase):
    """The three drills over the check layer (constitution, coverage, move) run the unmutated checks
    first. A tree that is already red makes the run VOID: exit 2, and one line that counts and names
    the failing checks. The constitution drill handed the list itself to %d, so on a red tree it
    raised a TypeError where its two siblings said why they stopped.

    A drill rewrites files of the tree it is loaded from, so no test here runs main() of this tree's
    own drill: each is loaded from a copy under a temporary root, and every path it writes through
    is built from that root when the module loads."""

    #: drill -> its module-level paths, each of which must lie under the root it was loaded from.
    DRILLS = {"polaris-constitution-mutation-drill.py": ["ROOT"],
              "polaris-coverage-mutation-drill.py": ["ROOT"],
              "polaris-move-mutation-drill.py": ["OID4VP_PKG", "ROOT", "VERIFY_PKG", "WEB"]}
    #: What the temporary root's name starts with. The coverage shards measure every file a test
    #: loads, and their data is combined on another runner, where this root never existed: a copy
    #: that was measured is a "No source for code" report error there. .coveragerc omits this name.
    PREFIX = "polaris-runner-test-"

    def setUp(self):
        import pathlib
        import shutil
        import tempfile
        self.root = pathlib.Path(tempfile.mkdtemp(prefix=self.PREFIX)).resolve()
        self.addCleanup(shutil.rmtree, str(self.root))
        (self.root / "scripts").mkdir()
        # The constitution drill finds some of its targets by reading the application's modules.
        (self.root / "polaris_web").mkdir()
        for module in sorted(pathlib.Path(_HERE).parent.joinpath("polaris_web").glob("*.py")):
            if not module.name.startswith("test_"):
                shutil.copy(str(module), str(self.root / "polaris_web"))

    def load(self, script):
        """One drill, loaded from a copy under the temporary root."""
        import shutil
        copy = self.root / "scripts" / script
        shutil.copy(os.path.join(_HERE, script), str(copy))
        spec = importlib.util.spec_from_file_location("void_drill_" + script.split("-")[1], str(copy))
        drill = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(drill)
        return drill

    def void_run(self, script):
        """main() of one drill with two checks already failing: (exit code, stdout, stderr). git reports
        a clean tree and the check layer is not loaded."""
        import contextlib
        import sys
        import types
        from unittest import mock
        drill = self.load(script)
        clean = types.SimpleNamespace(stdout=b"", stderr=b"", returncode=0)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(drill.subprocess, "run", lambda *a, **k: clean), \
                mock.patch.object(drill, "_load_checks", lambda: object()), \
                mock.patch.object(drill, "_build_name_map", lambda mod, root: ["first_check", "second_check"]), \
                mock.patch.object(sys, "argv", [script]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = drill.main()
        return code, out.getvalue(), err.getvalue()

    def test_every_path_of_a_loaded_drill_is_under_the_temporary_root(self):
        import pathlib
        for script, names in self.DRILLS.items():
            with self.subTest(script=script):
                paths = {name: value for name, value in vars(self.load(script)).items()
                         if isinstance(value, pathlib.PurePath)}
                self.assertEqual(sorted(paths), names)
                for name, path in paths.items():
                    self.assertIn(self.root, [path] + list(path.parents), name)

    def test_the_temporary_root_is_one_the_coverage_measure_leaves_out(self):
        with open(os.path.join(os.path.dirname(_HERE), ".coveragerc"), encoding="utf-8") as f:
            omitted = [line.strip() for line in f]
        self.assertIn("*/%s*/*" % self.PREFIX, omitted)
        self.assertTrue(self.root.name.startswith(self.PREFIX), self.root.name)

    def test_a_red_tree_is_void_and_the_line_counts_and_names_the_checks(self):
        for script in self.DRILLS:
            with self.subTest(script=script):
                code, out, err = self.void_run(script)
                self.assertEqual(code, 2)
                self.assertIn("positive control", out)
                self.assertIn("== VOID: 2 check(s) already failing (first_check, second_check).", err)


class ReleaseNotesTests(unittest.TestCase):
    """scripts/polaris-release-notes.sh renders a GitHub release page from a CHANGELOG block. A
    release page resolves a relative link against .../releases/tag/vX, so the rc.66 page's links
    404ed (2026-09-28); its item list had lost the group headings; and a block with no intro
    paragraph printed its first heading as the summary."""

    BLOCK = ("# Changelog\n\n## v9.9.9 — 2026-01-02 (a plain subtitle)\n\n{intro}"
             "### Security\n\n- A fix; [its record](docs/x.md#part) and [a site](https://example.org).\n\n"
             "### Fixed\n\n- **Breaking**: a second fix.\n\n## v9.9.8 — 2026-01-01 (older)\n\n- old\n")

    def render(self, intro, code=0):
        import shutil
        import subprocess
        import tempfile
        d = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(d, "scripts"))
            shutil.copy(os.path.join(_HERE, "polaris-release-notes.sh"), os.path.join(d, "scripts"))
            with open(os.path.join(d, "CHANGELOG.md"), "w", encoding="utf-8") as f:
                f.write(self.BLOCK.format(intro=intro))
            out = subprocess.run(["bash", os.path.join(d, "scripts", "polaris-release-notes.sh"), "9.9.9"],
                                 capture_output=True, text=True, timeout=60)
        finally:
            shutil.rmtree(d)
        self.assertEqual(out.returncode, code, out.stderr)
        return out.stderr if code else out.stdout

    def test_links_point_at_the_tag_and_the_list_keeps_its_groups_folded(self):
        page = self.render("One sentence about the release.\n\n")
        self.assertIn("One sentence about the release.", page)
        self.assertIn("](https://github.com/EgorKhaklin/polaris-id/blob/v9.9.9/docs/x.md#part)", page)
        self.assertIn("](https://example.org)", page)
        self.assertNotIn("](docs/", page)
        details = page.split("### Details")[1]
        self.assertIn("<details>", details)
        self.assertIn("**Security**", details)
        self.assertIn("**Fixed**", details)
        self.assertIn("- **Breaking**: a second fix.", page.split("### Upgrade")[0])

    def test_highlights_stand_above_the_breaking_changes_and_not_in_the_list(self):
        # v1.1.0's block has some 250 lines, all folded: a reader of the page met none of them.
        page = self.render("One sentence.\n\n### Highlights\n\n- A first [fact](docs/y.md).\n- A second one.\n\n")
        head, rest = page.split("### Breaking changes")
        self.assertIn("One sentence.\n\n### Highlights\n\n- A first [fact](https://github.com/"
                      "EgorKhaklin/polaris-id/blob/v9.9.9/docs/y.md).\n- A second one.\n", head)
        for text in ("Highlights", "A first", "A second one"):
            self.assertNotIn(text, rest)
        self.assertIn("**Security**\n\n- A fix;", rest)
        self.assertNotIn("Highlights", self.render("One sentence.\n\n"))

    def test_a_list_too_long_for_github_is_left_to_the_changelog(self):
        # v1.1.0's page came out at 129,674 characters in rehearsal; GitHub refuses a body over 125,000.
        short = self.render("One sentence.\n\n### Fixed\n\n" + "- A line of the list.\n" * 5000 + "\n")
        self.assertIn("<details>", short)
        page = self.render("One sentence.\n\n### Fixed\n\n" + "- A line of the list.\n" * 6000 + "\n")
        self.assertLess(len(page), 10_000)
        self.assertNotIn("<details>", page)
        self.assertNotIn("- A line of the list.", page)
        self.assertIn("- **Breaking**: a second fix.", page)
        self.assertIn("The full entry is in [CHANGELOG.md]", page.split("### Details")[1])

    def test_a_page_too_long_without_its_list_is_an_error(self):
        said = self.render("One sentence.\n\n### Fixed\n\n" + "- **Breaking**: a line.\n" * 6000 + "\n", code=1)
        self.assertIn("GitHub takes 125,000", said)

    def test_the_upgrade_is_the_documented_procedure(self):
        # rc.70's notes told a Linux host to restart polaris.service after `git pull`: the unit only
        # runs `docker compose up -d`, so no migration, no database objects and no new secret applied.
        upgrade = self.render("").split("### Upgrade")[1].split("### Verify this release")[0]
        steps = [ln for ln in upgrade.splitlines() if ln.startswith(("git ", "bash ", "scripts/"))]
        self.assertEqual([s.split("  #")[0].strip() for s in steps],
                         ["git fetch --tags && git checkout v9.9.9", "bash scripts/polaris-generate-secrets.sh",
                          "scripts/polaris-deploy.sh prod --no-pull"])
        self.assertNotIn("systemctl", upgrade)
        # Generic: which files one release lacks belongs in that release's CHANGELOG line, not here.
        self.assertNotIn("rc.70", upgrade)
        self.assertIn("a secret file the stack mounts is missing", upgrade)
        self.assertIn("/blob/v9.9.9/docs/operator/OPERATIONS.md#polaris-version-upgrade", upgrade)

    def test_verify_says_how_to_read_a_silent_success(self):
        verify = self.render("").split("### Verify this release")[1].split("### Details")[0]
        self.assertIn("gh attestation verify sbom-python.spdx.json", verify)
        self.assertIn("`✓ Verification succeeded!`", verify)
        self.assertIn(".github/workflows/sbom.yml@refs/heads/main", verify)
        self.assertIn("a success prints nothing (a failure prints its error)", verify)
        self.assertIn("read its exit status or pass `--format json`", verify)

    def test_a_block_with_no_intro_has_no_summary(self):
        head = self.render("").split("### Breaking changes")[0]
        self.assertNotIn("Security", head)


class AHookIndexIsLeftAlone(unittest.TestCase):
    """setUpModule's effect, not its shape. The suites that build scratch repositories run as the
    tool-tests hook runs them, with GIT_INDEX_FILE and GIT_DIR naming the repository whose commit
    is being made, and that repository's index must come out byte for byte as it went in. Without
    the scrub they wrote their scratch trees into it (2026-10-10: 1680 entries became 1)."""

    def test_the_scratch_repository_suites_leave_the_hook_s_index_unchanged(self):
        import shutil
        import subprocess
        import sys
        import tempfile
        root = tempfile.mkdtemp(prefix="polaris-hook-index-")
        self.addCleanup(shutil.rmtree, root, True)
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org")
        with open(os.path.join(root, "staged.txt"), "w") as f:
            f.write("the commit being made\n")
        for args in (["init", "-q"], ["add", "staged.txt"]):
            subprocess.run(["git", "-C", root, *args], env=env, check=True, capture_output=True)
        index = os.path.join(root, ".git", "index")
        with open(index, "rb") as f:
            before = f.read()
        self.assertTrue(before, "fixture: the hook's index holds the staged file")
        hook = dict(env, GIT_INDEX_FILE=index, GIT_DIR=os.path.join(root, ".git"))
        r = subprocess.run([sys.executable, "-m", "unittest", "test_ship_tool.ZkProverStale",
                            "test_ship_tool.DrillReceiptsLiveInTheClonesGitDirectory",
                            "test_operator_env.DeployRechecksTheSecretsAfterItsOwnPull"],
                           cwd=_HERE, env=hook, capture_output=True, text=True, timeout=600)
        with open(index, "rb") as f:
            after = f.read()
        self.assertEqual(after, before, "a scratch repository wrote into the index of the commit being made")
        self.assertEqual(r.returncode, 0, "the suites failed under a hook's environment:\n" + r.stderr[-3000:])


class SqlSelfTestsAreRead(unittest.TestCase):
    """The load goes on after a failed SQL self-test, so what the tests said has to be read
    (scripts/polaris_sql_self_tests.py). Until 2026-12-23 nothing did: a fresh load printed two
    failures and the job was green."""

    reader = polaris_sql_self_tests

    #: The end of 08_tests.sql in the load that prompted this, verbatim: psql echoes the statement too.
    LOAD = """Failures (if any):
SELECT test_id, description, detail
FROM _test_results
WHERE outcome = 'FAIL';
 test_id |                    description                     |    detail     
---------+----------------------------------------------------+---------------
       2 | A.2: 76 rows total                                 | found 77 rows
      64 | P.1: seed produced six AgencyTrustAttestation rows | count=8
(2 rows)

SELECT format(
    'Total: %s tests, %s passed, %s failed',
               summary                
--------------------------------------
 Total: 91 tests, 89 passed, 2 failed
(1 row)
        RAISE NOTICE 'TEST V7-1 FAIL: cross-individual succession was accepted (C-NEW-1 broken)';
psql:12_v7_constraints.sql:233: NOTICE:  TEST V7-1 PASS: cross-individual succession rejected (C-NEW-1)
"""
    GOOD = LOAD.replace("89 passed, 2 failed", "91 passed, 0 failed")

    def test_a_load_without_a_failure_passes_with_its_number(self):
        self.assertEqual(self.reader.sql_self_tests(self.GOOD), (True, "91 tests, 91 passed, 0 failed"))

    def test_a_failure_is_red_and_named(self):
        passed, said = self.reader.sql_self_tests(self.LOAD)
        self.assertFalse(passed)
        self.assertIn("89 passed, 2 failed", said)
        self.assertIn("found 77 rows", said)
        self.assertIn("P.1: seed produced six", said)

    def test_a_missing_or_second_or_empty_summary_is_red(self):
        line = " Total: 91 tests, 91 passed, 0 failed\n"
        self.assertIn(line, self.GOOD)
        for text in (self.GOOD.replace(line, ""), self.GOOD + line, "",
                     self.GOOD.replace(line, " Total: 0 tests, 0 passed, 0 failed\n"),
                     self.GOOD.replace(line, " Total: 91 tests, 90 passed, 0 failed\n")):
            self.assertFalse(self.reader.sql_self_tests(text)[0])

    def test_a_later_file_that_says_fail_is_red(self):
        passed, said = self.reader.sql_self_tests(self.GOOD.replace("NOTICE:  TEST V7-1 PASS", "NOTICE:  TEST V7-1 FAIL"))
        self.assertFalse(passed)
        self.assertIn("TEST V7-1 FAIL", said)

    def test_the_local_gate_refuses_such_a_database(self):
        done = ship.subprocess.CompletedProcess
        with mock.patch.object(ship.subprocess, "run", return_value=done([], 0, "", "")), \
                mock.patch.object(ship.glob, "glob", return_value=[]):
            with mock.patch.object(ship, "_psql", return_value=done([], 0, self.GOOD, "")):
                ship.make_db("polaris_x", {})
            with mock.patch.object(ship, "_psql", return_value=done([], 0, self.LOAD, "")):
                with self.assertRaises(SystemExit) as refused:
                    ship.make_db("polaris_x", {})
        self.assertIn("found 77 rows", str(refused.exception))

    def test_every_job_that_loads_the_schema_for_a_suite_reads_them(self):
        with open(os.path.join(ship.ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as fh:
            steps = re.split(r"\n      - name: ", fh.read())
        loads = [step for step in steps if step.startswith("Load Polaris schema\n")]
        self.assertGreater(len(loads), 1)
        for load in loads:
            self.assertIn("-f 00_load_all.sql > /tmp/load.log 2>&1", load)
            self.assertIn("python3 ../scripts/polaris_sql_self_tests.py /tmp/load.log", load.rstrip().splitlines()[-1])

    def test_the_command_exits_by_what_it_read(self):
        with tempfile.TemporaryDirectory() as d:
            for text, code, word in ((self.GOOD, 0, "PASS: 91 tests"), (self.LOAD, 1, "FAILED: 91 tests"), ("", 1, "FAILED")):
                path = os.path.join(d, "load.log")
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(self.reader.main([path]), code)
                self.assertIn(word, out.getvalue())


if __name__ == "__main__":
    unittest.main()
