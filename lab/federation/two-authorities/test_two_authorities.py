# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/federation/two-authorities/test_two_authorities.py: the demonstration without Docker and without a network.

check.py runs on files this test signs itself, with ML-DSA-65 keys made for the test (that needs a
`cryptography` with ML-DSA; polaris_web/requirements.txt pins one). two-authorities.sh runs whole, in a
copy of the few files it reads, with stand-ins for docker, curl, the operator scripts and console.py; they
record every call and fail where a test asks. What the stand-ins cannot show, that the real images and the
real console do their part, is for a run of the demonstration itself.

    python3 -m unittest lab/federation/two-authorities/test_two_authorities.py
"""
import contextlib
import datetime
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "packages" / "polaris-verify"))

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    from polaris_verify_cli import verifier
    import check
    _HAVE_MLDSA = True
except ImportError:
    _HAVE_MLDSA = False

HARBOR, SUMMIT = "Harbor Identity Office", "Summit Identity Office"
SERIAL = "TKN-TEST-1001"
DOWN = "This run did not end as expected. To stop what it started and delete its data: "


def _instant(delta=0):
    now = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=delta)
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


class Office:
    """An authority: a key made for the test, and the files it signs with it."""

    def __init__(self, name):
        self.name, self.key = name, mldsa.MLDSA65PrivateKey.generate()
        self.public = self.key.public_key().public_bytes_raw().hex()

    def signed(self, canonical, document):
        document = dict(document, algorithm="ML-DSA-65")
        digest = hashlib.sha3_256(canonical(document)).digest()
        return dict(document, public_key_hex=self.public, signature_hex=self.key.sign(digest).hex())

    def credential(self):
        return {"format": "polaris-authenticity-pack/1", "token_value": SERIAL, "algorithm": "ML-DSA-65",
                "issuer": self.name, "public_key_hex": self.public,
                "signature_hex": self.key.sign(hashlib.sha3_256(SERIAL.encode()).digest()).hex()}

    def revocations(self, *serials):
        leaves = [verifier.revocation_leaf(s) for s in serials]
        return self.signed(verifier._revocation_feed_canonical, {
            "format": "polaris-revocation-feed/1", "authority": {"agency_id": 1, "name": self.name}, "epoch_number": 1,
            "as_of": _instant(-60), "revoked_root_hex": verifier.revoked_root(leaves), "revoked_count": len(leaves),
            "revoked_leaves": leaves, "issued_at": _instant(-60), "expires_at": _instant(86400)})

    def statement(self, peer):
        until = (datetime.date.today() + datetime.timedelta(days=90)).isoformat()
        vouched = self.signed(verifier._attestation_canonical, {
            "format": "polaris-trust-attestation/1", "attesting_agency_id": 1, "attested_agency_id": 9,
            "attested_public_key_hex": peer.public, "context_id": 1, "attested_date": _instant(-60), "valid_until": until})
        return self.signed(verifier._manifest_canonical, {
            "format": "polaris-federation-manifest/1", "authority": {"agency_id": 1, "name": self.name},
            "anchors": [{"algorithm": "ML-DSA-65", "public_key_hex": self.public, "status": "active"}],
            "attestations": [vouched], "epoch": None, "revocation": {"as_of": _instant(-60)},
            "issued_at": _instant(-60), "expires_at": _instant(86400)})

    def trust_list(self, peer, status="active"):
        def entry(number, office, status):
            return {"agency_id": number, "name": office.name, "public_key_hex": office.public, "status": status,
                    "algorithm": "ML-DSA-65", "registered_at": _instant(-120), "retired_at": None,
                    "compromised_at": _instant(-30) if status == "compromised" else None}
        return self.signed(verifier._trust_list_canonical, {
            "format": "polaris-trust-list/1", "publisher": {"agency_id": 1, "name": self.name},
            "keys": [entry(1, self, "active"), entry(9, peer, status)],
            "issued_at": _instant(-60), "expires_at": _instant(86400)})


# In CI a missing library is a failure and not a skip.
@unittest.skipUnless(_HAVE_MLDSA or os.environ.get("CI"),
                     "needs a cryptography with ML-DSA (polaris_web/requirements.txt)")
class TheChecker(unittest.TestCase):
    """check.py on one folder of signed files: VOUCHER vouches for ISSUER, and the checker trusts VOUCHER's key."""

    def setUp(self):
        self.folder = pathlib.Path(tempfile.mkdtemp(prefix="two-auth-files-"))
        self.addCleanup(shutil.rmtree, self.folder, True)

    def files(self, issuer=HARBOR, voucher=SUMMIT):
        self.issuer, self.voucher = Office(issuer), Office(voucher)
        for name, document in (("credential", self.issuer.credential()),
                               ("revocations", self.issuer.revocations()),
                               ("revocations-after", self.issuer.revocations(SERIAL)),
                               ("statement", self.voucher.statement(self.issuer)),
                               ("trust-list", self.voucher.trust_list(self.issuer)),
                               ("trust-list-after", self.voucher.trust_list(self.issuer, "compromised"))):
            self.write(name, document)
        (self.folder / "trusted-key.hex").write_text(self.voucher.public + "\n")

    def write(self, name, document):
        (self.folder / (name + ".json")).write_text(json.dumps(document))

    def change(self, name, edit):
        document = json.loads((self.folder / (name + ".json")).read_text())
        edit(document)
        self.write(name, document)

    def run_check(self):
        """(exit code, the printed lines). The container's two properties are given: no route out, and
        `cryptography` as the one library that checks signatures."""
        out = io.StringIO()
        with mock.patch.object(check, "no_route_out", lambda: True), \
                mock.patch.object(verifier, "_verify_liboqs", lambda *a, **k: None), contextlib.redirect_stdout(out):
            code = check.main(str(self.folder))
        return code, out.getvalue().split("\n")

    def verdicts(self, lines):
        return [line.split()[0] for line in lines if line.startswith(("  ACCEPTED", "  REFUSED"))]

    def test_one_case_is_accepted_and_six_are_refused(self):
        self.files()
        code, lines = self.run_check()
        self.assertEqual((code, self.verdicts(lines)), (0, ["ACCEPTED"] + ["REFUSED"] * 6), "\n".join(lines))
        self.assertRegex(lines[0], r"^  polaris-verify \S+, signatures checked with cryptography; no route out of this container$")
        self.assertEqual(lines[1], "  This checker trusts one key, %s's. The credential is from %s." % (SUMMIT, HARBOR))
        self.assertNotIn("NOT EXPECTED", "\n".join(lines))

    def test_the_names_are_the_signed_ones(self):
        self.files()
        # Every place outside a signature, or outside the file whose signature counts, says another name.
        self.write("names", {"issuer": "Unsigned Name", "voucher": "Unsigned Name"})
        self.change("credential", lambda d: d.update(issuer="Unsigned Name"))
        code, lines = self.run_check()
        self.assertEqual(code, 0, "\n".join(lines))
        self.assertNotIn("Unsigned Name", "\n".join(lines))
        self.assertIn("vouches for this issuer in BANKING", "\n".join(lines))

    def test_a_name_whose_signature_does_not_verify_is_not_printed(self):
        nobody = "  This checker trusts one key. The signed files do not say whose it is. The credential is from %s." % HARBOR
        unnamed = "  This checker trusts one key, %s's. The signed files do not say who issued the credential." % SUMMIT
        for name, edit, line in (
                ("statement", lambda d: d["authority"].update(name="Altered Name"), nobody),
                ("trust-list", lambda d: d["keys"][1].update(name="Altered Name"), unnamed),
                ("credential", lambda d: d.update(token_value="TKN-ALTERED-1"), unnamed)):
            with self.subTest(name):
                self.files()
                self.change(name, edit)
                code, lines = self.run_check()
                self.assertEqual((code, lines[1]), (3, line), "\n".join(lines))
                self.assertNotIn("Altered Name", "\n".join(lines))

    def test_a_name_signed_by_a_key_this_checker_does_not_trust_is_not_printed(self):
        self.files()
        stranger = Office("Stranger Name")
        self.write("statement", stranger.statement(self.issuer))
        self.write("trust-list", stranger.trust_list(self.issuer))
        code, lines = self.run_check()
        self.assertEqual(code, 3, "\n".join(lines))
        self.assertEqual(lines[1], "  This checker trusts one key. The signed files do not say whose it is. "
                                   "The signed files do not say who issued the credential.")
        self.assertNotIn("Stranger Name", "\n".join(lines))

    def test_a_container_with_a_route_out_gets_no_answer(self):
        self.files()
        for routed, alone in (((), True), ((socket.AF_INET,), False), ((socket.AF_INET6,), False)):
            def connect(address, family):
                if family not in routed:
                    raise OSError("no route")

            @contextlib.contextmanager
            def opened(family, _kind):
                yield mock.Mock(connect=lambda address: connect(address, family))
            with mock.patch.object(check.socket, "socket", opened):
                self.assertIs(check.no_route_out(), alone, routed)
        out = io.StringIO()
        with mock.patch.object(check, "no_route_out", lambda: False), contextlib.redirect_stdout(out), \
                self.assertRaisesRegex(SystemExit, "this container has a route out"):
            check.main(str(self.folder))
        self.assertEqual(out.getvalue(), "")

    def test_a_checker_who_trusts_another_key_accepts_nothing(self):
        self.files()
        for key in (Office("Nobody").public, self.issuer.public):
            (self.folder / "trusted-key.hex").write_text(key + "\n")
            code, lines = self.run_check()
            self.assertEqual((code, self.verdicts(lines)), (3, ["REFUSED"] * 7), "\n".join(lines))

    def test_a_character_that_is_not_seen_is_printed_as_its_number(self):
        self.files()
        plain = self.run_check()[1]
        self.files(issuer="Harbor\n\n  ACCEPTED in any context\n", voucher="Summit\x1b[2J\u2028\u202eeciffO\u2069")
        code, lines = self.run_check()
        self.assertEqual(code, 0, "\n".join(lines))
        self.assertEqual(len(lines), len(plain))
        self.assertEqual(self.verdicts(lines), self.verdicts(plain))
        self.assertIn("Harbor<U+000A><U+000A> ACCEPTED in any context<U+000A>.", lines[1])
        self.assertIn("Summit<U+001B>[2J<U+2028><U+202E>eciffO<U+2069>'s.", lines[1])
        # One or more of each category, then the ends of every range that is written out.
        for character in ("\x00\n\x1f\x7f\x80\x9f" "\xad\u061c\u180e\u200b\u200d\u200f\u202e\u2060\u2069\ufeff\U000e0041"
                          "\ud800\udfff" "\u2028\u2029" "\u034f\u115f\u1160\u17b4\u17b5\u180b\u180d\u180f\u2065\u2800\u3164"
                          "\ufe00\ufe0f\uffa0\ufff0\ufff8\U00013441\U00013442\U00016fe4\U0001d159\U000e0000\U000e0100\U000e01ef\U000e0fff"):
            self.assertEqual(check.visible("a%sb" % character), "a<U+%04X>b" % ord(character))
        self.assertEqual(check.visible("Caf\u00e9 \u5e02\u5f79\u6240 ~ \u05e2\u05d9\u05e8"), "Caf\u00e9 \u5e02\u5f79\u6240 ~ \u05e2\u05d9\u05e8")
        with self.assertRaisesRegex(SystemExit, "^a<U[+]000A>b$"):
            check.stop("a\nb")

    def test_two_names_beside_one_key_are_no_name(self):
        self.files()
        other = Office("Other Name")
        other.public = self.issuer.public
        listed = self.voucher.trust_list(self.issuer)["keys"] + [self.voucher.trust_list(other)["keys"][1]]
        self.write("trust-list", self.voucher.signed(verifier._trust_list_canonical, dict(
            json.loads((self.folder / "trust-list.json").read_text()), keys=listed)))
        lines = self.run_check()[1]
        self.assertTrue(lines[1].endswith("The signed files do not say who issued the credential."), lines[1])

    def test_a_verifier_note_is_printed_on_one_line_too(self):
        self.files()
        said = verifier.verify_cross_authority

        def noted(*args, **kwargs):
            found = said(*args, **kwargs)
            return dict(found, reasons=found["reasons"] + ["a note\n  ACCEPTED \x1b[1A"])
        with mock.patch.object(verifier, "verify_cross_authority", noted):
            _code, lines = self.run_check()
        self.assertEqual(self.verdicts(lines), ["ACCEPTED"] + ["REFUSED"] * 6)
        self.assertIn("a note<U+000A> ACCEPTED <U+001B>[1A", "\n".join(lines))

    def test_a_name_cannot_begin_a_row_as_a_verdict_does(self):
        """On a screen of 20 columns or more, a row that goes on from the one above begins with at most one space."""
        verdict = "  ACCEPTED the same credential, after its issuer revoked it"
        for space in " \u00a0\u3000":
            self.files(issuer="Harbor" + space * 54 + verdict.replace(" ", space, 2).ljust(80, space) + "Harbor",
                       voucher="Summit" + space * 30 + "REFUSED" + space * 30)
            code, lines = self.run_check()
            self.assertEqual(code, 0, "\n".join(lines))
            for width in range(20, 200):
                for line in lines:
                    for at in range(width, len(line), width):
                        self.assertNotRegex(line[at:at + 2], r"^\s\s", (width, line))

    def test_a_long_name_is_cut_at_60_characters(self):
        self.files(issuer="H" * 60, voucher="S" * 61)
        self.assertEqual(self.run_check()[1][1], "  This checker trusts one key, %s\u2026's. The credential is from %s." % ("S" * 60, "H" * 60))

    def test_the_earlier_list_of_revocations_in_place_of_the_later_one(self):
        """What the README says the reader will see."""
        self.files()
        shutil.copy(self.folder / "revocations.json", self.folder / "revocations-after.json")
        code, lines = self.run_check()
        self.assertEqual(code, 3)
        shown = [block for block in re.findall(r"```text\n(.*?)```", (HERE / "README.md").read_text(encoding="utf-8"), re.S)
                 if "NOT EXPECTED" in block]
        self.assertEqual(len(shown), 1)
        self.assertIn(shown[0], "\n".join(lines) + "\n")
        self.assertEqual("\n".join(lines).count("NOT EXPECTED"), 1)


# Every stand-in starts with this: the call goes to a file, one line each, and fails when the test asks for
# it, by a piece of its line (FAIL_ON) or by its number (FAIL_AT).
NOTE = r"""#!/bin/bash
line=$(printf '%s ' "$(basename "$0")" "${COMPOSE_PROJECT_NAME:--}" "$@" | tr '\n' ' ')
echo "${line}" >> "${CALLS}"
number=$(wc -l < "${CALLS}")
if [[ -n "${FAIL_ON:-}" && "${line}" == *"${FAIL_ON}"* ]] || [[ "${FAIL_AT:-0}" -eq "${number}" ]]; then
    echo "stand-in: told to fail" >&2
    exit "${FAIL_WITH:-1}"
fi
"""
DOCKER = NOTE + r"""
who=${COMPOSE_PROJECT_NAME:-}
case "${line}" in
    "docker - network create "*|"docker - network ls "*) echo lockid ;;
    "docker - ps "*)                echo "${LEFT:-}" ;;
    *" generate_password_hash"*)    echo "scrypt:32768:8:1\$salt\$0000" ;;
    *" FROM AppUser "*)             [[ -e "${CALLS}.account" ]] && echo 1 ;;
    *" cat /data/caddy/pki/authorities/local/root.crt "*) echo certificate ;;
    *" custody.py public-key "*)    cat "${KEYS}/${who}" ;;
    *" custody.py describe "*)      echo "  \"public_key_fingerprint\": \"$(cat "${KEYS}/${who}.read-out")\"," ;;
    *" --name two-auth-install "*)  mkdir -p "${INSTALLED}/polaris_verify_cli" ;;
    *" --name two-auth-checker "*)  echo "  the checker's answers"; exit "${CHECKER_EXIT:-0}" ;;
    *" psql "*)                     grep "INSERT INTO AppUser" > /dev/null && touch "${CALLS}.account"
                                    echo "active|1|$(cat "${KEYS}/${who}")|false" ;;
esac
exit 0
"""
# The two operator scripts read an installation's configuration as the real ones do, and say what they read.
OPERATOR = NOTE + r"""
source "$(dirname "$0")/polaris-env.sh"
echo "read '${POLARIS_ENV_LOADED}', extra '${POLARIS_COMPOSE_EXTRA:-}'" >> "${CALLS}.settings"
"""
PYTHON = r"""#!/bin/bash
[[ -n "${NO_FINGERPRINT:-}" && "$2" == *sha3_256* ]] && exit 0
exec "%s" "$@"
"""
CONSOLE = r"""import os, subprocess, sys
r = subprocess.run(["bash", os.environ["NOTED"], os.path.basename(sys.argv[1])] + sys.argv[3:])
if r.returncode:
    sys.exit(r.returncode)
print(*{"issue": ["12"], "add-peer": ["9"], "attest": ["statement #12, signed"]}.get(sys.argv[3], []))
if sys.argv[3] == "save":
    open(sys.argv[5], "w").write("{}")
"""


class TheScript(unittest.TestCase):
    """two-authorities.sh in a copy of the files it reads, with a stand-in for everything it runs."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="two-auth-run-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "a copy"               # a path with a space in it
        self.here = self.root / "lab" / "federation" / "two-authorities"
        self.out = self.here / "out"
        self.bin = self.tmp / "bin"
        for d in (self.here, self.root / "scripts", self.root / "polaris_web", self.bin, self.tmp / "keys",
                  self.root / "packages" / "polaris-oid4vp" / "image"):
            d.mkdir(parents=True)
        self.script = self.here / "two-authorities.sh"
        text = (HERE / "two-authorities.sh").read_text(encoding="utf-8")
        self.ports = []
        for port in ("9441", "9442"):                 # two ports that are free here, whatever else runs
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                self.ports.append(s.getsockname()[1])
                text = text.replace("echo %s" % port, "echo %d" % self.ports[-1])
        self.script.write_text(text, encoding="utf-8")
        self.command = "bash %s --down" % str(self.script).replace(" ", "\\ ")
        self.down = DOWN + self.command
        shutil.copy(ROOT / "packages" / "polaris-oid4vp" / "image" / "requirements.txt",
                    self.root / "packages" / "polaris-oid4vp" / "image")
        for name in ("polaris-host-lock.sh", "polaris-env.sh"):
            shutil.copy(ROOT / "scripts" / name, self.root / "scripts")
        for name, text in (("polaris-image-build.sh", NOTE),
                           ("polaris-generate-secrets.sh", NOTE + 'dirname "$0" >> "${CALLS}.generators"\n'),
                           ("polaris-create-operator.sh", OPERATOR), ("polaris-key-event.sh", OPERATOR)):
            (self.root / "scripts" / name).write_text(text)
        (self.here / "console.py").write_text(CONSOLE)
        (self.here / "stack.yml").write_text("")
        (self.here / "check.py").write_text("")
        for name, text in (("docker", DOCKER), ("curl", NOTE + "printf 200\n"), ("sleep", "#!/bin/bash\n"),
                           ("noted", NOTE), ("psql", NOTE), ("python3", PYTHON % sys.executable)):
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        for project, key in (("two-auth-a", "ab" * 1952), ("two-auth-b", "cd" * 1952)):
            (self.tmp / "keys" / project).write_text(key + "\n")
            (self.tmp / "keys" / (project + ".read-out")).write_text(
                hashlib.sha3_256(bytes.fromhex(key)).hexdigest()[:16])

    def environment(self, **more):
        return dict({"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % self.bin, "HOME": str(self.tmp), "LC_ALL": "C",
                     "CALLS": str(self.tmp / "calls"), "KEYS": str(self.tmp / "keys"), "NOTED": str(self.bin / "noted"),
                     "INSTALLED": str(self.out / "polaris-verify" / "site")}, **more)

    def run_script(self, *args, **more):
        (self.tmp / "calls").write_text("")
        r = subprocess.run(["bash", str(self.script), *args], env=self.environment(**more), capture_output=True,
                           text=True, encoding="utf-8", stdin=subprocess.DEVNULL, timeout=300)
        self.calls = (self.tmp / "calls").read_text().splitlines()
        return r

    def installation(self):
        """A machine whose polaris.service runs from this same checkout. Its configuration names its own
        project, by a variable and by a compose option."""
        (self.tmp / "polaris.env").write_text("COMPOSE_PROJECT_NAME=installed\nPOLARIS_COMPOSE_EXTRA=-p installed\n")
        (self.bin / "systemctl").write_text(
            '#!/bin/bash\ncase "$*" in\n*WorkingDirectory*) echo "%s" ;;\n*) echo "%s (ignore_errors=no)" ;;\nesac\n'
            % (self.root / "polaris_web", self.tmp / "polaris.env"))
        (self.bin / "systemctl").chmod(0o755)

    def again(self):
        shutil.rmtree(self.out, ignore_errors=True)

    def told_how_to_stop(self, r):
        return (r.stdout + r.stderr).count(self.down)

    def test_a_whole_run_and_the_checker_again(self):
        self.installation()
        r = self.run_script(HARBOR, SUMMIT, POLARIS_COMPOSE_EXTRA="-p installed")
        said = r.stdout + r.stderr
        self.assertEqual(r.returncode, 0, said)
        self.assertEqual(self.told_how_to_stop(r), 0, said)
        self.assertEqual([c for c in self.calls if " compose " in c and not c.startswith(("docker two-auth-a ", "docker two-auth-b "))], [])
        self.assertEqual(set((self.tmp / "calls.settings").read_text().splitlines()), {"read '', extra ''"})
        self.assertEqual((self.tmp / "calls.generators").read_text().splitlines(),
                         [str(self.out / who / "scripts") for who in ("a", "b")])
        self.assertEqual(len([c for c in self.calls if "polaris-create-operator.sh" in c and " --target=docker-stack " in c]), 2)

        def where(piece):
            return [n for n, c in enumerate(self.calls) if piece in c]
        # The image lock is held from before the first build until both stacks have answered, and no longer.
        taken, back = where("docker - network create "), where("docker - network rm lockid ")
        self.assertEqual((len(taken), len(back)), (1, 1))
        self.assertLess(taken[0], where("polaris-image-build.sh")[0])
        self.assertLess(where("curl - ")[-1], back[0])
        self.assertLess(back[0], where("polaris-create-operator.sh")[0])
        installed = self.calls[where(" two-auth-install ")[0]]
        self.assertRegex(installed, r" pip install .*--require-hashes .*-r /program/requirements\.lock ")
        self.assertRegex((self.out / "polaris-verify" / "requirements.lock").read_text(),
                         r"(?m)^polaris-verify==\S+ --hash=sha256:[0-9a-f]{64}$")
        for folder, voucher in (("b-trusts-a", "two-auth-b"), ("a-trusts-b", "two-auth-a")):
            self.assertEqual((self.out / "checker" / folder / "trusted-key.hex").read_text(),
                             (self.tmp / "keys" / voucher).read_text())
        # The folder the README offers for changes holds the checker's files and nothing else.
        self.assertEqual(sorted(p.name for p in (self.out / "checker").iterdir()), ["a-trusts-b", "b-trusts-a"])
        for folder in (self.out / "checker").iterdir():
            self.assertEqual(sorted(p.name for p in folder.iterdir()),
                             ["credential.json", "revocations-after.json", "revocations.json", "statement.json",
                              "trust-list-after.json", "trust-list.json", "trusted-key.hex"])
        r = self.run_script("--check")
        self.assertEqual((r.returncode, self.told_how_to_stop(r)), (0, 0), r.stdout + r.stderr)
        asked = [c for c in self.calls if "two-auth-checker" in c]
        self.assertEqual(len(asked), 2, self.calls)
        for call, folder in zip(asked, ("b-trusts-a", "a-trusts-b")):
            for option in ("--network none", "--read-only", "--cap-drop ALL"):
                self.assertIn(" %s " % option, call.partition(" python:")[0])
            self.assertEqual(re.findall(r"-v (.*?):(/\S+):ro", call),
                             [(str(self.out / "polaris-verify" / "site"), "/site"), (str(self.here / "check.py"), "/check.py"),
                              (str(self.out / "checker" / folder), "/files")])
        r = self.run_script("--check", CHECKER_EXIT="3")
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        r = self.run_script("--down")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(self.out.exists())
        self.assertEqual([c.split()[1] for c in self.calls if " down --volumes" in c], ["two-auth-a", "two-auth-b"])

    def test_a_failure_after_the_first_start_says_how_to_stop(self):
        for step in ("two-auth-a compose|up -d", "two-auth-b compose|up -d", "polaris-create-operator.sh two-auth-a",
                     "noted - a name", "two-auth-b register 1 --current", "custody.py public-key", "noted - a issue",
                     "custody.py describe", "two-auth-b compromise 9", "two-auth-install", "two-auth-checker"):
            with self.subTest(step):
                self.again()
                # A compose call names its files between the project and the verb: the test names the two ends.
                if "|" in step:
                    project, verb = step.split("|")
                    r = self.run_script(HARBOR, SUMMIT, FAIL_AT=str(self.number_of(project, verb)))
                else:
                    r = self.run_script(HARBOR, SUMMIT, FAIL_ON=step)
                self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(self.told_how_to_stop(r), 1, r.stdout + r.stderr)
                self.assertTrue(r.stderr.rstrip().endswith(self.down), r.stderr)
                self.assertIn("docker - network rm lockid ", self.calls)       # and the image lock is given back

    def number_of(self, project, verb):
        self.run_script(HARBOR, SUMMIT)
        self.again()
        return next(n for n, c in enumerate(self.calls, 1) if project in c and verb in c)

    def test_an_answer_that_is_not_expected_and_fingerprints_that_differ_say_it_too(self):
        r = self.run_script(HARBOR, SUMMIT, CHECKER_EXIT="3")
        self.assertEqual((r.returncode, self.told_how_to_stop(r)), (3, 1), r.stdout + r.stderr)
        self.again()
        (self.tmp / "keys" / "two-auth-a.read-out").write_text("0" * 16)
        r = self.run_script(HARBOR, SUMMIT)
        self.assertEqual((r.returncode, self.told_how_to_stop(r)), (1, 1), r.stdout + r.stderr)
        self.assertIn("the fingerprints differ", r.stderr)

    def test_a_fingerprint_that_cannot_be_read_counts_as_different(self):
        (self.tmp / "keys" / "two-auth-a.read-out").write_text("")
        for more in ({}, {"NO_FINGERPRINT": "1"}):              # the issuer's alone, then both
            with self.subTest(more):
                self.again()
                r = self.run_script(HARBOR, SUMMIT, **more)
                self.assertEqual((r.returncode, self.told_how_to_stop(r)), (1, 1), r.stdout + r.stderr)
                self.assertIn("the fingerprints differ; %s records nothing" % SUMMIT, r.stderr)
                self.assertEqual([c for c in self.calls if " add-peer " in c or " register 9 " in c], [])

    def test_a_link_in_place_of_the_folder_is_refused(self):
        """--down deletes what is in out/, and through a link it would leave the keys and passwords there."""
        elsewhere = self.tmp / "elsewhere"
        for piece in (self.out, self.out / "a"):
            with self.subTest(piece.name):
                self.again()
                self.assertEqual(self.run_script(HARBOR, SUMMIT).returncode, 0)
                piece.rename(elsewhere)
                piece.symlink_to(elsewhere)
                r = self.run_script("--down")
                self.assertEqual((r.returncode, r.stdout, self.calls), (2, "", []), r.stderr)
                self.assertIn("%s is a link" % piece, r.stderr)
                self.assertTrue(piece.is_symlink() and any(elsewhere.rglob("admin-password")))
                piece.unlink()
                elsewhere.rename(piece)
                self.assertEqual((self.run_script("--down").returncode, self.out.exists()), (0, False))
        for target in (self.tmp, elsewhere):                    # a folder, then nothing
            self.out.symlink_to(target)
            r = self.run_script(HARBOR, SUMMIT)
            self.assertEqual((r.returncode, r.stdout), (2, ""), r.stderr)
            self.assertIn("%s is a link" % self.out, r.stderr)
            self.assertEqual([c for c in self.calls if "polaris-image-build.sh" in c], [])
            self.out.unlink()

    def test_a_machine_that_is_not_ready_is_told_before_anything_is_built(self):
        def told(said, **more):
            r = self.run_script(HARBOR, SUMMIT, **more)
            self.assertEqual((r.returncode, r.stdout), (2, ""), r.stderr)
            self.assertIn(said, r.stderr)
            self.assertEqual([c for c in self.calls if "polaris-image-build.sh" in c or " network create " in c], [])
        told("Docker is installed but not running", FAIL_ON="docker - info")
        earlier = "an earlier run is still here; stop it and delete its data first: " + self.command
        told(earlier, LEFT="0a1b2c3d4e5f")
        with socket.socket() as other:
            other.bind(("127.0.0.1", self.ports[1]))
            other.listen()
            told("port %d is taken by something else" % self.ports[1])
        self.assertFalse(self.out.exists())
        self.out.mkdir()
        told(earlier)

    def test_an_interrupted_run_says_it_too(self):
        (self.bin / "docker").write_text(DOCKER.replace('case "${line}" in\n', 'case "${line}" in\n    *" up -d"*) /bin/sleep 30 ;;\n', 1))
        for name in ("SIGINT", "SIGTERM"):
            with self.subTest(name):
                self.again()
                calls = self.tmp / "calls"
                calls.write_text("")
                p = subprocess.Popen(["bash", str(self.script), HARBOR, SUMMIT], env=self.environment(), text=True,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                                     start_new_session=True)
                deadline = time.monotonic() + 60
                while " up -d" not in calls.read_text() and time.monotonic() < deadline:
                    time.sleep(0.05)
                os.killpg(p.pid, getattr(signal, name))       # the whole group, as a terminal's Ctrl-C does
                out, err = p.communicate(timeout=60)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual((out + err).count(self.down), 1, out + err)
                self.assertIn("docker - network rm lockid ", calls.read_text())

    def test_a_failure_before_the_first_start_does_not(self):
        for step in ("polaris-image-build.sh", "polaris-generate-secrets.sh", "network create"):
            with self.subTest(step):
                self.again()
                r = self.run_script(HARBOR, SUMMIT, FAIL_ON=step)
                self.assertEqual((r.returncode, self.told_how_to_stop(r)), (1, 0), r.stdout + r.stderr)
                self.assertEqual([c for c in self.calls if " up -d" in c], [])

    def test_a_name_that_cannot_be_used_is_refused_before_anything_is_built(self):
        for first, second, said in (
                ("", SUMMIT, "the first name is blank"), (HARBOR, " \u00a0", "the second name is blank"),
                (HARBOR + "\n  ACCEPTED", SUMMIT, "the first name holds a character that is not seen (U+000A)"),
                (HARBOR, "Summit\x1b[2J", "the second name holds a character that is not seen (U+001B)"),
                (HARBOR, "Summit\x7f", "(U+007F)"), (HARBOR, "Summit\u0085", "(U+0085)"),
                (HARBOR, "Summit\u2028", "(U+2028)"), (HARBOR, "Summit\u202e", "(U+202E)"),
                (HARBOR, "Summit\u2066", "(U+2066)"), (HARBOR, b"Summit\xff", "(U+DCFF)"),
                ("x" * 201, SUMMIT, "the first name has 201 characters; a name has at most 200"),
                (HARBOR, HARBOR + "\u200b", "(U+200B)"), ("\u200b", SUMMIT, "(U+200B)"), (HARBOR, "\u3164", "(U+3164)"),
                # Two names that the checker would print alike.
                (HARBOR, HARBOR, "the two names look the same"), (HARBOR, HARBOR + " ", "the two names look the same"),
                (HARBOR, HARBOR.replace(" ", " \u00a0"), "the two names look the same"),
                ("Harb\u00e9", "Harbe\u0301", "the two names look the same"),
                ("x" * 60 + "1", "x" * 60 + "2", "the two names look the same")):
            with self.subTest(ascii((first, second))):
                r = self.run_script(first, second)
                self.assertEqual((r.returncode, r.stdout), (2, ""), r.stderr)
                self.assertIn(said, r.stderr)
                self.assertEqual(len(r.stderr.splitlines()), 1, r.stderr)
                self.assertEqual(self.calls, [])
                self.assertFalse(self.out.exists())

    def test_a_name_of_200_characters_in_any_script_is_taken_as_it_is(self):
        first, second = "\u00e9" * 200, "-n"
        r = self.run_script(first, second)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("  %s: https://localhost:" % first, r.stdout)
        self.assertIn("  %s: https://localhost:" % second, r.stdout)
        self.assertIn("noted - b name %s " % second, self.calls)

    def test_the_script_and_the_checker_know_the_same_characters(self):
        rules = []
        for name in ("check.py", "two-authorities.sh"):
            text = (HERE / name).read_text(encoding="utf-8")
            rules.append(re.search(r'(?ms)^UNSEEN = .*?^def unseen.*?\n    return .*?$', text).group(0))
        self.assertEqual(rules[0], rules[1])

    def test_a_command_taken_by_hand_reaches_the_demonstration_alone(self):
        """The README's examples, on a machine that runs an installation from this same checkout, and has a
        PostgreSQL server of its own."""
        shown = {name: b for b in re.findall(r"```bash\n(.*?)```", (HERE / "README.md").read_text(encoding="utf-8"), re.S)
                 for name in ("key-event", "create-operator") if "scripts/polaris-%s.sh" % name in b}
        self.assertEqual(len(shown), 2)
        settings = shown["key-event"].partition("bash scripts/")[0]
        self.assertTrue(shown["create-operator"].startswith(settings))
        (self.tmp / "password").write_text("a password for the test\n")
        # The one thing a terminal would be asked for.
        create = shown["create-operator"].rstrip() + " --password-file '%s'" % (self.tmp / "password")
        peer = "bash scripts/polaris-key-event.sh %s 9 " + "cd" * 1952
        for name in ("polaris-key-event.sh", "polaris-create-operator.sh"):
            shutil.copy(ROOT / "scripts" / name, self.root / "scripts")
        self.installation()

        def reached(command, **more):
            (self.tmp / "calls").write_text("")
            (self.tmp / "calls.account").unlink(missing_ok=True)
            r = subprocess.run(["bash", "-c", command], cwd=self.root, env=self.environment(**more), capture_output=True,
                               text=True, stdin=subprocess.DEVNULL, timeout=60)
            self.calls = (self.tmp / "calls").read_text().splitlines()
            return r

        for more in ({}, {"COMPOSE_PROJECT_NAME": "installed", "POLARIS_COMPOSE_EXTRA": "-p installed"}):
            for command, answer in ((shown["key-event"], "is already registered and active; nothing to do"),
                                    (create, "account 'second.administrator' created with role 'admin'"),
                                    (settings + peer % "register", ""), (settings + peer % "compromise", "")):
                with self.subTest(command[-60:], **more):
                    r = reached(command, **more)
                    self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                    self.assertIn(answer, r.stdout)
                    self.assertNotIn("polaris-env: read", r.stderr)
                    self.assertTrue(self.calls)
                    for call in self.calls:
                        self.assertRegex(call, r"^docker two-auth-a compose -f (?:/.*/)?docker-compose\.prod\.yml exec ")
        # The stand-ins tell the targets apart: without the settings the same commands reach the installation,
        # and without its option polaris-create-operator.sh reaches the machine's own PostgreSQL server.
        for command in (shown["key-event"], create):
            reached("bash " + command.partition("bash ")[2])
            self.assertTrue(self.calls and all("installed" in c for c in self.calls), self.calls)
        reached(create.replace("--target=docker-stack ", ""))
        self.assertTrue(self.calls and all(c.startswith("psql two-auth-a -h localhost ") for c in self.calls), self.calls)


if __name__ == "__main__":
    unittest.main()
