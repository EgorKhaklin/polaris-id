# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The changed copies of the engine: what a verifier has to refuse, sent by an engine that sends it.

usage: copies.py DIRECTORY   makes every copy under DIRECTORY, which must not exist yet

The unchanged engine sends none of this: its inspector stops it. So each copy leaves out the one call
of the inspector, and all but lv-copy change what is sent, one line for each format. CHANGES names
the files and the lines. lv-copy has to be accepted, so what refuses another copy is its one change.

The copies start from the project the measured engine was built in (ENGINE_INSTALL), and stay in
DIRECTORY, outside the tree. Beside each, NAME.diff is the difference as text. A copy whose classes
differ from the measured engine's in any file but the changed ones is not used.
"""

import difflib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import zipfile

SOURCES = "src/main/kotlin/engine/vp/"
INSTALL = "build/install/polaris-wallet-engine"
UNINSPECTED = ("Session.kt", "                Inspector(spent.consented, setup.clock).check(text)\n", "")
OTHER_CLIENT = '"x509_san_dns:other.example"'
TRANSCRIPT = "Transcript.sessionTranscriptBytes(consented.clientId, consented.nonce, "
B64 = "java.util.Base64"

# name: (file, what stands there, what stands there in the copy), the first for dc+sd-jwt and the last for mso_mdoc
CHANGES = {
    "lv-copy": [],
    "lv-nonce": [
        ("Custody.kt", 'put("nonce", spent.consented.nonce)', 'put("nonce", spent.consented.nonce + "x")'),
        ("Custody.kt", TRANSCRIPT, TRANSCRIPT.replace("consented.nonce", 'consented.nonce + "x"')),
    ],
    # Both formats' signatures are made in this line.
    "lv-holder-signature": [
        ("Custody.kt", "area.sign(alias, input).toCoseEncoded()",
         "area.sign(alias, input).toCoseEncoded().also { it[it.size - 1] = (it.last().toInt() xor 1).toByte() }"),
    ],
    "lv-aud": [
        ("Custody.kt", 'put("aud", spent.consented.clientId)', 'put("aud", %s)' % OTHER_CLIENT),
        ("Custody.kt", TRANSCRIPT, TRANSCRIPT.replace("consented.clientId", OTHER_CLIENT)),
    ],
    # The given name and the date of birth, changed before the holder signs.
    "lv-value": [
        ("Consented.kt", "pieces.map { it.bytes }",
         "pieces.map { String(%s.getUrlDecoder().decode(it.bytes)).replace(\"Erika\", \"Erikb\") }"
         ".map { %s.getUrlEncoder().withoutPadding().encode(it.encodeToByteArray()) }" % (B64, B64)),
        ("Assembler.kt", "add(RawCbor(item.bytes))",
         'add(RawCbor(String(item.bytes, Charsets.ISO_8859_1).replace("1971-09-01", "1971-09-02").toByteArray(Charsets.ISO_8859_1)))'),
    ],
}


def write(project, directory, name):
    """The sources of one copy, and its difference from the engine that is measured."""
    copy = directory / name
    shutil.copytree(project, copy, ignore=shutil.ignore_patterns("test-results", "reports", "tmp"))
    shutil.rmtree(copy / INSTALL)
    difference = []
    for file, old, new in [UNINSPECTED, *CHANGES[name]]:
        path = copy / SOURCES / file
        before = path.read_text(encoding="utf-8")
        if before.count(old) != 1:
            raise SystemExit("%s: %s holds %d times: %s" % (name, file, before.count(old), old.strip()))
        path.write_text(before.replace(old, new), encoding="utf-8")
    for file in sorted({"Session.kt", *(change[0] for change in CHANGES[name])}):
        texts = [(root / SOURCES / file).read_text(encoding="utf-8").splitlines(keepends=True) for root in (project, copy)]
        difference += difflib.unified_diff(*texts, SOURCES + file, SOURCES + file, n=0)
    (directory / (name + ".diff")).write_text("".join(difference), encoding="utf-8")


def build(directory):
    """Every copy, in the image and with the dependencies run.sh used, and without a network."""
    each = 'for copy in "$@"; do gradle --offline --console=plain -q -p "/copies/$copy" installDist || exit 1; done'
    done = subprocess.run(
        ["docker", "run", "--rm", "--name", "wallet-live-copies", "--network", "none", "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE",
         "--security-opt", "no-new-privileges", "-v", "%s:/copies" % directory,
         "-v", "%s:/home/gradle/.gradle" % os.environ.get("GRADLE_CACHE_VOLUME", "polaris-gradle-cache"),
         os.environ["ENGINE_IMAGE"], "bash", "-c", each, "copies", *CHANGES],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    if done.returncode:
        raise SystemExit("a copy was not built:\n" + done.stdout[-4000:])


def classes(install):
    """Every entry of the engine's own jar, and every other file of the install."""
    jar, = pathlib.Path(install).glob("lib/polaris-wallet-engine*.jar")
    with zipfile.ZipFile(jar) as entries:
        inside = {name: entries.read(name) for name in entries.namelist()}
    rest = {str(file.relative_to(install)): file.read_bytes() for file in pathlib.Path(install).rglob("*") if file.is_file() and file != jar}
    return inside, rest


def changed(measured, copy):
    """The source files whose classes are not the measured engine's. Any other difference ends it."""
    (ours, beside), (theirs, others) = classes(measured), classes(copy)
    differ = {name for name in ours.keys() | theirs.keys() if ours.get(name) != theirs.get(name)}
    if beside != others or any(not name.startswith("engine/vp/") for name in differ):
        raise SystemExit("%s differs from the measured engine outside engine/vp" % copy)
    return {name.removeprefix("engine/vp/").removesuffix(".class").split("$")[0].removesuffix("Kt") + ".kt" for name in differ}


def main(args):
    if len(args) != 1:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    from driver import digest
    directory, install = pathlib.Path(args[0]).resolve(), pathlib.Path(os.environ["ENGINE_INSTALL"]).resolve()
    directory.mkdir()
    for name in CHANGES:
        write(install.parents[2], directory, name)
    build(directory)
    built = {}
    for name, changes in CHANGES.items():
        there = changed(install, directory / name / INSTALL)
        # Share is written in Consented.kt, so a class is named for what it is and not for its file.
        named = {"Session.kt", *(file for file, _, _ in changes)}
        if {"Consented.kt" if file == "Share.kt" else file for file in there} != named:
            raise SystemExit("%s: the classes of %s differ, not those of %s" % (name, sorted(there), sorted(named)))
        built[name] = digest(directory / name / INSTALL)
        print("%-20s %s" % (name, ", ".join(sorted(named))))
    (directory / "built.json").write_text(json.dumps({"measured": digest(install), "copies": built}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
