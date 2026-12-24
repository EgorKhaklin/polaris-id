#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""
polaris-verify.py — a DETACHED authenticity verifier for a Polaris credential.

The engine that runs when the dashboard is unplugged (roadmap P-E1). A relying
party (a bank, a border kiosk, anyone) verifies a Polaris credential OFFLINE,
with NO Polaris backend, NO Postgres, and NO Polaris code on the box — only a
standard ML-DSA-65 library. It reads an "authenticity pack" (the self-contained
credential exported by `GET /api/tokens/<id>/authenticity-pack`) and checks that
the ML-DSA-65 signature is genuine.

This proves AUTHENTICITY (the token was signed by the holder of a given key), not
current AUTHORIZATION (whether the token is ACTIVE right now) — those are two
different questions with two different freshness needs (see
docs/design/verification-scaling.md). Authorization is a tiny online call to
`GET /api/tokens/<id>/verify`; authenticity is this, and it needs no network.

    python3 polaris-verify.py --pqc-provider auto --pack credential.json --issuer-anchor issuer.json
    cat credential.json | python3 polaris-verify.py --pqc-provider auto --issuer-anchor issuer.json --json

Verifies the SAME thing the server does: the signature over SHA3-256(token_value)
under ML-DSA-65, checked against the public key IN the pack (a self-contained
authenticity proof), and — with --issuer-anchor — that that public key is one the
issuer has published (so it is genuinely the issuer's key, not an attacker's).

Two independent witnesses, exactly like Polaris issuance: liboqs (primary) and
cryptography/OpenSSL (a second, independent implementation). They must AGREE.

Exit code 0 iff the signature is valid AND either the key is in the --issuer-anchor
trust root or the caller passed --signature-only; 2 when it is invalid, untrusted, or no
trust root was given (an abstention: a genuine signature is not a trusted issuer, since
2026-09-17); 3 when the check could not run (an unreadable input, a missing dependency or
polaris-zk binary); 4 when it refused to start (no cryptography declared, or an argument it
does not take). The README's exit-code table is the full list.

Dependencies: liboqs-python with the liboqs shared library (primary). Optionally
`cryptography>=48` on OpenSSL 3.5+ for the independent second witness.
"""
import argparse
import contextlib
import hashlib
import json
import os
import sys

_VERIFIER_VERSION = "9.330"   # P8.8b: pinned copies of this file self-identify to the compatibility suite
_ALG = "ML-DSA-65"          # the default parameter set
# P8.8a: the accepted FIPS 204 parameter sets -> (cryptography witness class, public key
# bytes, signature bytes). ML-DSA-44 is below the floor and is rejected like any unknown
# algorithm; a verifier never guesses a parameter set from a key it was not told about.
_ACCEPTED = {"ML-DSA-65": ("MLDSA65PublicKey", 1952, 3309), "ML-DSA-87": ("MLDSA87PublicKey", 2592, 4627),
             "Falcon-padded-1024": (None, 1793, 1280)}
# 2026-10-05: verification of the FN-DSA family (FIPS 206, in development). The wire name is the scheme
# liboqs implements, round-3 Falcon-1024 with fixed-length (padded) signatures, because FIPS 206
# is not final and its encoding may still change; calling these bytes "FN-DSA" would claim a
# conformance no one can test yet. Only the category-5 set is accepted: Falcon-512 is category 1,
# below the floor ML-DSA-44 already marks. The fixed length leaves a signature's size telling
# nothing. cryptography carries no Falcon, so liboqs is the one witness here; the second,
# independent implementation is @noble/post-quantum in the TypeScript SDK, and the conformance
# vectors bind the two (conformance/make_fndsa_vectors.py). This verifier only verifies; Polaris
# signs under it only as an experimental signer, outside production (polaris_web/custody.py),
# while FIPS 206 is in development (lab/strategy/015).


_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _unhex(s):
    """`bytes.fromhex`, minus the whitespace it skips between bytes.

    A hex field holds hex digits and nothing else. `bytes.fromhex` also accepts a space between
    two bytes, so a signature written that way verified here and was refused by the TypeScript
    SDK, which in turn read "eg" as 0x0e and accepted what this refused: the same artifact, two
    verdicts. Every hex field is read through this, so all three verifiers read it one way. The
    exceptions are bytes.fromhex's own: TypeError for a value that is not a string, ValueError
    for one that is not hex.
    """
    if isinstance(s, str) and (len(s) % 2 or not _HEX_DIGITS.issuperset(s)):
        raise ValueError("not hex: a hex field holds hex digits and nothing else")
    return bytes.fromhex(s)


def _window_within(issued_at, expires_at, max_window_seconds):
    """Is this artifact's stated window no wider than the caller's cap?

    Two functions hand-rolled `if (ea - ia).total_seconds() > max_window_seconds` and failed
    OPEN on a non-finite cap: `anything > nan` is False, so a 99-year window passed as fresh
    while `_verify_window`, which writes the same test as `0 < window <= max`, refused it.
    Written once, as a predicate that answers False whenever it cannot answer.
    """
    if not _finite(max_window_seconds):
        return False
    try:
        width = (expires_at - issued_at).total_seconds()
    except (TypeError, AttributeError):
        return False
    return 0 < width <= max_window_seconds


def _finite(x):
    """True for a real, finite number. Not `math.isfinite` alone: a bool is an int in Python
    and `True` is not an epoch number, a use count or a spending limit.

    Three separate holes on 2026-09-17 were the same shape: a NaN walked past an
    `isinstance(x, (int, float))` test and then made every comparison against it False,
    which silently turned a refusal into an acceptance.

    This used to claim that every numeric comparison in the file which decides something
    goes through here. Four call sites carried that sentence, and a reviewer checking it
    would have found the gap before being told about it, so the rule is stated at the width
    it actually holds: what must come through here is a comparison that DECIDES something
    against a number that arrived OFF THE WIRE. A length, a loop counter, a parsed datetime,
    and an index this file already coerced with `int()` inside a try that catches
    OverflowError cannot be NaN, and are deliberately left alone.

    The bool half is the easier one to miss, because `isinstance(x, int)` is the obvious
    guard and it admits `True`. `verify_log_consistency` read a signed `"tree_size": true`
    as a tree of size 1 until 2026-09-20, and a log that rewrites its own history is exactly
    the adversary that can sign one.
    """
    import math as _math
    return (isinstance(x, (int, float)) and not isinstance(x, bool)
            and _math.isfinite(x))


def _wire_int(x):
    """A JSON integer off the wire, for an inclusion proof's index and tree size: a finite
    number with no fractional part, never a boolean or a string. Raises ValueError otherwise.

    `int()` alone read `1.5` as 1, and `"1"` and `true` as 1, where the TypeScript SDK's
    `Number()` read `null` and `false` as 0, so on 2026-09-30 the same inclusion proof was
    anchored under one Polaris verifier and refused under another. Every verifier now reads
    these fields by this one rule."""
    if not _finite(x) or (isinstance(x, float) and not x.is_integer()):
        raise ValueError("not a JSON integer: %r" % (x,))
    return int(x)


def _signed_count(x):
    """A count or size a signature covers (a tree head's or a cosignature's `tree_size`, a
    `member_count`, `leaf_count` or `revoked_count`): a JSON integer from 0 to 2**53 - 1
    (`_MAX_SAFE_INTEGER`), never a boolean, a string, null or `1.0`.

    `_wire_int` reads `1.0` as 1, and a signed field cannot. JavaScript's JSON.parse reads
    `1.0` as 1 too, so the TypeScript SDK writes `1` in the canonical bytes where Python writes
    `1.0`, and one signature verifies in one language and fails in the other: until 2026-10-21
    a count signed as `1.0` was authentic here and refused there. Past 2**53 - 1 JSON.parse
    reads the nearest double (2**53 + 1 as 2**53), so a head signed with that size was authentic
    here and not there; the bound keeps one reading. An inclusion proof's integers are not
    signed, every verifier reads `1.0` in them as 1, and they agree."""
    return type(x) is int and 0 <= x <= _MAX_SAFE_INTEGER


def _wire_path(p):
    """An inclusion proof's audit path: absent or null is the empty path, a list is read
    element by element, and anything else is malformed rather than read as empty (`0`, `""`
    and `{}` were, through `or []`) or iterated character by character."""
    if p is None:
        return []
    if not isinstance(p, list):
        raise ValueError("an inclusion proof's path must be a list")
    return [_unhex(str(x)) for x in p]


def _accepted_alg(alg):
    """True iff `alg` names an accepted parameter set. Total: a hostile non-string is simply
    not accepted (never a TypeError from an unhashable value)."""
    return isinstance(alg, str) and alg in _ACCEPTED


def _size_problem(alg, pk, sig):
    """Why `pk` and `sig` cannot be a public key and a signature of `alg`, or None when each is
    exactly the length `_ACCEPTED` gives for it (FIPS 204 for ML-DSA).

    2026-10-10: no verify path checked an ML-DSA public key's or signature's length before
    verifying, so a missing or truncated key could come back as a valid signature from one
    witness. The rule since then: every door asks this BEFORE either witness runs and refuses
    with its answer, so no witness ever sees a key or signature of the wrong length, and a
    wrong length is a refusal, never a witness that "could not run". Each witness asks again
    before its library sees the bytes, for any caller that reaches it directly.

    It decides the shape and nothing else: an attacker can make a full-length key too, and
    what binds a key to an issuer is the trust anchor. Empty is a wrong length, whatever the
    table says."""
    if not _accepted_alg(alg):
        return "unknown or unaccepted signature algorithm: %r" % (alg,)
    _cls, pk_len, sig_len = _ACCEPTED[alg]
    for what, value, want in (("public key", pk, pk_len), ("signature", sig, sig_len)):
        if not isinstance(value, (bytes, bytearray)):
            return "the %s is not bytes" % what
        if not value or len(value) != want:
            return "the %s is %d bytes; %s takes exactly %d" % (what, len(value), alg, want)
    return None


_PLACEHOLDER = "DETERMINISTIC-PLACEHOLDER-SHA3-256"

#: Set only by the CLI, only under --dev-placeholder. A declared mode that did not change
#: what the process does is a label, not a mode: measured on the first run of the gate, a
#: genuine ML-DSA-87 pack verified TRUE with real cryptography and was stamped
#: DEV-PLACEHOLDER. The stamp has to describe what happened, so the flag turns the real
#: backends off rather than merely announcing that they are not being trusted.
_DEV_PLACEHOLDER_MODE = False


#: The repair for an `oqs` that is not liboqs-python. PyPI's `oqs` is an unrelated project
#: whose wheel installs a top-level `oqs` package over liboqs-python's, and uninstalling it
#: removes the `__init__.py` both ship, so liboqs-python has to be reinstalled over it.
_OQS_REPAIR = ("Run `pip uninstall oqs` if a distribution of that name is installed, then "
               "`pip install --force-reinstall --no-deps liboqs-python`.")


class _OqsUnusable(ImportError):
    """liboqs cannot be used here, for a reason the refusal to start names."""


def _unrelated_oqs_installed():
    """True iff a distribution named `oqs` is installed. liboqs-python's is `liboqs-python`."""
    from importlib import metadata
    try:
        metadata.distribution("oqs")
    except metadata.PackageNotFoundError:
        return False
    return True


def _liboqs_library():
    """Find and load the liboqs shared library the way liboqs-python 0.16.0 does.

    Returns (the first candidate that loads or None, the places looked). Without a library
    that loads, `import oqs` clones liboqs from GitHub, builds it and installs it, and raises
    SystemExit when that fails. The order is oqs/oqs.py's in liboqs-python 0.16.0:
    `_load_liboqs` (l.255-270) takes OQS_INSTALL_PATH, else ~/_oqs, and its lib and lib64 (bin
    on Windows); `_load_shared_obj` (l.116-161) names liboqs.dylib, oqs.dll and liboqs.dll, or
    liboqs.so in each, puts ctypes.util.find_library("oqs") and then find_library("liboqs") in
    front, and loads each in turn with ctypes (windll on Windows), skipping one that raises
    OSError. A file that is there but does not load (truncated, another architecture) counts as
    absent, as it does upstream.
    """
    import ctypes
    import ctypes.util
    import pathlib
    import platform
    system = platform.system()
    if "OQS_INSTALL_PATH" in os.environ:
        prefix = pathlib.Path(os.environ["OQS_INSTALL_PATH"])
    else:
        prefix = pathlib.Path.home() / "_oqs"
    dirs = [prefix / "bin"] * 2 if system == "Windows" else [prefix / "lib", prefix / "lib64"]
    files = []
    for d in dirs:
        if system == "Darwin":
            files.append(d.absolute() / "liboqs.dylib")
        elif system == "Windows":
            files += [d.absolute() / "oqs.dll", d.absolute() / "liboqs.dll"]
        else:
            files.append(d.absolute() / "liboqs.so")
    candidates = [str(f) for f in files]
    for name in ("oqs", "liboqs"):
        try:
            hit = ctypes.util.find_library(name)
        except Exception:  # noqa: BLE001 (liboqs-python ignores the same failure)
            hit = None
        if hit:
            candidates.insert(0, hit)
    places = list(dict.fromkeys(str(f) for f in files)) + ["the system library path"]
    dll = ctypes.windll if system == "Windows" else ctypes.cdll
    for candidate in candidates:
        try:
            dll.LoadLibrary(candidate)
        except OSError:
            continue
        return candidate, places
    return None, places


#: What the first `_import_oqs` in this process found: (the module, None, None), or (None, the
#: class of the ImportError it raised, its message). Finding the library runs
#: ctypes.util.find_library, which on Linux starts ldconfig for each name it is given, then gcc
#: and then ld if the one before found nothing: once per process, not once per signature.
_OQS_FOUND = None


def _import_oqs():
    """Import liboqs once per process (`_find_oqs` says how): every later call returns the same
    module, or raises the same ImportError again, without looking a second time."""
    global _OQS_FOUND
    if _OQS_FOUND is None:
        try:
            _OQS_FOUND = (_find_oqs(), None, None)
        except ImportError as e:   # _OqsUnusable included
            _OQS_FOUND = (None, type(e), str(e))
    module, error, reason = _OQS_FOUND
    if error is not None:
        raise error(reason)
    return module


def _find_oqs():
    """Import liboqs with its startup chatter kept off stdout.

    `import oqs` prints "liboqs-python faulthandler is disabled" to STDOUT, and a version
    mismatch warning besides. With --json that lands in FRONT of the verdict, so a caller
    doing json.loads(stdout) raises on the first character. Measured: the two authenticity
    -pack tests broke exactly there once --pqc-provider auto began probing the backend at
    startup, where before oqs was imported lazily and the placeholder path never reached it.

    stdout belongs to the verdict. Anything a library wants to say goes to stderr.

    Importing a module runs its code, so nothing named `oqs` is imported while a distribution
    named `oqs` is installed, or while no liboqs shared library loads from where liboqs-python
    would load it, and an import that exits or raises is an ImportError: liboqs counts as
    absent, never as a witness or a backend `auto` picks.
    """
    if _unrelated_oqs_installed():
        raise _OqsUnusable("a distribution named `oqs` is installed, and it is not "
                           "liboqs-python, so `oqs` is not imported. " + _OQS_REPAIR)
    import importlib.util
    if importlib.util.find_spec("oqs") is None:   # locates without importing
        raise ImportError("No module named 'oqs'")
    library, places = _liboqs_library()
    if library is None:
        raise _OqsUnusable("liboqs-python needs the liboqs shared library, and none loads "
                           "from %s, so `oqs` is not imported (without it, importing liboqs-python "
                           "clones and builds liboqs). Install liboqs there, or set "
                           "OQS_INSTALL_PATH to the prefix it is installed under."
                           % ", ".join(places))
    with contextlib.redirect_stdout(sys.stderr):
        try:
            import oqs  # type: ignore
        except SystemExit as e:
            raise _OqsUnusable("importing `oqs` exited (%s)." % (e,)) from None
        except Exception as e:  # noqa: BLE001 (a library that loads but is not liboqs: AttributeError)
            raise _OqsUnusable("importing `oqs` failed (%s: %s)." % (type(e).__name__, e)) from None
    if not hasattr(oqs, "Signature"):
        raise _OqsUnusable("the importable `oqs` is not liboqs-python: it has no "
                           "Signature. " + _OQS_REPAIR)
    return oqs


def _oqs_note():
    """Why liboqs cannot be used here, with a leading space, when the reason is known; else ""."""
    try:
        _import_oqs()
    except _OqsUnusable as e:
        return " " + str(e)
    except Exception:
        return ""
    return ""


def set_dev_placeholder_mode(on: bool) -> None:
    """Turn the real ML-DSA backends off for this process. The CLI's --dev-placeholder."""
    global _DEV_PLACEHOLDER_MODE
    _DEV_PLACEHOLDER_MODE = bool(on)


def _digest(token_value: str) -> bytes:
    # The signer signs SHA3-256(token_value.encode('utf-8')); we reconstruct it.
    return hashlib.sha3_256(token_value.encode("utf-8")).digest()


#: The longest credential serial, in bytes of UTF-8: IdentityToken.token_value is VARCHAR(128).
TOKEN_VALUE_MAX_BYTES = 128


def token_value_serial_problem(token_value):
    """Why `token_value` is not a credential serial, or None when it is one (WIRE-SPEC 3.7).

    A pack is signed over SHA3-256(token_value) with no format or domain, and every other
    signed artifact is signed over SHA3-256 of its canonical JSON statement. So a pack is
    only domain-separated from those artifacts if its token_value cannot be a JSON statement.
    Before this rule any authority-signed artifact (a manifest, a trust list, a registry),
    its signature re-wrapped as a pack whose token_value was its canonical statement,
    verified as an authentic credential from a trusted issuer (2026-09-27, measured with real
    ML-DSA-65 on the published vectors: lab/strategy/003/transplant_counterexample.py).

    A serial is a non-empty string of at most 128 bytes of UTF-8 whose first character is
    not "{" and which contains no control character (U+0000-U+001F, U+007F-U+009F). Every
    signed statement begins with "{"; every credential ever issued is a short serial."""
    if not isinstance(token_value, str):
        return "token_value must be a string, got %s" % type(token_value).__name__
    if not token_value:
        return "token_value is empty"
    try:
        n = len(token_value.encode("utf-8"))
    except UnicodeEncodeError:
        return "token_value is not valid Unicode (an unpaired surrogate)"
    if token_value[0] == "{":
        return "token_value begins with '{', so it is a signed JSON statement, not a credential serial"
    if n > TOKEN_VALUE_MAX_BYTES:
        return "token_value is %d bytes of UTF-8; a credential serial is at most %d" % (n, TOKEN_VALUE_MAX_BYTES)
    if any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in token_value):
        return "token_value contains a control character"
    return None


def _verify_liboqs(digest: bytes, sig: bytes, pk: bytes, alg=_ALG):
    """Primary witness: liboqs. Returns True/False, or None if liboqs is absent. A key or
    signature of the wrong length is False before the library sees it (`_size_problem`)."""
    if _DEV_PLACEHOLDER_MODE:
        return None
    if not _accepted_alg(alg):
        return False
    if _size_problem(alg, pk, sig) is not None:
        return False
    try:
        oqs = _import_oqs()
    except Exception:
        return None
    try:
        with oqs.Signature(alg) as v:
            return bool(v.verify(digest, sig, pk))
    except Exception:
        return False


def _verify_cryptography(digest: bytes, sig: bytes, pk: bytes, alg=_ALG):
    """Second, independent witness: cryptography/OpenSSL. None if unavailable. A key or
    signature of the wrong length is False, not None: it is refused, not unwitnessable."""
    if _DEV_PLACEHOLDER_MODE:
        return None
    if _accepted_alg(alg) and _size_problem(alg, pk, sig) is not None:
        return False
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        from cryptography.exceptions import InvalidSignature
    except Exception:
        return None
    cls_name = _ACCEPTED[alg][0] if _accepted_alg(alg) else None
    if not cls_name or not hasattr(mldsa, cls_name):
        return None
    try:
        key = getattr(mldsa, cls_name).from_public_bytes(pk)
    except Exception:
        # The length was checked above, so this is a backend without the parameter set.
        return None
    try:
        key.verify(sig, digest)
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


def _status_of(entry):
    """The status an anchor, key or binding states: "active" when it states none (absent or
    null), otherwise exactly what it states. A status of false or "" is a value that names no
    state, so it is not "active". Until 2026-10-01 this read `entry.get("status") or
    "active"`, which made those two active here while the TypeScript SDK refused them: three
    verifiers, two answers, on the same signed bytes."""
    status = entry.get("status")
    return "active" if status is None else status


#: verify_pack's note on a pack that passed every check needing no backend when no witness could
#: run on it: the one pack verdict that decides nothing, which --verify-dir therefore skips.
_NOTE_NO_WITNESS = ("no ML-DSA-65 verifier available: install liboqs-python with the liboqs "
                    "shared library (and optionally cryptography>=48 for the second witness)")
_NOTE_DEV_PLACEHOLDER = ("this run declared --dev-placeholder, so no real backend was "
                         "consulted: NOTHING here is authenticated")

#: The one pack format this verifier implements (WIRE-SPEC 3.7).
_PACK_FORMAT = "polaris-authenticity-pack/1"

#: The fields an authenticity pack is made of. --verify-dir reads an object with none of them as
#: no pack at all, rather than as a pack refused for being empty.
_PACK_FIELDS = ("format", "token_value", "algorithm", "signature_hex", "public_key_hex")


def verify_pack(pack: dict, anchor_keys=None) -> dict:
    """Verify an authenticity pack. Returns a verdict dict. Total: hostile non-dict input
    fails closed rather than raising."""
    if not isinstance(pack, dict):
        pack = {}
    tok = pack.get("token_value")
    alg = pack.get("algorithm")
    sig_hex = pack.get("signature_hex")
    pk_hex = pack.get("public_key_hex")
    # 2026-09-17: the docstring above has always promised totality and this function was the
    # one artifact type that did not deliver it. `token_value: 1` reached
    # `token_value.encode()` and raised AttributeError; `signature_hex: 1` reached
    # `bytes.fromhex` which raises TypeError, and only ValueError was caught. Every OTHER
    # artifact type in this file already catches (ValueError, TypeError) there.
    #
    # It is the primary external door and the stranger chooses the JSON, so the crash came
    # out of the shipped command as a traceback on stderr, an EMPTY stdout and exit 1, a code
    # this module's own docstring does not define. A relying party parsing stdout gets
    # nothing; one branching on the exit code sees a state that is not in the table.
    refusal = None
    if pack.get("format", _PACK_FORMAT) != _PACK_FORMAT:
        # WIRE-SPEC section 6: a format this verifier does not implement is refused, whatever the
        # signature says, for the signature covers token_value alone. A pack that states no format
        # is read as this one (3.7); a null is stated, and is not it.
        refusal = "not a %s" % _PACK_FORMAT
    elif not isinstance(tok, str):
        refusal = "token_value must be a string, got %s" % type(tok).__name__
    if refusal is not None:
        return {"algorithm": alg, "token_value": None, "signature_valid": False,
                "witnesses": [], "authenticity": None, "issuer_trusted": None,
                "trust_evaluated": anchor_keys is not None, "note": refusal}
    verdict = {
        "algorithm": alg,
        "token_value": tok,
        "signature_valid": False,
        "witnesses": [],
        "authenticity": None,
        # Three states, not two. False is "I checked and this key is not yours"; None is
        # "you did not give me a trust root, so I did not look". Conflating them is what
        # let a stranger-signed credential exit 0 (2026-09-17 design-intent review).
        "issuer_trusted": None,
        "trust_evaluated": anchor_keys is not None,
        "note": None,
    }
    if not tok or not alg:
        verdict["note"] = "pack is missing token_value or algorithm"
        return verdict
    # WIRE-SPEC 3.7, 2026-09-27: decided before any signature is checked. A pack whose
    # token_value is not a credential serial is not a credential, whatever it verifies under.
    serial_problem = token_value_serial_problem(tok)
    if serial_problem is not None:
        verdict["note"] = "not an authentic credential: %s" % serial_problem
        return verdict

    if alg == _PLACEHOLDER:
        # A dev/CI placeholder is NOT a signature — it is a SHA3 binding with no
        # key. Say so plainly rather than reporting a green check.
        try:
            got = _unhex(sig_hex or "")
        except (ValueError, TypeError):
            got = b""
        matches = got == _digest(tok)
        verdict["signature_valid"] = False
        verdict["authenticity"] = "none"
        verdict["note"] = ("this pack carries the DEV placeholder (not a real signature); "
                           "the SHA3 binding %s. It cannot be authenticated." %
                           ("matches" if matches else "does NOT match"))
        return verdict

    if not _accepted_alg(alg):
        verdict["note"] = "unknown or unaccepted signature algorithm: %r" % alg
        return verdict

    if not sig_hex or not pk_hex:
        verdict["note"] = "pack is missing signature_hex or public_key_hex"
        return verdict
    try:
        sig = _unhex(sig_hex)
        pk = _unhex(pk_hex)
    except (ValueError, TypeError):
        verdict["note"] = "signature_hex/public_key_hex are not valid hex"
        return verdict

    digest = _digest(tok)
    size_problem = _size_problem(alg, pk, sig)   # before either witness runs: see _size_problem
    if size_problem is not None:
        verdict["note"] = size_problem
        return verdict
    primary = _verify_liboqs(digest, sig, pk, alg)
    witness = _verify_cryptography(digest, sig, pk, alg)
    ran = []
    if primary is not None:
        ran.append("liboqs=%s" % ("valid" if primary else "INVALID"))
    if witness is not None:
        ran.append("cryptography=%s" % ("valid" if witness else "INVALID"))
    verdict["witnesses"] = ran

    if primary is None and witness is None:
        verdict["note"] = _NOTE_DEV_PLACEHOLDER if _DEV_PLACEHOLDER_MODE else _NOTE_NO_WITNESS
        return verdict
    if primary is not None and witness is not None and primary != witness:
        verdict["signature_valid"] = False
        verdict["authenticity"] = "witness-disagreement"
        verdict["note"] = ("the two witnesses DISAGREE on this signature — treat as invalid "
                           "and investigate the verifier libraries")
        return verdict

    ok = primary if primary is not None else witness
    verdict["signature_valid"] = bool(ok)
    verdict["authenticity"] = "genuine" if ok else "forged-or-tampered"

    if anchor_keys is not None:
        trusted = _hex_in(pk_hex, {_hex_text(a) for a in anchor_keys})
        verdict["issuer_trusted"] = trusted
        if ok and not trusted:
            verdict["note"] = ("signature is genuine but its public key is NOT in the issuer "
                               "anchor set — it is a valid signature by an UNTRUSTED key")
    return verdict


def verify_dir(dir_path) -> int:
    """Re-verify every published vector in ``dir_path`` against its declared
    expectation (``_vector.expect``: "valid" | "invalid"). This is the offline
    proof a third party runs to confirm this verifier agrees with the published
    packs: a genuine pack verifies, and every tampered pack FAILS.

    Every pack's verdict is held to its expectation, a refusal before either witness runs (a
    wrong length, hex that does not decode) included: a refusal is a verdict. A file that is
    not an authenticity pack (another artifact, whose row names the flag that checks it, or an
    object with none of a pack's fields), and a pack no backend here can verify, are SKIPPED,
    and neither passes. Exit 0 iff every vector is as expected and a real witness decided at least one, and
    the last line then says so; otherwise 2, after "N of M as expected" and a line naming each
    cause from the run. 3 when the directory holds no *.json."""
    import glob
    paths = sorted(glob.glob(os.path.join(dir_path, "*.json")))
    if not paths:
        print("no *.json vectors in %s" % dir_path, file=sys.stderr)
        return 3
    matched = mismatched = not_objects = unreadable = 0
    skipped = {}          # why -> how many, in the order first met
    ran_real = False
    for p in paths:
        name = os.path.basename(p)
        try:
            with open(p) as fh:
                pack = _json_loads(fh.read())
        except Exception as e:
            print("%-34s UNREADABLE (%s)" % (_echo(name), _echo(e)))
            unreadable += 1
            continue
        # A vector that is not an object (the conformance set has a bare `true`) raised
        # AttributeError out of the next line: a traceback and exit 1, a code the docstring
        # above does not define. It is reported and counted as a disagreement instead.
        if not isinstance(pack, dict):
            print("%-34s NOT A PACK (a JSON %s, not an object)" % (_echo(name), type(pack).__name__))
            not_objects += 1
            continue
        # Another signed artifact is not a pack, by the rule --pack applies (a trust list, an ID
        # token, a revocation feed in the conformance set). Judged as a pack it is refused for not
        # being one, and a vector of it expecting "invalid" would pass for that reason. The row
        # names the flag that does check it, for whoever pointed this at the wrong directory. A
        # format no artifact here has is not skipped: a pack of another major is a pack refused.
        fmt = pack.get("format")
        if isinstance(fmt, str) and fmt in _OTHER_ARTIFACT_FORMATS:
            flag = _FLAG_FOR_FORMAT.get(fmt)
            print("%-34s SKIPPED (a %s, not an authenticity pack: %s)"
                  % (_echo(name), _echo(fmt), "check it with " + flag if flag else "no flag checks it, see the README"))
            skipped["not an authenticity pack"] = skipped.get("not an authenticity pack", 0) + 1
            continue
        # Nor is an object with none of a pack's fields (an expectation alone, a note): nothing in
        # it was refused, so it is no negative. Until 2026-10-10 it was compared, and an
        # `{"_vector": {"expect": "invalid"}}` beside a genuine pack let the run exit 0.
        if not any(field in pack for field in _PACK_FIELDS):
            print("%-34s SKIPPED (not an authenticity pack: no %s or %s)"
                  % (_echo(name), ", ".join(_PACK_FIELDS[:-1]), _PACK_FIELDS[-1]))
            skipped["not an authenticity pack"] = skipped.get("not an authenticity pack", 0) + 1
            continue
        meta = pack.get("_vector") if isinstance(pack.get("_vector"), dict) else {}
        expect = meta.get("expect", "valid")
        verdict = verify_pack(pack)
        # A pack no witness could run on is neither pass nor fail: it is reported, so a bare-Python
        # run is not mistaken for a green check. It is the only pack verdict that decides nothing.
        # A refusal before either witness runs (a wrong length, hex that does not decode, a token
        # that is not a serial) is decided, and is held to the expectation like any other; until
        # 2026-10-10 it was SKIPPED as well, so a vector set holding a wrong-length negative could
        # not pass on a correct verifier.
        if verdict["note"] == _NOTE_DEV_PLACEHOLDER:
            why = "--dev-placeholder: no real backend was consulted"
        elif verdict["note"] == _NOTE_NO_WITNESS:
            why = ("no installed backend verifies %s" % verdict["algorithm"]
                   if any(_provider_available(n) for n in REAL_PROVIDERS) else "no ML-DSA verifier installed")
        else:
            why = None
        if why:
            print("%-34s SKIPPED (%s)" % (_echo(name), _echo(why)))
            skipped[why] = skipped.get(why, 0) + 1
            continue
        got = "valid" if verdict["signature_valid"] else "invalid"
        if verdict["authenticity"] not in ("none", None) and verdict["witnesses"]:
            ran_real = True
        ok = (got == expect)
        matched += ok
        mismatched += not ok
        print("%-34s expect=%-8s got=%-8s %s" % (_echo(name), _echo(expect), got, "OK" if ok else "MISMATCH"))
    # The closing lines say what the exit code says. Until 2026-10-10 a run printed "verified
    # with the app's real witnesses" beside a SKIPPED or MISMATCH row. A row as expected is not
    # an authentic pack (a refused forgery is as expected), so the count says "as expected", and
    # a run that does not pass names each cause it met. A run in which no real witness decided
    # anything checked no signature, and does not pass whatever its rows say.
    if matched == len(paths) and ran_real:
        print("(verified with the app's real witnesses)")
        return 0
    print("%d of %d as expected" % (matched, len(paths)))
    causes = ["%d mismatched" % mismatched] if mismatched else []
    causes += ["%d skipped: %s" % (n, why) for why, n in skipped.items()]
    if not_objects:
        causes.append("%d not a pack (not a JSON object)" % not_objects)
    if unreadable:
        causes.append("%d unreadable" % unreadable)
    if not ran_real:
        causes.append("no real witness decided any pack")
    print("; ".join(causes))
    return 2


def selftest() -> int:
    """Prove the whole path end-to-end with REAL ML-DSA-65: generate a keypair,
    sign, build a pack, verify it (must pass), tamper it three ways (each must
    fail), and confirm the placeholder is refused. Requires liboqs; exits 3 if it
    is absent so a CI runner that intends to exercise real crypto fails loudly
    rather than skipping in silence."""
    try:
        oqs = _import_oqs()
    except Exception as e:
        print("selftest needs liboqs-python (the primary witness): %s" % e, file=sys.stderr)
        return 3
    tok = "POLARIS-SELFTEST-TOKEN-0001"
    digest = _digest(tok)
    with oqs.Signature(_ALG) as signer:
        pk = bytes(signer.generate_keypair())
        sig = bytes(signer.sign(digest))

    def pack_for(token_value, signature, public_key):
        return {"format": "polaris-authenticity-pack/1", "token_value": token_value,
                "algorithm": _ALG, "signature_hex": signature.hex(),
                "public_key_hex": public_key.hex()}

    checks = []
    v = verify_pack(pack_for(tok, sig, pk))
    checks.append(("genuine pack verifies", v["signature_valid"] is True))
    checks.append(("both witnesses agree" if len(v["witnesses"]) == 2 else
                   "primary witness ran", len(v["witnesses"]) >= 1))
    bad = bytearray(sig); bad[0] ^= 0x01
    checks.append(("flipped signature fails",
                   verify_pack(pack_for(tok, bytes(bad), pk))["signature_valid"] is False))
    checks.append(("altered token fails",
                   verify_pack(pack_for(tok + "X", sig, pk))["signature_valid"] is False))
    with oqs.Signature(_ALG) as other:
        pk2 = bytes(other.generate_keypair())
    checks.append(("wrong key fails",
                   verify_pack(pack_for(tok, sig, pk2))["signature_valid"] is False))
    placeholder = {"format": "polaris-authenticity-pack/1", "token_value": tok,
                   "algorithm": _PLACEHOLDER, "signature_hex": _digest(tok).hex(),
                   "public_key_hex": None}
    checks.append(("placeholder is refused",
                   verify_pack(placeholder)["signature_valid"] is False))
    # WIRE-SPEC 3.7: a genuine signature over a JSON statement is not a credential.
    stmt = '{"format":"polaris-selftest-statement/1"}'
    with oqs.Signature(_ALG) as s:
        pk_s = bytes(s.generate_keypair())
        sig_s = bytes(s.sign(_digest(stmt)))
    checks.append(("a signed JSON statement is refused as a credential",
                   verify_pack(pack_for(stmt, sig_s, pk_s))["signature_valid"] is False))
    # P8.8a: algorithm agility. An ML-DSA-87 pack verifies under its own parameter set; a
    # signature claiming the wrong set fails; a genuine ML-DSA-44 pack is refused (below the floor).
    enabled = set(oqs.get_enabled_sig_mechanisms())
    if "ML-DSA-87" in enabled:
        with oqs.Signature("ML-DSA-87") as s87:
            pk87 = bytes(s87.generate_keypair())
            sig87 = bytes(s87.sign(digest))
        p87 = dict(pack_for(tok, sig87, pk87), algorithm="ML-DSA-87")
        checks.append(("ML-DSA-87 pack verifies (algorithm agility)", verify_pack(p87)["signature_valid"] is True))
        bad87 = bytearray(sig87); bad87[0] ^= 0x01
        checks.append(("flipped ML-DSA-87 signature fails",
                       verify_pack(dict(p87, signature_hex=bytes(bad87).hex()))["signature_valid"] is False))
        checks.append(("an ML-DSA-87 signature claiming ML-DSA-65 fails",
                       verify_pack(dict(p87, algorithm="ML-DSA-65"))["signature_valid"] is False))
    if "ML-DSA-44" in enabled:
        with oqs.Signature("ML-DSA-44") as s44:
            pk44 = bytes(s44.generate_keypair())
            sig44 = bytes(s44.sign(digest))
        checks.append(("a genuine ML-DSA-44 pack is refused (below the floor)",
                       verify_pack(dict(pack_for(tok, sig44, pk44), algorithm="ML-DSA-44"))["signature_valid"] is False))
    # The FN-DSA family (FIPS 206, in development), verification only: a genuine Falcon-padded-1024 pack
    # verifies, a flipped byte fails, the same bytes claiming ML-DSA-65 fail, and Falcon-512
    # (category 1, below the floor) is refused even when genuine.
    if "Falcon-padded-1024" in enabled:
        with oqs.Signature("Falcon-padded-1024") as sf:
            pkf = bytes(sf.generate_keypair())
            sigf = bytes(sf.sign(digest))
        pf = dict(pack_for(tok, sigf, pkf), algorithm="Falcon-padded-1024")
        checks.append(("Falcon-padded-1024 pack verifies (FN-DSA family)", verify_pack(pf)["signature_valid"] is True))
        badf = bytearray(sigf); badf[len(badf) // 2] ^= 0x01
        checks.append(("flipped Falcon-padded-1024 signature fails",
                       verify_pack(dict(pf, signature_hex=bytes(badf).hex()))["signature_valid"] is False))
        checks.append(("a Falcon signature claiming ML-DSA-65 fails",
                       verify_pack(dict(pf, algorithm="ML-DSA-65"))["signature_valid"] is False))
    if "Falcon-padded-512" in enabled:
        with oqs.Signature("Falcon-padded-512") as s5:
            pk5 = bytes(s5.generate_keypair())
            sig5 = bytes(s5.sign(digest))
        checks.append(("a genuine Falcon-padded-512 pack is refused (below the floor)",
                       verify_pack(dict(pack_for(tok, sig5, pk5), algorithm="Falcon-padded-512"))["signature_valid"] is False))
    ok = True
    for name, passed in checks:
        print("  [%s] %s" % ("PASS" if passed else "FAIL", name))
        ok = ok and passed
    print("selftest: %s (witnesses: %s)"
          % ("PASS" if ok else "FAIL", ", ".join(v["witnesses"]) or "primary only"))
    return 0 if ok else 2


_STATUS_ASSERTION_FORMAT = "polaris-status-assertion/1"


def _status_assertion_canonical(assertion):
    """The canonical bytes the issuer signed — MUST match app.py's
    _status_assertion_statement: sorted-keys compact JSON of exactly five fields."""
    return _canonical_json({
        "format": assertion.get("format"),
        "token_value": assertion.get("token_value"),
        "status": assertion.get("status"),
        "issued_at": assertion.get("issued_at"),
        "expires_at": assertion.get("expires_at"),
    })


# ASCII digits only: Python's `\d` also matches Arabic-Indic and every other script's digits,
# and `int()` converts them, so an instant written in them parsed here and nowhere else.
_ISO_INSTANT = __import__("re").compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})(?:[Tt ]([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.([0-9]{1,6}))?)?)?"
    r"(?:([Zz])|([+-])([0-9]{2}):?([0-9]{2}))?")


def _strict_instant(s):
    """An aware datetime for an ISO 8601 instant in the ONE subset every Polaris verifier
    accepts, or ValueError.

    The same grammar as the TypeScript SDK's isoToEpoch, so the two reference kits and this
    verifier agree on every input. Until 2026-09-24 this was datetime.fromisoformat, whose
    grammar is the interpreter's: Python 3.11 widened it to compact ("20260917T090000Z"),
    week ("2026-W38-4") and hour-only ("T09Z") forms, so the verdict on one artifact depended
    on which Python ran it, and differed from the TypeScript kit, which refuses them. The
    fields are built one by one, so an impossible date ("2026-02-31") is refused rather
    than rolled over."""
    from datetime import datetime, timedelta, timezone
    # The whole string, as written. `strip()` removed a different set of characters than the
    # TypeScript SDK's `trim()` (a file separator here, a byte-order mark there), and `$`
    # matched before a trailing newline; RFC 3339 has no surrounding whitespace (2026-10-01).
    m = _ISO_INSTANT.fullmatch(s) if isinstance(s, str) else None
    if not m:
        raise ValueError("not an ISO 8601 instant in the accepted subset: %r" % (s,))
    y, mo, d, hh, mi, ss, frac, z, sign, oh, om = m.groups()
    micro = int((frac or "").ljust(6, "0") or 0)
    tz = timezone.utc
    if sign and (int(oh) > 23 or int(om) > 59):
        raise ValueError("an offset of %s:%s is not one RFC 3339 allows" % (oh, om))
    if sign:
        shift = timedelta(hours=int(oh), minutes=int(om))
        tz = timezone(shift if sign == "+" else -shift)
    return datetime(int(y), int(mo), int(d), int(hh or 0), int(mi or 0), int(ss or 0),
                    micro, tzinfo=tz)


def _parse_iso(s):
    return _strict_instant(s)


def _instant(now=None):
    """Normalise a caller's `now` into an aware datetime.

    Every freshness gate compares `now` against parsed instants, so a caller who passes an
    ISO-8601 string -- which the conformance contract, the CLI and every docstring invite --
    must get a verdict, not a TypeError and not a silent `fresh: false`. Accepts None (the
    real clock), an ISO-8601 string, or a datetime; a naive datetime is read as UTC. Raises
    ValueError on anything else, which each caller turns into an honest refusal, because a
    verifier told to judge "as of T" must never quietly judge as of some other instant.
    """
    from datetime import datetime, timezone
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, datetime):
        return now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
    if isinstance(now, str):
        return _parse_iso(now)
    raise ValueError("`now` must be None, an ISO-8601 string or a datetime, not %s"
                     % type(now).__name__)


def verify_status_assertion(assertion, now=None, max_window_seconds=None, anchor_keys=None):
    """Verify a short-lived signed status assertion (P3.6) OFFLINE: the ML-DSA-65
    signature over SHA3-256(canonical statement), and freshness (now within
    [issued_at, expires_at) and the window no longer than max_window_seconds, when a
    bound is given). Reports status and, with anchors, issuer trust. No network."""
    if not isinstance(assertion, dict):
        assertion = {}
    v = {"status_authentic": False, "fresh": None, "status": assertion.get("status"),
         "issued_at": assertion.get("issued_at"), "expires_at": assertion.get("expires_at"),
         "issuer_trusted": None, "trust_evaluated": anchor_keys is not None,
         "witnesses": [], "note": None}
    alg = assertion.get("algorithm")
    pk_hex = assertion.get("public_key_hex")
    sig_hex = assertion.get("signature_hex")
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder status assertion — not authenticatable offline"
        return v
    if assertion.get("format") != _STATUS_ASSERTION_FORMAT:
        v["note"] = "not a %s" % _STATUS_ASSERTION_FORMAT
        return v
    try:
        sig, pk = _unhex(sig_hex), _unhex(pk_hex)
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    digest = _canonical_digest(_status_assertion_canonical, assertion)
    if digest is None:
        v["note"] = _NOT_JSON
        return v
    if not _accepted_alg(alg):
        v["note"] = "unknown or unaccepted signature algorithm: %r" % alg
        return v
    size_problem = _size_problem(alg, pk, sig)   # before either witness runs: see _size_problem
    if size_problem is not None:
        v["note"] = size_problem
        return v
    primary = _verify_liboqs(digest, sig, pk, alg)
    witness = _verify_cryptography(digest, sig, pk, alg)
    ran = []
    if primary is not None:
        ran.append("liboqs=%s" % ("valid" if primary else "INVALID"))
    if witness is not None:
        ran.append("cryptography=%s" % ("valid" if witness else "INVALID"))
    v["witnesses"] = ran
    if primary is None and witness is None:
        v["note"] = "no ML-DSA-65 verifier available"
        return v
    if primary is not None and witness is not None and primary != witness:
        v["note"] = "the two witnesses DISAGREE — treat as invalid"
        return v
    ok = primary if primary is not None else witness
    v["status_authentic"] = bool(ok)
    if not ok:
        v["note"] = "status assertion signature is invalid"
        return v
    try:
        now = _instant(now)
        ia, ea = _parse_iso(assertion["issued_at"]), _parse_iso(assertion["expires_at"])
    except Exception as e:
        v["fresh"] = False
        v["note"] = "unparseable issued_at/expires_at or `now` (%s)" % e
        return v
    window = (ea - ia).total_seconds()
    within = ia <= now < ea
    window_ok = True if max_window_seconds is None else (0 < window <= max_window_seconds)
    v["fresh"] = bool(within and window_ok)
    if not within:
        v["note"] = "stale or not-yet-valid: now is not within [issued_at, expires_at)"
    elif not window_ok:
        v["note"] = "window %ds exceeds the accepted maximum %ds" % (int(window), max_window_seconds)
    if anchor_keys is not None:
        v["issuer_trusted"] = _hex_in(pk_hex, {_hex_text(a) for a in anchor_keys})
    return v


#: Why a decision is withheld when the caller named no trust anchor rather than when an artifact
#: failed a check. The command line abstains on it and says what to pass.
_NO_ISSUER_ANCHOR = "no anchor_keys were given, so issuer trust was not evaluated"
#: The same, where a manifest would otherwise name the trusted authority: refused, as the SDKs do.
_NO_TRUST_ANCHORS = "no trust anchors were given: a manifest vouches for nothing by itself"


def verify_stapled(pack, assertion, now=None, max_window_seconds=None, anchor_keys=None, signature_only=False):
    """The full OFFLINE holder<->verifier decision (P3.6): the credential's
    authenticity AND a fresh, bound, ACTIVE status assertion — with no connectivity.
    accept iff both signatures are genuine and issuer-trusted, the assertion is bound to this
    credential, fresh, and ACTIVE. With no `anchor_keys` issuer trust is not evaluated and the
    decision is abstain where it would accept, unless the caller asks for genuine signatures
    alone (`signature_only=True`)."""
    # `verify_pack` and `verify_status_assertion` each coerce a hostile shape internally;
    # this function then dereferenced both again on the ORIGINALS and raised. 2026-09-17.
    pack = pack if isinstance(pack, dict) else {}
    assertion = assertion if isinstance(assertion, dict) else {}
    a = verify_pack(pack, anchor_keys)
    s = verify_status_assertion(assertion, now=now, max_window_seconds=max_window_seconds,
                                anchor_keys=anchor_keys)
    # Bound = the same token AND the credential's own key. The token alone let any key the relying
    # party trusts answer for any credential: with two authorities trusted, the second one's
    # ACTIVE assertion overrode the first one's revocation (2026-09-30). verify_presentation has
    # always required both, as WIRE-SPEC's presentation section does.
    bound = (bool(pack.get("token_value")) and pack.get("token_value") == assertion.get("token_value")
             and _same_hex(pack.get("public_key_hex"), assertion.get("public_key_hex")))
    reasons = []
    if not a["signature_valid"]:
        reasons.append("credential is not authentic")
    if a.get("issuer_trusted") is False:
        reasons.append("credential issuer is not trusted")
    if not bound:
        reasons.append("the status assertion is not bound to this credential (another token, or "
                       "signed by a key other than the credential's)")
    if not s["status_authentic"]:
        reasons.append("status assertion not authentic: %s" % (s.get("note") or "invalid"))
    elif not s["fresh"]:
        reasons.append("status not fresh: %s" % (s.get("note") or "expired"))
    elif s["status"] != "ACTIVE":
        reasons.append("status is %s, not ACTIVE" % s["status"])
    if s.get("issuer_trusted") is False:
        reasons.append("status assertion issuer is not trusted")
    # Trusted means both issuers' keys are among the anchors. `in (None, True)` read "no anchors
    # given" as trusted before this change, so a pack and an ACTIVE assertion a stranger signed were
    # accepted; the command line abstained on that verdict, the library did not.
    unevaluated = a.get("issuer_trusted") is None or s.get("issuer_trusted") is None
    if unevaluated and not signature_only:
        reasons.append(_NO_ISSUER_ANCHOR)
    rest = (a["signature_valid"] and a.get("issuer_trusted") is not False
            and bound and s["status_authentic"] and s.get("issuer_trusted") is not False
            and bool(s["fresh"]) and s["status"] == "ACTIVE")
    decision = "reject" if not rest else ("abstain" if unevaluated and not signature_only else "accept")
    return {"decision": decision,
            "authentic": a["signature_valid"], "status": s["status"], "fresh": s["fresh"],
            "bound": bound, "reasons": reasons, "credential": a, "status_assertion": s}


_MANIFEST_FORMAT = "polaris-federation-manifest/1"


def _manifest_canonical(manifest):
    """The canonical bytes an authority signs when it publishes a federation manifest.
    Excludes the signature envelope (signature_hex, public_key_hex); everything else
    is signed. MUST match app.py's _manifest_statement."""
    statement = {k: manifest.get(k) for k in
                 ("format", "authority", "anchors", "attestations", "epoch",
                  "revocation", "issued_at", "expires_at", "algorithm")}
    return _canonical_json(statement)


def verify_manifest(manifest, now=None, max_window_seconds=None, trusted_anchors=None):
    """Verify a federation manifest (P3.2) OFFLINE: an authority's published anchors
    and the attestations it has made, signed by that authority. Checks the signature
    over SHA3-256(canonical), that the signing key is one of the manifest's own
    declared active anchors (self-consistency), freshness, and, with trusted_anchors,
    whether the key that signed it is one the relying party trusts. No network."""
    if not isinstance(manifest, dict):
        manifest = {}
    _anchors = manifest.get("anchors")
    _atts = manifest.get("attestations")
    v = {"manifest_authentic": False, "fresh": None, "issuer_trusted": None,
         "authority": manifest.get("authority"),
         "anchors": _anchors if isinstance(_anchors, list) else [],
         "attestations": _atts if isinstance(_atts, list) else [],
         "witnesses": [], "note": None}
    alg = manifest.get("algorithm")
    pk_hex = manifest.get("public_key_hex")
    sig_hex = manifest.get("signature_hex")
    if manifest.get("format") != _MANIFEST_FORMAT:
        v["note"] = "not a %s" % _MANIFEST_FORMAT
        return v
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder manifest -- not authenticatable offline"
        return v
    try:
        sig, pk = _unhex(sig_hex), _unhex(pk_hex)
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    # Self-consistency: the manifest must be signed by one of the ACTIVE anchor keys
    # it declares as its own roots, so a manifest cannot be signed by a stranger key.
    active = {_hex_text(a.get("public_key_hex", "")) for a in v["anchors"]
              if isinstance(a, dict) and _status_of(a) == "active"}
    if pk_hex.lower() not in active:
        v["note"] = "the manifest is not signed by one of its own declared active anchors"
        return v
    digest = _canonical_digest(_manifest_canonical, manifest)
    if digest is None:
        v["note"] = _NOT_JSON
        return v
    if not _accepted_alg(alg):
        v["note"] = "unknown or unaccepted signature algorithm: %r" % alg
        return v
    size_problem = _size_problem(alg, pk, sig)   # before either witness runs: see _size_problem
    if size_problem is not None:
        v["note"] = size_problem
        return v
    primary = _verify_liboqs(digest, sig, pk, alg)
    witness = _verify_cryptography(digest, sig, pk, alg)
    ran = []
    if primary is not None:
        ran.append("liboqs=%s" % ("valid" if primary else "INVALID"))
    if witness is not None:
        ran.append("cryptography=%s" % ("valid" if witness else "INVALID"))
    v["witnesses"] = ran
    if primary is None and witness is None:
        v["note"] = "no ML-DSA-65 verifier available"
        return v
    if primary is not None and witness is not None and primary != witness:
        v["note"] = "the two witnesses DISAGREE -- treat as invalid"
        return v
    ok = primary if primary is not None else witness
    v["manifest_authentic"] = bool(ok)
    if not ok:
        v["note"] = "manifest signature is invalid"
        return v
    try:
        now = _instant(now)
        ia, ea = _parse_iso(manifest["issued_at"]), _parse_iso(manifest["expires_at"])
    except Exception as e:
        v["fresh"] = False
        v["note"] = "unparseable issued_at/expires_at or `now` (%s)" % e
        return v
    window = (ea - ia).total_seconds()
    within = ia <= now < ea
    window_ok = True if max_window_seconds is None else (0 < window <= max_window_seconds)
    v["fresh"] = bool(within and window_ok)
    if not within:
        v["note"] = "manifest is stale or not yet valid"
    elif not window_ok:
        v["note"] = "manifest window %ds exceeds the accepted maximum %ds" % (int(window), max_window_seconds)
    if trusted_anchors is not None:
        # Trusted iff the key that SIGNED this manifest is one the relying party trusts; the
        # signer is already one of its own active anchors (above). Until 2026-09-30 it was
        # `active & trusted`, trust in any key the manifest merely LISTS, so an attacker who
        # signed a manifest with a root of their own and listed the relying party's anchor
        # beside it was a trusted authority, and their attestations were honoured (WIRE-SPEC
        # section 4: "signed by a trusted anchor"). A manifest's anchor list is the authority's
        # claim about itself, and a claim cannot vouch for its own signer.
        trusted = {_hex_text(t) for t in trusted_anchors}
        v["issuer_trusted"] = _hex_in(pk_hex, trusted)
    return v


_ATTESTATION_FORMAT = "polaris-trust-attestation/1"   # P9.5 (v9.348)


def _attestation_canonical(att):
    """The bytes an ATTESTING agency signs when it accepts another authority (P9.5). MUST
    match polaris_web/app.py's _attestation_statement; the canonical oracle pins the pair."""
    if not isinstance(att, dict):
        att = {}
    statement = {k: att.get(k) for k in
                 ("format", "attesting_agency_id", "attested_agency_id",
                  "attested_public_key_hex", "context_id", "attested_date",
                  "valid_until", "algorithm")}
    return _canonical_json(statement)


def _attestation_window_open(att, now=None):
    """False when this attestation's own `valid_until` has passed, or cannot be read.

    Four places match an attestation by key and context. Only one of them called
    `verify_attestation`, so the window rule has to live somewhere all four can reach it or
    it will be enforced in one and not the others, which is the shape of the defect this
    function exists to close.

    A window nobody can parse counts as closed. An attestation that says something about its
    own lifetime this verifier cannot evaluate must not be treated as open-ended, or
    `valid_until: "forever"` becomes the way to sign a permanent trust edge.
    """
    if not isinstance(att, dict):
        return False
    until = att.get("valid_until")
    if until is None:
        return True          # no window stated is not a window that has closed
    try:
        return _parse_iso(str(until)) >= _instant(now)
    except (ValueError, TypeError):
        return False


def verify_attestation(att, attesting_agency_id=None, expected_key=None, now=None):
    """Verify OFFLINE that a federation attestation carries the ATTESTING agency's own
    signature over the attested key, the context and the window (P9.5).

    Before v9.348 an attestation was a row an operator recorded, and the manifest that
    published it signed whatever the table held: a row inserted straight into the database
    was indistinguishable from one made through the ceremony. A signed attestation is
    evidence in its own right, independent of the manifest's freshness window.

    An attestation with no signature is not a failure, it is `signed: False` LEGACY: rows
    recorded before v9.348 stay verifiable for one major, and a relying party that requires
    signatures asks for them. Total on hostile input."""
    v = {"signed": False, "attestation_authentic": False, "attester_matches": None,
         "key_matches": None, "expired": None, "valid_until": None,
         "witnesses": [], "note": None}
    if not isinstance(att, dict):
        v["note"] = "attestation must be an object"
        return v
    if not att.get("signature_hex") and not att.get("public_key_hex"):
        v["note"] = "unsigned legacy attestation (recorded before v9.348): the trust edge rests on the manifest"
        return v
    v["signed"] = True
    if att.get("format") != _ATTESTATION_FORMAT:
        v["note"] = "not a %s" % _ATTESTATION_FORMAT
        return v
    alg, pk_hex, sig_hex = att.get("algorithm"), att.get("public_key_hex"), att.get("signature_hex")
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder attestation signature -- not authenticatable offline"
        return v
    try:
        sig, pk = _unhex(sig_hex), _unhex(pk_hex)
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    ok, ran, note = _two_witness_verify(_canonical_digest(_attestation_canonical, att), sig, pk, alg)
    v["witnesses"] = ran
    if ok is None:
        v["note"] = note
        return v
    v["attestation_authentic"] = bool(ok)
    if not ok:
        v["note"] = note or "the attestation signature is invalid"
        return v
    if attesting_agency_id is not None:
        v["attester_matches"] = _same_id(att.get("attesting_agency_id"), attesting_agency_id)
        if not v["attester_matches"]:
            v["note"] = "the attestation names a different attesting agency than the manifest that published it"
    if expected_key is not None:
        v["key_matches"] = (_same_hex(att.get("attested_public_key_hex"), expected_key))
        if not v["key_matches"]:
            v["note"] = "the attestation is signed over a different attested key"

    # 2026-09-17: `valid_until` is in the signed statement and was compared to NOTHING. It
    # appeared exactly once in this file, in `_attestation_canonical`, and no consumer read
    # it. Measured: a trust edge an authority time-boxed to 2020 kept granting
    # cross-authority acceptance in 2026, and so did one whose window said "not-a-date",
    # because a manifest carrying the row was fresh and the row's own window was never
    # looked at. Every other windowed artifact in this file is checked; this was the one
    # that was not.
    #
    # Two published promises it contradicted. WIRE-SPEC section 3.14: the attestation "binds
    # the context, so an edge cannot be widened after the fact, and the window, so it cannot
    # be extended". And the Python SDK's own comment: "an attestation's window is its
    # `valid_until`, which the trust decision reads."
    v["valid_until"] = att.get("valid_until")
    if v["valid_until"] is not None:
        v["expired"] = not _attestation_window_open(att, now)
        try:
            _parse_iso(str(v["valid_until"]))
        except (ValueError, TypeError):
            v["note"] = "the attestation's valid_until is not a readable instant"
        if v["expired"] and not v["note"]:
            v["note"] = ("the attestation's own window closed at %s: the attesting authority "
                         "time-boxed this edge and the box has run out"
                         % (v["valid_until"],))
    return v


def _edge_signature_admits(att, manifest, mv, expected_key, now, require_signed):
    """`(admitted, signed)` for one attestation edge of a trusted manifest: the signature half
    of the edge rule, shared by the credential path and the zero-knowledge path.

    P9.5: an edge is either signed by the agency that made it or the operator's word carried by
    the manifest's signature. A signed edge is the attesting agency's only if one of ITS roots
    signed it: the key must be among the active anchors of the manifest carrying it. Until
    2026-09-30 any key's valid signature with the right agency id counted as the agency's, so
    `require_signed_attestation` was met by a stranger. A present-but-bad signature is worse
    than none and refuses the edge. An edge whose own window has closed is not an edge, however
    fresh the manifest carrying it: before 2026-09-17 nothing read `valid_until` and a one-year
    edge granted acceptance six years past its end. With `require_signed`, an unsigned (legacy)
    edge is refused. Until 2026-10-15 the zero-knowledge path and both exchange paths did not
    check the edge's signature: a badly signed edge counted there, and the zero-knowledge
    path had no opt-in."""
    agency = (mv["authority"] or {}).get("agency_id") if isinstance(mv["authority"], dict) else None
    av = verify_attestation(att, attesting_agency_id=agency, expected_key=expected_key, now=now)
    roots = {_hex_text(a.get("public_key_hex")) for a in (manifest.get("anchors") or [])
             if isinstance(a, dict) and _status_of(a) == "active"}
    if av["signed"] and not (av["attestation_authentic"]
                             and av["attester_matches"] is not False
                             and av["key_matches"] is not False
                             and _hex_in(att.get("public_key_hex"), roots)):
        return False, True
    if av["expired"]:
        return False, bool(av["signed"])
    if require_signed and not av["signed"]:
        return False, False
    return True, bool(av["signed"])


#: The words of a trust list that refuse a key (WIRE-SPEC section 4, rule 4). "unknown" is what
#: key_status_at answers for a status outside the fixed vocabulary: the list is newer than this
#: verifier or it is damaged, and neither is a reason to assume the key is active.
_REFUSED_KEY_STATUS = ("compromised", "unknown")

#: An authority may vouch with two of its keys, one under its manifest and one under the signed edge
#: the manifest carries. The verdict has one word for the voucher: the first of these either key has.
_LEAST_FAVORABLE_FIRST = ("compromised", "unknown", "unlisted", "retired", "active")


def _names_its_key(entry):
    """A trust-list entry names its key as a non-empty string of hex digits (WIRE-SPEC 3.19). One that
    does not may be about any key, so what the list knows of a key cannot be read from it."""
    key = entry.get("public_key_hex") if isinstance(entry, dict) else None
    return isinstance(key, str) and key != "" and _HEX_DIGITS.issuperset(key)


class _ListedKeys:
    """The relying party's trust list as a decision reads it: the same in every form of the section 4
    decision (rule 4), which asks what the list says now of a key it rests on and whether that refuses
    it, and in long-term validation (WIRE-SPEC 3.12), which asks how one authority used a key.

    With no list every status is None and nothing is refused. A list that was given and is not
    authentic, fresh, from a trusted anchor and readable refuses, for the reason `problem` gives; it is
    never read as no list."""

    def __init__(self, trust_list, now, max_window_seconds, trusted_anchors):
        self._list, self._now, self.problem = None, now, None
        if trust_list is None:
            return
        tv = verify_trust_list(trust_list, now=now, max_window_seconds=max_window_seconds,
                               trusted_anchors=trusted_anchors)
        if not (tv["trust_list_authentic"] and tv["fresh"]
                and (trusted_anchors is None or tv["issuer_trusted"])):
            self.problem = "the supplied trust list is not authentic, fresh and trusted"
        elif not all(_names_its_key(k) for k in trust_list["keys"]):
            self.problem = "the supplied trust list has an entry whose key cannot be read"
        else:
            self._list = trust_list

    def status(self, public_key_hex):
        """The word a verdict reports for a key: key_status_at's, or 'unlisted' for a key the list
        does not carry at this instant. None when no usable list was given: nobody asked."""
        if self._list is None:
            return None
        return key_status_at(self._list, public_key_hex, self._now) or "unlisted"

    def used_by(self, authority, public_key_hex, instant):
        """What the list says of a key at an instant as `authority` uses it (_key_status_for). None
        when no usable list was given, or there is no instant to ask about."""
        if self._list is None or instant is None:
            return None
        return _key_status_for(self._list, public_key_hex, authority, instant)

    def owners(self, public_key_hex):
        """Whose key this may be: the names its entries give it, "" for an entry that names nobody, or
        the key itself when no usable list was given. Two keys with an owner in common may be in one hand."""
        if self._list is None:
            return frozenset({public_key_hex})
        return frozenset(name if isinstance(name, str) else ""
                         for name, _word in _listed_uses(self._list, public_key_hex, self._now))

    def voucher(self, manifest, att, signed):
        """The word for the authority that vouches: the less favorable of what the list says of the
        key that signed its manifest and, where the edge is signed, of the key that signed the edge.
        Both are the authority's, and a holder of either could have made the edge."""
        words = {self.status(manifest.get("public_key_hex"))}
        if signed:
            words.add(self.status(att.get("public_key_hex")))
        return next((w for w in _LEAST_FAVORABLE_FIRST if w in words), None)

    def refusal(self, issuer_status, voucher_status):
        """Why the list refuses the decision, or None. The issuer's key is named first: another
        voucher cannot mend it."""
        if self.problem is not None:
            return self.problem
        if issuer_status == "compromised":
            return "the issuer key is listed COMPROMISED by a trusted trust list"
        if issuer_status == "unknown":
            return ("the trust list gives this issuer key a status this verifier does not recognize; "
                    "refusing rather than assuming it is active")
        if voucher_status == "compromised":
            return ("the key of the authority that vouches for this issuer is listed COMPROMISED "
                    "by a trusted trust list")
        if voucher_status == "unknown":
            return ("the trust list gives the key of the authority that vouches for this issuer a "
                    "status this verifier does not recognize; refusing rather than assuming it is active")
        return None


def _not_a_yes_or_no(**options):
    """Why an option that is a yes or no was not given one, or None. An object counts as true, so an
    argument passed one place early, a trust list for one, would turn the option on and be read
    nowhere."""
    for name, value in options.items():
        if isinstance(value, (dict, list, tuple)):
            return "%s is a yes or no and was given an object; pass each option by its name" % name
    return None


def verify_cross_authority(pack, context_id, trusted_manifests, now=None,
                           max_window_seconds=None, trusted_anchors=None,
                           revocation_feed=None, trust_list=None,
                           require_signed_attestation=False):
    """Decide whether to accept a credential from ANOTHER authority, OFFLINE, using
    published federation manifests (P3.2). Accept iff the credential's signature is
    genuine AND some manifest the relying party trusts attests to the credential's
    signing key in the presented context. `trusted_anchors` are the anchor keys of the
    authorities the relying party already trusts (whose manifests it will honor); with
    none, nothing is trusted and the decision is reject.

    P3.2b: if the relying party supplies the issuer's `revocation_feed`, the decision is
    fail-closed on revocation -- a genuine, fresh feed BOUND to the issuer's key must
    also show the credential is not revoked. A missing binding, a forged or stale feed,
    or a listed (revoked) credential all reject. When no feed is supplied the decision is
    the P3.2 attestation decision and `revocation_checked` is False (non-revocation was
    not confirmed offline).

    With a `trust_list` (WIRE-SPEC section 4, rule 4) the list must be authentic, fresh and signed
    by one of `trusted_anchors`, or the decision is reject. It is then read now for the two keys
    the decision rests on. A credential whose issuer key it lists compromised is refused. A key it
    lists compromised vouches for nobody, whether it signed the manifest or the edge in it, so
    another edge or trusted manifest must. `key_status` and `voucher_key_status` say what the list
    knew of each: 'active', 'retired', 'compromised', 'unknown' (a status word this verifier does
    not recognize, refused too) or 'unlisted' (not carried at this instant, not refused). Both are
    None with no list, or when the decision ended before the list was read."""
    if not isinstance(pack, dict):
        pack = {}
    if not isinstance(trusted_manifests, (list, tuple)):
        trusted_manifests = []
    a = verify_pack(pack)
    if not a["signature_valid"]:
        return {"decision": "reject", "authentic": False,
                "reasons": ["credential is not authentic"], "via": None,
                "revocation_checked": False, "revoked": None,
                "key_status": None, "voucher_key_status": None}
    misplaced = _not_a_yes_or_no(require_signed_attestation=require_signed_attestation)
    if misplaced is not None:
        return {"decision": "reject", "authentic": True, "reasons": [misplaced],
                "via": None, "revocation_checked": False, "revoked": None, "attestation_signed": None,
                "key_status": None, "voucher_key_status": None}
    if trusted_anchors is None:
        # No root, no trusted authority. Every manifest is signed by a key it lists itself, so before
        # this change any authentic, fresh manifest named here decided with no anchor given, and one a
        # stranger signed, attesting the stranger's own credential, was accepted where both SDKs
        # refuse.
        return {"decision": "reject", "authentic": True, "reasons": [_NO_TRUST_ANCHORS],
                "via": None, "revocation_checked": False, "revoked": None, "attestation_signed": None,
                "key_status": None, "voucher_key_status": None}
    token_key = _hex_text(pack.get("public_key_hex"))
    listed = _ListedKeys(trust_list, now, max_window_seconds, trusted_anchors)
    knew = {"key_status": listed.status(token_key), "voucher_key_status": None}
    via = None
    refused_voucher = None          # what the list says of the first voucher passed over
    attestation_signed = None       # P9.5: None until an edge is found
    for manifest in trusted_manifests:
        mv = verify_manifest(manifest, now=now, max_window_seconds=max_window_seconds,
                             trusted_anchors=trusted_anchors)
        if not (mv["manifest_authentic"] and mv["fresh"]):
            continue
        if trusted_anchors is not None and not mv["issuer_trusted"]:
            continue  # the relying party does not trust the manifest's authority
        for att in mv["attestations"]:
            if not isinstance(att, dict):
                continue
            same_key = token_key is not None and _hex_text(att.get("attested_public_key_hex")) == token_key
            # In-context means a context was presented (WIRE-SPEC section 4). Before
            # 2026-09-27 a missing one matched an edge from ANY context, so a presentation
            # that left out `context_id` was accepted under another context's trust.
            same_ctx = _same_id(att.get("context_id"), context_id)
            if same_key and same_ctx:
                admitted, signed = _edge_signature_admits(att, manifest, mv, token_key, now,
                                                          require_signed_attestation)
                if not admitted:
                    continue
                # Signed or not. `verify_attestation` returns before reading the window of an
                # unsigned (legacy) edge, so until 2026-09-28 an edge whose own manifest said it
                # had ended still counted here, while the exchange and zero-knowledge paths
                # already refused it. A legacy edge that states no window stays open.
                if not signed and not _attestation_window_open(att, now):
                    continue
                voucher_status = listed.voucher(manifest, att, signed)
                if voucher_status in _REFUSED_KEY_STATUS:
                    refused_voucher = refused_voucher or voucher_status
                    continue        # a refused key vouches for nobody; another edge or manifest may
                knew["voucher_key_status"] = voucher_status
                attestation_signed = signed
                via = mv["authority"]
                break
        if via:
            break
    if not via and refused_voucher is None:
        return {"decision": "reject", "authentic": True,
                "reasons": ["no trusted authority attests to this credential's issuer in this context"
                            + (" with a signature by the attesting agency" if require_signed_attestation else "")],
                "via": None, "revocation_checked": False, "revoked": None,
                "attestation_signed": None, **knew, "voucher_key_status": None}
    if not via:
        knew["voucher_key_status"] = refused_voucher
    # P8.7b: a trust list the relying party holds decides both KEYS' status independently of the
    # manifest, which whoever holds a compromised key can sign.
    refusal = listed.refusal(knew["key_status"], knew["voucher_key_status"])
    if refusal is not None:
        return {"decision": "reject", "authentic": True, "reasons": [refusal],
                "via": via, "revocation_checked": False, "revoked": None,
                "attestation_signed": attestation_signed, **knew}
    # P3.2b: fail-closed revocation propagation, if the relying party supplies the feed.
    if revocation_feed is not None:
        rv = verify_revocation_feed(revocation_feed, now=now,
                                    max_window_seconds=max_window_seconds, issuer_key=token_key)
        if not (rv["feed_authentic"] and rv["fresh"] and rv["issuer_matches"]):
            return {"decision": "reject", "authentic": True,
                    "reasons": ["the issuer's revocation feed is not authentic, fresh, and bound to "
                                "the issuer key -- non-revocation cannot be confirmed"],
                    "via": via, "revocation_checked": True, "revoked": None,
                    "attestation_signed": attestation_signed, **knew}
        if is_revoked(revocation_feed, pack.get("token_value") or ""):
            return {"decision": "reject", "authentic": True,
                    "reasons": ["credential is revoked in the issuer's published revocation feed"],
                    "via": via, "revocation_checked": True, "revoked": True,
                    "attestation_signed": attestation_signed, **knew}
        return {"decision": "accept", "authentic": True, "reasons": [], "via": via,
                "revocation_checked": True, "revoked": False,
                "attestation_signed": attestation_signed, **knew}
    return {"decision": "accept", "authentic": True, "reasons": [], "via": via,
            "revocation_checked": False, "revoked": None,
            "attestation_signed": attestation_signed, **knew}


# ---------------------------------------------------------------------------
# P3.2b: epoch alignment + revocation propagation across authorities.
#
# Two more signed objects an authority publishes, both consumed here OFFLINE and
# both signed by the SAME authority key that signs its manifest and its credentials:
#
#   - polaris-epoch-checkpoint/1: the authority's commitment to a point on its
#     append-only TokenStateEpoch chain -- an epoch number, its Merkle root, and the
#     prior epoch it extends. Two checkpoints from one authority let a consumer prove
#     MONOTONICITY and catch a FORK: two different roots signed at one epoch number is
#     cryptographic proof the authority equivocated about its own history.
#
#   - polaris-revocation-feed/1: the authority's signed revocation state as of an
#     epoch -- the sorted set of revoked-credential leaves (SHA3-256(token_value)) and
#     a commitment over them. Because RevocationList is append-only, a genuine feed is
#     MONOTONE: a newer feed that DROPS a previously-published revocation, or moves its
#     as_of backward, is a ROLLBACK and is rejected. A relying party checks a foreign
#     credential's non-revocation against the issuer's authentic feed with no issuer
#     contact -- revocation propagates through published, signed data, not a callback.
# ---------------------------------------------------------------------------
_EPOCH_CHECKPOINT_FORMAT = "polaris-epoch-checkpoint/1"

#: The smallest foreign epoch whose zero-knowledge proof is accepted offline (2026-09-25). The same
#: default as polaris.min_epoch_anonymity_set, which the issuing authority's database applies at
#: close and its online verifier at verification; a caller may name a different floor.
DEFAULT_MIN_ANONYMITY_SET = 20
_REVOCATION_FEED_FORMAT = "polaris-revocation-feed/1"


def _epoch_checkpoint_canonical(cp):
    """Canonical bytes the authority signs. MUST match app.py _epoch_checkpoint_statement."""
    statement = {k: cp.get(k) for k in
                 ("format", "authority", "epoch", "prev", "as_of",
                  "issued_at", "expires_at", "algorithm")}
    return _canonical_json(statement)


def _revocation_feed_canonical(feed):
    """Canonical bytes the authority signs. MUST match app.py _revocation_feed_statement.
    The revoked-leaf LIST is part of the signed statement, so the commitment can never be
    separated from the members it commits to."""
    statement = {k: feed.get(k) for k in
                 ("format", "authority", "epoch_number", "as_of", "revoked_root_hex",
                  "revoked_count", "revoked_leaves", "issued_at", "expires_at", "algorithm")}
    return _canonical_json(statement)


def _leaves_are_hex(leaves):
    """WIRE-SPEC 3.3 and 3.16: a revoked leaf and an epoch leaf are each a SHA3-256, so a list of
    64 hex digits in either case. Until 2026-10-01 a leaf of any type was turned into a string
    before hashing, and Python and JavaScript turn `null` and `1.0` into different strings, so
    one signed feed had two verdicts; a field that was not a list read as the empty set."""
    return isinstance(leaves, list) and all(
        isinstance(x, str) and len(x) == 64 and all(c in "0123456789abcdefABCDEF" for c in x)
        for x in leaves)


def revoked_root(leaves):
    """A deterministic commitment over the revoked-leaf set: SHA3-256 over the sorted,
    de-duplicated, newline-joined lowercase hex leaves. Order-independent, so anyone who
    holds the same set computes the same root. MUST match app.py's builder. Total: a
    non-list `leaves` (hostile input) commits to the empty set rather than raising."""
    if not isinstance(leaves, (list, tuple, set)):
        leaves = []
    uniq = sorted({str(x).lower() for x in leaves})
    return hashlib.sha3_256("\n".join(uniq).encode("utf-8")).hexdigest()


def revocation_leaf(token_value):
    """The published identifier for a revoked credential: SHA3-256(token_value) hex. A
    relying party derives it from the credential it is presented; it does NOT expose the
    active population, because only a holder of a credential can compute its leaf."""
    return hashlib.sha3_256(token_value.encode("utf-8")).hexdigest()


#: WIRE-SPEC section 1: every artifact is a UTF-8 JSON object, and JSON (RFC 8259 section 6)
#: has no NaN or Infinity. Python's json reads and writes both, so a statement signed with one
#: re-canonicalised to its own signed bytes here while a JavaScript verifier could not parse it.
#: An integer too long for Python to write (over 4300 digits) is refused the same way.
_NOT_JSON = "the statement is not JSON: it holds NaN, Infinity or an integer too long to write"


def _refuse_constant(name):
    raise ValueError("%s is not JSON (RFC 8259 section 6)" % name)


def _json_loads(text):
    """json.loads that refuses NaN, Infinity and -Infinity, which are not JSON."""
    return json.loads(text, parse_constant=_refuse_constant)


def _canonical_json(statement):
    """Sorted-keys compact JSON of a statement. Raises ValueError on a value JSON cannot hold."""
    return json.dumps(statement, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _canonical_or_none(canonical, obj):
    """canonical(obj), or None when the statement is not JSON (_NOT_JSON)."""
    try:
        return canonical(obj)
    except ValueError:
        return None


def _canonical_digest(canonical, obj):
    """SHA3-256 of canonical(obj), or None when the statement is not JSON (_NOT_JSON)."""
    data = _canonical_or_none(canonical, obj)
    return None if data is None else hashlib.sha3_256(data).digest()


def _two_witness_verify(digest, sig, pk, alg=_ALG):
    """Shared ML-DSA-65 two-witness check (liboqs primary, cryptography second). Returns
    (ok, ran, note): ok is True/False, or None when no verifier is available or the two
    witnesses disagree -- in which case `note` says which. A key or signature of the wrong
    length is (False, [], why), decided before either witness runs. A digest of None is a
    statement that is not JSON."""
    if digest is None:
        return None, [], _NOT_JSON
    if not _accepted_alg(alg):
        return None, [], "unknown or unaccepted signature algorithm: %r" % alg
    size_problem = _size_problem(alg, pk, sig)   # before either witness runs: see _size_problem
    if size_problem is not None:
        return False, [], size_problem
    primary = _verify_liboqs(digest, sig, pk, alg)
    witness = _verify_cryptography(digest, sig, pk, alg)
    ran = []
    if primary is not None:
        ran.append("liboqs=%s" % ("valid" if primary else "INVALID"))
    if witness is not None:
        ran.append("cryptography=%s" % ("valid" if witness else "INVALID"))
    if primary is None and witness is None:
        return None, ran, "no ML-DSA-65 verifier available"
    if primary is not None and witness is not None and primary != witness:
        return None, ran, "the two witnesses DISAGREE -- treat as invalid"
    ok = primary if primary is not None else witness
    return bool(ok), ran, None


def _verify_window(obj, v, now, max_window_seconds):
    """Shared freshness gate for a signed, window-bounded object. Sets v['fresh'] and
    v['note']; returns nothing."""
    try:
        now = _instant(now)
        ia, ea = _parse_iso(obj["issued_at"]), _parse_iso(obj["expires_at"])
    except Exception as e:
        v["fresh"] = False
        v["note"] = "unparseable issued_at/expires_at or `now` (%s)" % e
        return
    window = (ea - ia).total_seconds()
    within = ia <= now < ea
    window_ok = True if max_window_seconds is None else _window_within(ia, ea, max_window_seconds)
    v["fresh"] = bool(within and window_ok)
    if not within:
        v["note"] = "object is stale or not yet valid"
    elif not window_ok:
        # The boolean above already failed closed on a non-finite cap; this line then raised
        # while writing the note, because `"%ds" % nan` is a ValueError. Refusing correctly
        # and then crashing on the way to saying so is still a crash. 2026-09-17.
        v["note"] = ("validity window %ds exceeds the accepted maximum %s"
                     % (int(window), max_window_seconds))


def verify_epoch_checkpoint(cp, now=None, max_window_seconds=None, issuer_key=None):
    """Verify a signed epoch checkpoint OFFLINE (P3.2b): the signature over
    SHA3-256(canonical) with two witnesses, freshness, and (with issuer_key) that it is
    signed by the expected issuing authority's key. Returns a verdict dict. Chaining and
    fork detection between two checkpoints is check_epoch_chain."""
    if not isinstance(cp, dict):
        cp = {}
    v = {"checkpoint_authentic": False, "fresh": None, "issuer_matches": None,
         "authority": cp.get("authority"), "epoch": cp.get("epoch"), "prev": cp.get("prev"),
         "witnesses": [], "note": None}
    if cp.get("format") != _EPOCH_CHECKPOINT_FORMAT:
        v["note"] = "not a %s" % _EPOCH_CHECKPOINT_FORMAT
        return v
    alg, pk_hex, sig_hex = cp.get("algorithm"), cp.get("public_key_hex"), cp.get("signature_hex")
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder checkpoint -- not authenticatable offline"
        return v
    try:
        sig, pk = _unhex(sig_hex), _unhex(pk_hex)
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    digest = _canonical_digest(_epoch_checkpoint_canonical, cp)
    ok, ran, note = _two_witness_verify(digest, sig, pk, alg)
    v["witnesses"] = ran
    if ok is None:
        v["note"] = note
        return v
    v["checkpoint_authentic"] = bool(ok)
    if not ok:
        v["note"] = note or "checkpoint signature is invalid"
        return v
    _verify_window(cp, v, now, max_window_seconds)
    if issuer_key is not None:
        v["issuer_matches"] = _same_hex(pk_hex, issuer_key)
    return v


def check_epoch_chain(cp1, cp2):
    """Given two epoch checkpoints from the SAME authority, decide whether they form a
    consistent, monotonic chain, and detect a FORK. Pure structural check: establish each
    checkpoint's authenticity with verify_epoch_checkpoint first.

    Returns {"consistent": bool, "fork": bool, "note": str}. fork=True means the two
    checkpoints assign DIFFERENT roots to the SAME epoch number, or the later one does not
    extend the earlier one it should -- the equivocation the alignment protocol catches."""
    # 2026-09-17: every one of these took an artifact straight off the wire and
    # dereferenced it with no type guard. For the fork detectors that is the whole point of
    # the function: two artifacts from two different sources, compared.
    cp1 = cp1 if isinstance(cp1, dict) else {}
    cp2 = cp2 if isinstance(cp2, dict) else {}
    e1 = cp1.get("epoch") if isinstance(cp1.get("epoch"), dict) else {}
    e2 = cp2.get("epoch") if isinstance(cp2.get("epoch"), dict) else {}
    pk1 = _hex_text(cp1.get("public_key_hex"))
    pk2 = _hex_text(cp2.get("public_key_hex"))
    if pk1 and pk2 and pk1 != pk2:
        return {"consistent": False, "fork": False,
                "note": "checkpoints are signed by different keys; not one authority's chain"}
    n1, n2 = e1.get("number"), e2.get("number")
    # 2026-09-17: this read `if n1 is None or n2 is None`, and everything after it compared
    # the two numbers. A NaN walked past that test, and every comparison against NaN is
    # False, so `n1 <= n2` was False, `nlo == nhi` was False and `nhi == nlo + 1` was False:
    # the pair fell through to the "monotone but non-adjacent" SUCCESS return at the bottom.
    # Measured: two checkpoints with DIFFERENT roots at the same epoch reported
    # {'fork': True} with an integer and {'consistent': True, 'fork': False} with NaN. This
    # is a fork detector, so defeating it is the whole attack, and `json.loads` accepts the
    # bare literal NaN by default, which is how it arrives.
    for label, n in (("first", n1), ("second", n2)):
        if isinstance(n, bool) or not isinstance(n, (int, float)) or not _finite(n):
            return {"consistent": False, "fork": False,
                    "note": "the %s checkpoint's epoch number is %r, which is not a finite "
                            "number: these two cannot be placed in an order" % (label, n)}
    (_, elo), (hi, ehi) = ((cp1, e1), (cp2, e2)) if n1 <= n2 else ((cp2, e2), (cp1, e1))
    nlo, nhi = elo["number"], ehi["number"]
    if nlo == nhi:
        if not _same_hex(elo.get("root_hex"), ehi.get("root_hex")):
            return {"consistent": False, "fork": True,
                    "note": "FORK: two different roots signed at epoch %s" % nlo}
        return {"consistent": True, "fork": False, "note": "identical epoch checkpoint"}
    hp = hi.get("prev") if isinstance(hi.get("prev"), dict) else {}
    if nhi == nlo + 1:
        if hp.get("number") != nlo or not _same_hex(hp.get("root_hex"), elo.get("root_hex")):
            return {"consistent": False, "fork": True,
                    "note": "FORK: epoch %s does not extend the published epoch %s" % (nhi, nlo)}
        return {"consistent": True, "fork": False, "note": "adjacent checkpoints chain cleanly"}
    return {"consistent": True, "fork": False,
            "note": "monotone but non-adjacent (%s..%s); intervening checkpoints not shown" % (nlo, nhi)}


def epoch_aligned(manifest, checkpoint):
    """The alignment cross-check (P3.2b): True iff a checkpoint's epoch matches the epoch
    the authority's own (separately trusted) manifest commits to -- same number, same
    root. An authority cannot serve a checkpoint that disagrees with the epoch its signed
    manifest published without being caught. Returns None if either side omits the epoch."""
    # 2026-09-17: every one of these took an artifact straight off the wire and
    # dereferenced it with no type guard. For the fork detectors that is the whole point of
    # the function: two artifacts from two different sources, compared.
    manifest = manifest if isinstance(manifest, dict) else {}
    checkpoint = checkpoint if isinstance(checkpoint, dict) else {}
    me = manifest.get("epoch") if isinstance(manifest.get("epoch"), dict) else {}
    ce = checkpoint.get("epoch") if isinstance(checkpoint.get("epoch"), dict) else {}
    if me.get("number") is None or ce.get("number") is None:
        return None
    return (me.get("number") == ce.get("number")
            and _same_hex(me.get("root_hex"), ce.get("root_hex")))


def verify_revocation_feed(feed, now=None, max_window_seconds=None, issuer_key=None):
    """Verify a signed revocation feed OFFLINE (P3.2b): the signature over
    SHA3-256(canonical) with two witnesses, freshness, that the published commitment
    matches the listed leaves, and (with issuer_key) that it is signed by the expected
    issuer. Returns a verdict dict. Membership is is_revoked; monotonicity between two
    feeds is check_revocation_progression."""
    if not isinstance(feed, dict):
        feed = {}
    v = {"feed_authentic": False, "fresh": None, "commitment_ok": None, "issuer_matches": None,
         "authority": feed.get("authority"), "as_of": feed.get("as_of"),
         "revoked_count": feed.get("revoked_count"), "witnesses": [], "note": None}
    if feed.get("format") != _REVOCATION_FEED_FORMAT:
        v["note"] = "not a %s" % _REVOCATION_FEED_FORMAT
        return v
    alg, pk_hex, sig_hex = feed.get("algorithm"), feed.get("public_key_hex"), feed.get("signature_hex")
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder feed -- not authenticatable offline"
        return v
    # The commitment must match the listed leaves; a feed whose root does not commit to
    # its own members is rejected before its signature is even considered meaningful. A
    # wrong-typed leaf set or root (hostile input) fails the commitment rather than raising.
    leaves = feed.get("revoked_leaves")
    hex_ok = _leaves_are_hex(leaves)
    if not isinstance(leaves, (list, tuple, set)):
        leaves = []
    uniq = {str(x).lower() for x in leaves}
    v["commitment_ok"] = (hex_ok and revoked_root(leaves) == _hex_text(feed.get("revoked_root_hex"))
                          and _signed_count(feed.get("revoked_count")) and len(uniq) == feed.get("revoked_count"))
    try:
        sig, pk = _unhex(sig_hex), _unhex(pk_hex)
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    digest = _canonical_digest(_revocation_feed_canonical, feed)
    ok, ran, note = _two_witness_verify(digest, sig, pk, alg)
    v["witnesses"] = ran
    if ok is None:
        v["note"] = note
        return v
    if not ok:
        v["note"] = note or "feed signature is invalid"
        return v
    if not v["commitment_ok"]:
        v["note"] = "the revoked-set commitment does not match the listed leaves"
        return v
    v["feed_authentic"] = True
    _verify_window(feed, v, now, max_window_seconds)
    if issuer_key is not None:
        v["issuer_matches"] = _same_hex(pk_hex, issuer_key)
    return v


def is_revoked(feed, token_value):
    """True iff the credential's leaf is listed in the feed. Call verify_revocation_feed
    first -- this is a membership test, not an authenticity check. Total: a non-dict feed or
    a non-list leaf set (hostile input) is treated as no-match rather than raising."""
    if not isinstance(feed, dict):
        return False
    leaf = revocation_leaf(str(token_value) if token_value else "").lower()
    leaves = feed.get("revoked_leaves")
    if not isinstance(leaves, (list, tuple, set)):
        return False
    return leaf in {str(x).lower() for x in leaves}


def check_revocation_progression(prev_feed, next_feed):
    """Given two revocation feeds from the SAME issuer, decide whether next_feed is a
    valid FORWARD progression of prev_feed. Revocation is append-only, so the newer feed
    must not move as_of backward and must not DROP any leaf the older feed published. A
    dropped leaf or a regressed as_of is a ROLLBACK (equivocation). Pure structural check.

    Returns {"progresses": bool, "rolled_back": bool, "note": str}."""
    # 2026-09-17: every one of these took an artifact straight off the wire and
    # dereferenced it with no type guard. For the fork detectors that is the whole point of
    # the function: two artifacts from two different sources, compared.
    prev_feed = prev_feed if isinstance(prev_feed, dict) else {}
    next_feed = next_feed if isinstance(next_feed, dict) else {}
    pk1 = _hex_text(prev_feed.get("public_key_hex"))
    pk2 = _hex_text(next_feed.get("public_key_hex"))
    if pk1 and pk2 and pk1 != pk2:
        return {"progresses": False, "rolled_back": False,
                "note": "feeds are signed by different keys; not one issuer's history"}
    # `revoked_leaves: 5` reached a set comprehension and raised TypeError. A leaf set that
    # is not a list is not an empty leaf set, so it is refused rather than coerced: reading
    # it as empty would make a rollback look like a clean first publication.
    for label, feed in (("older", prev_feed), ("newer", next_feed)):
        leaves = feed.get("revoked_leaves")
        if leaves is not None and not isinstance(leaves, (list, tuple, set)):
            return {"progresses": False, "rolled_back": False,
                    "note": "the %s feed's revoked_leaves is %s, not a list: these two "
                            "cannot be compared" % (label, type(leaves).__name__)}
    prev_leaves = {str(x).lower() for x in (prev_feed.get("revoked_leaves") or [])}
    next_leaves = {str(x).lower() for x in (next_feed.get("revoked_leaves") or [])}
    dropped = prev_leaves - next_leaves
    if dropped:
        return {"progresses": False, "rolled_back": True,
                "note": "ROLLBACK: %d revocation(s) in the older feed are missing from the newer one"
                        % len(dropped)}
    # Until 2026-10-15 an as_of that did not parse was skipped and the pair reported as
    # progressing, so a newer feed could hide a regressed as_of behind an unreadable one. A
    # detector that cannot read the field it compares has not compared it.
    try:
        prev_as_of, next_as_of = _parse_iso(prev_feed["as_of"]), _parse_iso(next_feed["as_of"])
    except Exception:
        return {"progresses": False, "rolled_back": False,
                "note": "a feed's as_of is missing or not a timestamp, so whether the newer "
                        "one moves forward cannot be decided"}
    if next_as_of < prev_as_of:
        return {"progresses": False, "rolled_back": True,
                "note": "ROLLBACK: the newer feed's as_of precedes the older feed's"}
    return {"progresses": True, "rolled_back": False,
            "note": "forward progression (%d new revocation(s))" % len(next_leaves - prev_leaves)}


# ---------------------------------------------------------------------------
# P3.2c: the aggregate mirrored status feed (a federation status bundle).
#
# At federation scale a relying party that wants to check foreign credentials from
# many authorities would fetch each authority's revocation feed and epoch checkpoint
# separately -- N round-trips and N points of availability failure. The status bundle
# is ONE short-lived, CDN-distributable artifact that MIRRORS many authorities' feeds:
# the relying party fetches it once and verifies any member's credential OFFLINE.
#
# The publisher (the aggregator) is UNTRUSTED for correctness. The bundle carries each
# member authority's OWN signed revocation feed and epoch checkpoint VERBATIM, so trust
# in a credential's status still roots in the member authority's ML-DSA signature, never
# the aggregator's. The aggregator's own signature is only a freshness + set-integrity
# envelope: it bounds how old the aggregation is, and commits to exactly the member set.
# What an aggregator CANNOT do is forge a member's status (it cannot re-sign as the
# member) or silently omit a member (the verifier fail-closes on an absent issuer). So
# the bundle adds AVAILABILITY, not trust: verify_cross_authority_via_bundle returns the
# same decision the issuer's own feed would, and the aggregator cannot change it.
# ---------------------------------------------------------------------------
_STATUS_BUNDLE_FORMAT = "polaris-federation-status-bundle/1"


def _status_bundle_canonical(bundle):
    """Canonical bytes the publisher signs. MUST match app.py _status_bundle_statement.
    The member set is committed by members_root_hex (recomputed and checked separately in
    verify_status_bundle), so the signed statement stays small and fixed-shape rather than
    canonicalizing a deep list of nested signed objects."""
    statement = {k: bundle.get(k) for k in
                 ("format", "publisher", "members_root_hex", "member_count",
                  "issued_at", "expires_at", "algorithm")}
    return _canonical_json(statement)


def bundle_members_root(members):
    """A deterministic commitment over the member set: SHA3-256 over the sorted,
    newline-joined per-member digests, each the SHA3-256 of the member entry's canonical
    JSON. Order-independent, so anyone assembling the same members computes the same root;
    binds the bundle to the EXACT feeds it mirrors, so adding, dropping, or swapping a
    member changes the root. MUST match app.py's _bundle_members_root."""
    if not isinstance(members, (list, tuple)):
        members = []
    digs = sorted(hashlib.sha3_256(_canonical_json(m)).hexdigest()
        for m in members)
    return hashlib.sha3_256("\n".join(digs).encode("utf-8")).hexdigest()


def verify_status_bundle(bundle, now=None, max_window_seconds=None, publisher_key=None):
    """Verify an aggregate federation STATUS BUNDLE (P3.2c) OFFLINE. This checks only the
    ENVELOPE: the publisher's signature over SHA3-256(canonical) with two witnesses, that
    the committed members_root matches the embedded members (so the set cannot be tampered),
    freshness, and (with publisher_key) that the expected publisher signed it. It does NOT
    establish any member's status -- each member feed is verified in its own right, bound to
    its own authority key, inside verify_cross_authority_via_bundle. A tampered or swapped
    member changes members_root and is rejected here; a forged or stale member feed is
    rejected there. The publisher is untrusted for correctness; this envelope only makes a
    member's ABSENCE current and attributable."""
    if not isinstance(bundle, dict):
        bundle = {}
    v = {"bundle_authentic": False, "fresh": None, "commitment_ok": None,
         "publisher_matches": None, "publisher": bundle.get("publisher"),
         "member_count": bundle.get("member_count"),
         "members": bundle.get("members") or [], "witnesses": [], "note": None}
    if bundle.get("format") != _STATUS_BUNDLE_FORMAT:
        v["note"] = "not a %s" % _STATUS_BUNDLE_FORMAT
        return v
    alg, pk_hex, sig_hex = bundle.get("algorithm"), bundle.get("public_key_hex"), bundle.get("signature_hex")
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder bundle -- not authenticatable offline"
        return v
    members = bundle.get("members")
    if not isinstance(members, list):
        members = []
    v["members"] = members  # a coerced list, so a downstream member iteration is total
    # member_count is an integer, not a boolean, and not absent: `(x or 0)` read an absent
    # count as 0 and Python's `True == 1` read `true` as one member (WIRE-SPEC 3.4).
    member_count = bundle.get("member_count")
    root = _canonical_or_none(bundle_members_root, members)
    v["commitment_ok"] = (root is not None and root == _hex_text(bundle.get("members_root_hex"))
                          and _signed_count(member_count) and member_count == len(members))
    try:
        sig, pk = _unhex(sig_hex), _unhex(pk_hex)
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    digest = _canonical_digest(_status_bundle_canonical, bundle)
    ok, ran, note = _two_witness_verify(digest, sig, pk, alg)
    v["witnesses"] = ran
    if ok is None:
        v["note"] = note
        return v
    if not ok:
        v["note"] = note or "bundle signature is invalid"
        return v
    if not v["commitment_ok"]:
        v["note"] = "the members_root does not match the embedded members (the set was tampered)"
        return v
    v["bundle_authentic"] = True
    _verify_window(bundle, v, now, max_window_seconds)
    if publisher_key is not None:
        v["publisher_matches"] = _same_hex(pk_hex, publisher_key)
    return v


def verify_cross_authority_via_bundle(pack, context_id, trusted_manifests, bundle,
                                      now=None, max_window_seconds=None,
                                      trusted_anchors=None, publisher_key=None,
                                      require_signed_attestation=False, *, trust_list=None):
    """Decide a FOREIGN credential OFFLINE using an aggregate status bundle (P3.2c) as the
    status transport, instead of the issuer's individually-fetched revocation feed. The
    answer equals what the issuer's own feed would give; the aggregator cannot change it.

    Fail-closed at every step:
      - the bundle must be authentic and fresh (a stale bundle proves nothing about now,
        and if publisher_key is pinned it must be the one that signed it);
      - the credential's issuer must be PRESENT in the bundle, else reject -- an aggregator
        that omits an authority cannot thereby make its credentials verifiable;
      - the trust + revocation decision is the SAME verify_cross_authority decision, run
        against the MEMBER's own signed feed, so a forged or tampered member feed rejects
        exactly as it would if fetched directly;
      - a `trust_list` is read by that same decision, for the issuer's key and the voucher's.
    On the accept path, `epoch_bound` reports whether the member's embedded epoch checkpoint
    is authentic, fresh, and bound to the same issuer key -- the status tied to a committed
    epoch rather than a bare point in time."""
    if not isinstance(pack, dict):
        pack = {}
    if not isinstance(trusted_manifests, (list, tuple)):
        trusted_manifests = []
    bv = verify_status_bundle(bundle, now=now, max_window_seconds=max_window_seconds,
                              publisher_key=publisher_key)
    base = {"via": None, "revocation_checked": False, "revoked": None, "in_bundle": None,
            "epoch_bound": None, "bundle_ok": bool(bv["bundle_authentic"] and bv["fresh"]),
            "key_status": None, "voucher_key_status": None}
    if not (bv["bundle_authentic"] and bv["fresh"]):
        return {**base, "decision": "reject", "authentic": None,
                "reasons": ["the status bundle is not authentic or not fresh"]}
    if publisher_key is not None and not bv["publisher_matches"]:
        return {**base, "decision": "reject", "authentic": None,
                "reasons": ["the status bundle is not signed by the pinned publisher key"]}
    token_key = _hex_text(pack.get("public_key_hex"))
    member = None
    for m in bv["members"]:
        if not isinstance(m, dict):
            continue  # a hostile bundle can commit to a non-dict member entry
        feed = m.get("revocation_feed")
        if not isinstance(feed, dict):
            continue
        if token_key is not None and _hex_text(feed.get("public_key_hex")) == token_key:
            member = m
            break
    if member is None:
        return {**base, "decision": "reject", "authentic": None, "in_bundle": False,
                "reasons": ["the credential's issuer is not present in the status bundle "
                            "(fail-closed: an omitted authority is not verifiable)"]}
    decision = verify_cross_authority(pack, context_id, trusted_manifests, now=now,
                                      max_window_seconds=max_window_seconds,
                                      trusted_anchors=trusted_anchors,
                                      revocation_feed=member.get("revocation_feed"),
                                      trust_list=trust_list,
                                      require_signed_attestation=require_signed_attestation)
    decision["in_bundle"] = True
    decision["bundle_ok"] = True
    cp = member.get("epoch_checkpoint")
    if cp is not None:
        cv = verify_epoch_checkpoint(cp, now=now, max_window_seconds=max_window_seconds,
                                     issuer_key=token_key)
        decision["epoch_bound"] = bool(cv["checkpoint_authentic"] and cv["fresh"] and cv["issuer_matches"])
    else:
        decision["epoch_bound"] = None
    return decision


# ---------------------------------------------------------------------------
# P3.2d: offline cross-authority epoch-bound zero-knowledge presentation.
#
# A holder proves, in ZERO KNOWLEDGE, that its credential is included in an issuing
# authority's epoch tree -- without revealing WHICH credential. The Plonky2 circuit
# already binds the proof to the epoch's Merkle ROOT (a public input, alongside the
# epoch number, a context, and a nonce), and that root is exactly TokenStateEpoch's
# committed root, which an authority also publishes SIGNED in its epoch checkpoint.
#
# This composes the two OFFLINE: a relying party that trusts authority B accepts a
# holder's proof against a FOREIGN authority A's epoch iff (1) A's signed checkpoint is
# authentic, fresh, and attested by B in the presented context -- so the epoch ROOT it
# commits to is trusted, non-transitively; (2) the proof's public inputs BIND to that
# trusted root, epoch number, and context; and (3) the Plonky2 proof verifies.
#
# Steps 1-2 are pure Python here. Step 3 is the one thing this standalone verifier
# cannot do in pure Python -- checking a Plonky2 FRI proof -- so it shells to the
# polaris-zk binary as a LOCAL subprocess: no network, still offline. If the binary is
# absent the decision ABSTAINS (trust and binding established, proof unverifiable here),
# never a false accept. The verdict reveals nothing about the credential.
# ---------------------------------------------------------------------------
_ZK_BINARY_ENV = "POLARIS_ZK_BINARY"


def _zk_binary_path():
    """Locate the standalone polaris-zk verifier binary. POLARIS_ZK_BINARY wins; otherwise
    the default build location beside this repo. Stdlib only."""
    import os
    explicit = os.environ.get(_ZK_BINARY_ENV)
    if explicit:
        return explicit
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(here, "polaris_zk", "target", "release", "polaris-zk")


def _zk_verify_proof(proof_bundle, zk_binary=None):
    """Check a Plonky2 ZK proof by invoking the polaris-zk verifier binary as a LOCAL
    subprocess (no network -- offline). Returns True/False, or None to ABSTAIN when the binary
    is unavailable, so a relying party without it establishes trust but never false-accepts.
    Uses only the standard library; imports no Polaris code."""
    import os
    import subprocess
    binary = zk_binary or _zk_binary_path()
    if not (isinstance(binary, str) and os.path.isfile(binary)):
        return None
    try:
        proc = subprocess.run([binary, "verify"],
                              input=json.dumps(proof_bundle).encode("utf-8"),
                              capture_output=True, timeout=60)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return False
    try:
        return bool(json.loads(proc.stdout.decode("utf-8", errors="replace")).get("verified"))
    except (ValueError, AttributeError):
        return False


def _zk_input(value):
    """A public input as the polaris-zk binary reads it: a JSON integer from 0 below 2**64, never
    a bool, a float or text. `int()` read "7", 7.9 and `true` as 7, 7 and 1, which the binary
    refuses, so such a proof was reported bound, and with no binary here it abstained (exit 3)
    where the binary refuses it (2026-10-01)."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2 ** 64:
        return None
    return value


def verify_zk_against_root(proof_bundle, expected_root_hex, expected_epoch_id,
                           expected_context_id, expected_nonce=None, zk_binary=None,
                           expected_scope=None, seen_nullifiers=None):
    """The ZK half of the cross-authority decision, factored so it is testable WITHOUT ML-DSA:
    a holder's proof is accepted against a TRUSTED epoch root iff its public inputs bind to that
    root, epoch number, and context (and a nonce, if the verifier issued a challenge, and a
    scope, if the verifier works in one), AND the Plonky2 proof verifies. Returns
    {bound, proof_verified, nullifier, fresh_nullifier, note}; proof_verified is None (abstain)
    when the polaris-zk binary is absent. Total on hostile input.

    P9.3: `expected_scope` is the relying party's own domain separator, and binding it is what
    stops a proof made for another verifier being replayed here. `seen_nullifiers` is the set of
    nullifiers this verifier has already accepted in this scope and epoch; a repeat sets
    fresh_nullifier False, which is how one person is held to one proof without the verifier ever
    learning who they are. A verifier that passes a scope and no seen set still gets the
    nullifier back and can keep its own ledger."""
    v = {"bound": False, "proof_verified": None, "nullifier": None, "fresh_nullifier": None,
         "note": None}
    pi = proof_bundle.get("public_inputs") if isinstance(proof_bundle, dict) else None
    if not isinstance(pi, dict):
        v["note"] = "proof bundle has no public inputs"
        return v
    if not _same_hex(pi.get("epoch_root_hex"), expected_root_hex):
        v["note"] = "proof is not bound to the trusted epoch root"
        return v
    # Every one of the four is one the binary requires; a bundle missing one never verifies.
    inputs = {k: _zk_input(pi.get(k)) for k in ("epoch_id", "context_id", "nonce", "scope")}
    if None in inputs.values():
        v["note"] = "proof public inputs are malformed"
        return v
    if inputs["epoch_id"] != _zk_input(expected_epoch_id):
        v["note"] = "proof epoch number does not match the checkpoint"
        return v
    if inputs["context_id"] != _zk_input(expected_context_id):
        v["note"] = "proof context does not match the presented context"
        return v
    if expected_nonce is not None and inputs["nonce"] != _zk_input(expected_nonce):
        v["note"] = "proof nonce does not match the verifier challenge"
        return v
    if expected_scope is not None and inputs["scope"] != _zk_input(expected_scope):
        v["note"] = "proof scope is not this verifier's; a proof made elsewhere is not valid here"
        return v
    # The nullifier as the binary reads it too: 64 hex digits, always present. A bundle without one,
    # or with a number there, was reported bound and abstained with no binary (2026-10-01).
    raw = pi.get("nullifier_hex")
    if raw is None:
        v["note"] = ("the proof carries no nullifier, so one person cannot be held to one proof; a "
                     "pre-P9.3 proof is not one the polaris-zk binary reads")
        return v
    if not (isinstance(raw, str) and len(raw) == 64 and all(c in _HEX_DIGITS for c in raw)):
        v["note"] = "proof public inputs are malformed"
        return v
    v["bound"] = True
    nullifier = raw.lower()
    v["nullifier"] = nullifier
    if seen_nullifiers is not None:
        v["fresh_nullifier"] = nullifier not in {str(x).lower() for x in seen_nullifiers}
        if not v["fresh_nullifier"]:
            v["note"] = "this nullifier has already been accepted in this scope and epoch"
            return v
    v["proof_verified"] = _zk_verify_proof(proof_bundle, zk_binary=zk_binary)
    if v["proof_verified"] is None:
        v["note"] = ("public inputs bind to the trusted epoch, but the ZK proof cannot be checked "
                     "here (no polaris-zk binary)")
    elif not v["proof_verified"]:
        v["note"] = "the ZK proof failed cryptographic verification"
    return v


def verify_cross_authority_zk(proof_bundle, epoch_checkpoint, context_id, trusted_manifests,
                              now=None, max_window_seconds=None, trusted_anchors=None,
                              expected_nonce=None, zk_binary=None, expected_scope=None,
                              seen_nullifiers=None, min_anonymity_set=DEFAULT_MIN_ANONYMITY_SET,
                              require_signed_attestation=False, signature_only=False, *, trust_list=None):
    """Decide a HOLDER's zero-knowledge inclusion proof against a FOREIGN authority's epoch,
    OFFLINE (P3.2d). Accept iff: (1) the foreign epoch checkpoint is authentic and fresh, and
    signed by an authority a trusted manifest attests IN the presented context -- so the epoch
    ROOT it commits to is trusted, non-transitively; (2) the proof's public inputs bind to that
    trusted root, epoch number, and context (and a nonce, if a challenge was issued); and (3)
    the Plonky2 proof verifies via the local polaris-zk binary. Steps 1-2 pure Python; step 3
    shells to the binary (no network -- still offline). If the binary is absent the decision is
    ABSTAIN, never a false accept. The verdict carries no credential: the proof is
    zero-knowledge and nothing about which credential it is leaks.

    P9.3: with `expected_scope` and `seen_nullifiers`, the same decision also enforces one
    person, one proof, per scope and epoch. The verdict returns the nullifier so the caller can
    add it to its ledger. The nullifier still identifies nobody: it is a hash under this
    verifier's own scope, and the same person at another verifier presents a value the two
    cannot correlate.

    2026-09-25: an epoch smaller than `min_anonymity_set` (20 unless the caller says otherwise,
    the same default the issuing authority's database applies) is refused as "privacy
    unavailable", as the online verifier refuses it. The size is the checkpoint's signed
    `committed_count`; a checkpoint without one is refused too, since an epoch of unknown size
    hides an unknown number of people. Before this an epoch of one member was accepted here
    while the authority's own verifier refused it.

    With no `trusted_anchors` no authority is trusted and the decision is reject, as on the
    credential path, unless the caller asks for the proof and its binding alone
    (`signature_only=True`), in which case any authentic, fresh manifest named here may attest.

    A `trust_list` is read as verify_cross_authority reads it, before any proof is: the issuer's key
    is the one that signed the checkpoint, the voucher's the one that signed the manifest and, for a
    signed edge, the one that signed the edge. With `signature_only` and no anchors, the list's
    publisher is not judged either."""
    cv = verify_epoch_checkpoint(epoch_checkpoint, now=now, max_window_seconds=max_window_seconds)
    base = {"decision": "reject",
            "checkpoint_authentic": bool(cv["checkpoint_authentic"] and cv["fresh"]),
            "issuer_trusted": None, "bound": None, "proof_verified": None, "nullifier": None,
            "fresh_nullifier": None, "via": None, "attestation_signed": None,
            "key_status": None, "voucher_key_status": None, "reasons": []}
    if not (cv["checkpoint_authentic"] and cv["fresh"]):
        return {**base, "reasons": ["the foreign epoch checkpoint is not authentic or not fresh"]}
    misplaced = _not_a_yes_or_no(require_signed_attestation=require_signed_attestation,
                                 signature_only=signature_only)
    if misplaced is not None:
        return {**base, "reasons": [misplaced]}
    if trusted_anchors is None and not signature_only:
        # Before this change the trust check below was skipped with no anchor given, so any authentic,
        # fresh manifest named here attested the checkpoint's issuer.
        return {**base, "reasons": [_NO_TRUST_ANCHORS]}
    cp_key = _hex_text((epoch_checkpoint or {}).get("public_key_hex")) if isinstance(epoch_checkpoint, dict) else None
    if not isinstance(trusted_manifests, (list, tuple)):
        trusted_manifests = []
    listed = _ListedKeys(trust_list, now, max_window_seconds, trusted_anchors)
    base["key_status"] = listed.status(cp_key)
    via = attestation_signed = voucher_status = refused_voucher = None
    for manifest in trusted_manifests:
        mv = verify_manifest(manifest, now=now, max_window_seconds=max_window_seconds,
                             trusted_anchors=trusted_anchors)
        if not (mv["manifest_authentic"] and mv["fresh"]):
            continue
        if trusted_anchors is not None and not mv["issuer_trusted"]:
            continue
        for att in mv["attestations"]:
            if not isinstance(att, dict):
                continue
            if (cp_key is not None and _hex_text(att.get("attested_public_key_hex")) == cp_key
                    and _same_id(att.get("context_id"), context_id)
                    and _attestation_window_open(att, now)):
                admitted, signed = _edge_signature_admits(att, manifest, mv, cp_key, now,
                                                          require_signed_attestation)
                if admitted:
                    voucher_status = listed.voucher(manifest, att, signed)
                    if voucher_status in _REFUSED_KEY_STATUS:
                        refused_voucher = refused_voucher or voucher_status
                        continue    # a refused key vouches for nobody; another edge or manifest may
                    via, attestation_signed = mv["authority"], signed
                    break
        if via:
            break
    base["issuer_trusted"] = bool(via)
    base["attestation_signed"] = attestation_signed
    if not via and refused_voucher is None:
        return {**base, "reasons": ["no trusted authority attests to the checkpoint's issuer in this context"]}
    base["voucher_key_status"] = voucher_status if via else refused_voucher
    refusal = listed.refusal(base["key_status"], base["voucher_key_status"])
    if refusal is not None:
        return {**base, "via": via, "issuer_trusted": False, "reasons": [refusal]}
    epoch = (epoch_checkpoint.get("epoch") if isinstance(epoch_checkpoint, dict) else None) or {}
    size = epoch.get("committed_count") if isinstance(epoch, dict) else None
    if isinstance(size, bool) or not isinstance(size, int) or size < max(1, int(min_anonymity_set)):
        return {**base, "via": via, "reasons": [
            "privacy unavailable: the foreign epoch's anonymity set is %s, below the minimum of %d; "
            "the proof would identify its holder among too few, so it is not accepted"
            % (size if isinstance(size, int) and not isinstance(size, bool) else "not stated",
               max(1, int(min_anonymity_set)))]}
    zk = verify_zk_against_root(proof_bundle, epoch.get("root_hex"), epoch.get("number"),
                                context_id, expected_nonce=expected_nonce, zk_binary=zk_binary,
                                expected_scope=expected_scope, seen_nullifiers=seen_nullifiers)
    result = {**base, "via": via, "bound": zk["bound"], "proof_verified": zk["proof_verified"],
              "nullifier": zk["nullifier"], "fresh_nullifier": zk["fresh_nullifier"]}
    if not zk["bound"]:
        return {**result, "decision": "reject",
                "reasons": ["the ZK proof is not bound to the trusted epoch (%s)" % zk["note"]]}
    if zk["fresh_nullifier"] is False:
        return {**result, "decision": "reject", "reasons": [zk["note"]]}
    if zk["proof_verified"] is None:
        return {**result, "decision": "abstain",
                "reasons": ["trust established and the proof binds to the trusted epoch, but the ZK "
                            "proof cannot be checked here (no polaris-zk binary); fetch it or verify online"]}
    if not zk["proof_verified"]:
        return {**result, "decision": "reject", "reasons": ["the ZK proof failed cryptographic verification"]}
    return {**result, "decision": "accept", "reasons": []}


# ---------------------------------------------------------------------------
# P8.2: the exchange receipt -- evidence of an authorized exchange, without the payload.
#
# The gateway's core primitive, and the anti-surveillance inversion of evidentiary message
# logging. When one institution serves an authenticated, authorized request from another, the
# responder signs a RECEIPT that commits to the SHA3-256 of the request and of the response --
# never the bodies -- alongside who requested, who responded, in what context, and which
# authority's attestation authorized the requester. A third party can later prove, from the
# receipt alone, that the RESPONDER attests an authorized exchange occurred (the requester-signed
# envelope beside it proves the requester's side), WITHOUT ever seeing the personal
# data that passed. A party that holds the bodies can additionally confirm the commitment binds
# to them (request_hash == SHA3-256(request)); a party that does not still gets the proof of
# occurrence and authorization. Evidence without retention.
# ---------------------------------------------------------------------------
_EXCHANGE_RECEIPT_FORMAT = "polaris-exchange-receipt/1"


def _exchange_receipt_canonical(receipt):
    """Canonical bytes the responder signs. MUST match app.py's _exchange_receipt_statement."""
    statement = {k: receipt.get(k) for k in
                 ("format", "requester", "responder", "context_id", "request_hash",
                  "response_hash", "authorized_via", "occurred_at", "algorithm")}
    return _canonical_json(statement)


_EXCHANGE_MINT_FORMAT = "polaris-exchange-mint/1"


def _exchange_mint_canonical(m):
    """The bytes a RESPONDER's service signs to mint a receipt with no operator session
    (P8.2b). A client builds exactly these bytes; the instance rebuilds them and verifies
    the signature under the responder agency's registered key. MUST match
    polaris_web/app.py's _exchange_mint_statement (pinned by the canonical oracle)."""
    if not isinstance(m, dict):
        m = {}
    statement = {k: m.get(k) for k in
                 ("format", "requester_public_key_hex", "context_id", "request_hash",
                  "response_hash", "responder_agency_id", "occurred_at")}
    return _canonical_json(statement)


_TIMESTAMP_FORMAT = "polaris-timestamp/1"


def _timestamp_canonical(t):
    """The bytes a timestamp authority signs (P8.7a). MUST match polaris_web/app.py's
    _timestamp_statement (pinned by the canonical oracle)."""
    if not isinstance(t, dict):
        t = {}
    statement = {k: t.get(k) for k in
                 ("format", "authority", "digest_hex", "digest_algorithm", "nonce",
                  "issued_at", "algorithm")}
    return _canonical_json(statement)


def verify_timestamp(ts, now=None, anchor_keys=None):
    """Verify a polaris-timestamp/1 OFFLINE (P8.7a): the authority's ML-DSA-65 signature over
    SHA3-256(canonical) binding a digest to an instant. A timestamp records a past event and
    carries no freshness window; `now` is accepted for interface symmetry and unused. With
    anchor_keys it also reports whether the signing key is a trusted authority. No network."""
    if not isinstance(ts, dict):
        ts = {}
    v = {"timestamp_authentic": False, "issuer_trusted": None, "digest_hex": ts.get("digest_hex"),
         "digest_algorithm": ts.get("digest_algorithm"), "nonce": ts.get("nonce"),
         "issued_at": ts.get("issued_at"), "witnesses": [], "note": None}
    alg, pk_hex, sig_hex = ts.get("algorithm"), ts.get("public_key_hex"), ts.get("signature_hex")
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder timestamp -- not authenticatable offline"
        return v
    if ts.get("format") != _TIMESTAMP_FORMAT:
        v["note"] = "not a %s" % _TIMESTAMP_FORMAT
        return v
    try:
        sig, pk = _unhex(str(sig_hex)), _unhex(str(pk_hex))
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    digest = _canonical_digest(_timestamp_canonical, ts)
    if digest is None:
        v["note"] = _NOT_JSON
        return v
    if not _accepted_alg(alg):
        v["note"] = "unknown or unaccepted signature algorithm: %r" % alg
        return v
    size_problem = _size_problem(alg, pk, sig)   # before either witness runs: see _size_problem
    if size_problem is not None:
        v["note"] = size_problem
        return v
    primary = _verify_liboqs(digest, sig, pk, alg)
    witness = _verify_cryptography(digest, sig, pk, alg)
    ran = []
    if primary is not None:
        ran.append("liboqs=%s" % ("valid" if primary else "INVALID"))
    if witness is not None:
        ran.append("cryptography=%s" % ("valid" if witness else "INVALID"))
    v["witnesses"] = ran
    if primary is None and witness is None:
        v["note"] = "no ML-DSA-65 verifier available"
        return v
    if primary is not None and witness is not None and primary != witness:
        v["note"] = "the two witnesses DISAGREE -- treat as invalid"
        return v
    ok = primary if primary is not None else witness
    if not ok:
        v["note"] = "timestamp signature is invalid"
        return v
    try:
        _parse_iso(ts.get("issued_at"))
    except Exception:
        v["note"] = "issued_at is not a valid instant"
        return v
    # WIRE-SPEC 3.9: `digest_algorithm` MUST be SHA3-256 and `digest_hex` its lowercase hex; a
    # SHA-1 digest, an uppercase one and one that was not a digest were authentic until 2026-09-30.
    dh = ts.get("digest_hex")
    if not (ts.get("digest_algorithm") == "SHA3-256" and isinstance(dh, str) and len(dh) == 64
            and all(c in "0123456789abcdef" for c in dh)):
        v["note"] = "a timestamp binds a lowercase SHA3-256 digest (digest_algorithm SHA3-256)"
        return v
    v["timestamp_authentic"] = True
    if anchor_keys is not None:
        try:
            v["issuer_trusted"] = _hex_in(pk_hex, {_hex_text(k) for k in anchor_keys})
        except TypeError:
            v["issuer_trusted"] = False
    return v


def timestamp_binds(ts, data):
    """True iff SHA3-256(data) equals the timestamp's digest, i.e. the timestamp binds THIS
    data (an exchange receipt's canonical bytes, a document, anything); False if not; None
    if the input is not a timestamp or names another digest algorithm. Offline, no key."""
    if not isinstance(ts, dict) or not isinstance(data, (bytes, bytearray)):
        return None
    if str(ts.get("digest_algorithm") or "SHA3-256").upper() != "SHA3-256":
        return None
    return hashlib.sha3_256(bytes(data)).hexdigest() == _hex_text(ts.get("digest_hex"))


_RECEIPT_LOG_ID = "polaris-exchange-receipt-log"
_TIMESTAMP_LOG_ID = "polaris-timestamp-log"   # P8.5b (v9.341)


def receipt_hash(receipt):
    """A receipt's entry in the receipt transparency log: the SHA3-256 hex of its canonical
    statement (the same bytes its signature covers)."""
    return hashlib.sha3_256(_exchange_receipt_canonical(receipt)).hexdigest()


def timestamp_hash(ts):
    """A timestamp's entry in the timestamp transparency log (P8.5b): the SHA3-256 hex of its
    canonical statement (the same bytes its signature covers)."""
    return hashlib.sha3_256(_timestamp_canonical(ts if isinstance(ts, dict) else {})).hexdigest()


def verify_timestamp_anchor(ts, log_key=None, trusted_witnesses=None, threshold=1):
    """Verify OFFLINE (P8.5b) that a timestamp is ANCHORED: its unsigned `anchor` carries an
    RFC-6962 inclusion proof and a Signed Tree Head of the timestamp log, the proof is for this
    timestamp's hash, the head is an authentic head of that log signed by `log_key` (the log
    key the caller names; with none, nothing is anchored), and the proof reconstructs the head.
    With trusted_witnesses the head must also be cosigned by `threshold` distinct trusted
    witnesses (`anchor.cosignatures`): a stolen key that signs the log's heads too can sign one
    over a fabricated log, and a witness cosigns only a head that extends the last one it
    accepted. For a caller that names witnesses a stolen key alone cannot anchor a timestamp: its
    hash has to be in the authority's own log. Total on hostile input."""
    v = {"anchored": False, "sth_authentic": False, "log_matches": None, "witnessed": None,
         "cosigner_count": 0, "timestamp_hash": None, "index": None, "tree_size": None, "note": None}
    if not isinstance(ts, dict):
        v["note"] = "timestamp must be an object"
        return v
    anchor = ts.get("anchor")
    if not isinstance(anchor, dict):
        v["note"] = "the timestamp carries no anchor (unanchored: the authority kept no record of it)"
        return v
    proof, sth = anchor.get("proof"), anchor.get("sth")
    if not isinstance(proof, dict) or not isinstance(sth, dict):
        v["note"] = "anchor.proof and anchor.sth must be objects"
        return v
    h = _canonical_or_none(timestamp_hash, ts)
    if h is None:
        v["note"] = _NOT_JSON
        return v
    v["timestamp_hash"] = h
    if _hex_text(proof.get("entry_hex")) != h:
        v["note"] = "the proof is not for this timestamp"
        return v
    sv = verify_sth(sth, issuer_key=log_key)
    v["sth_authentic"] = bool(sv.get("sth_authentic"))
    if log_key is not None:
        v["log_matches"] = sv.get("issuer_matches")
    if sth.get("log_id") != _TIMESTAMP_LOG_ID or proof.get("log_id") not in (None, _TIMESTAMP_LOG_ID):
        v["note"] = "the head is not a %s head" % _TIMESTAMP_LOG_ID
        return v
    try:
        idx, size = _wire_int(proof.get("index")), _wire_int(proof.get("tree_size"))
        root = _unhex(str(sth.get("root_hash_hex")))
        path = _wire_path(proof.get("proof_hex"))
    except (TypeError, ValueError, OverflowError):
        # OverflowError: `"index": Infinity` survives `json.loads` and `int(float('inf'))`
        # raises it. See the note on the public-inputs handler above.
        v["note"] = "malformed proof"
        return v
    v["index"], v["tree_size"] = idx, size
    if size != sth.get("tree_size") or \
            not _same_hex(proof.get("root_hash_hex"), sth.get("root_hash_hex")):
        v["note"] = "the proof and the head describe different trees"
        return v
    if not v["sth_authentic"]:
        v["note"] = sv.get("note") or "the head is not authentic"
        return v
    if log_key is None:
        v["note"] = "no log key was named: the head must be signed by a log key the caller names"
        return v
    if not v["log_matches"]:
        v["note"] = "the head is not signed by the expected log key"
        return v
    try:
        ok = verify_inclusion(idx, size, _lh(h), root, path)
    except Exception:  # noqa: BLE001 -- a hostile proof shape is a refusal, never a crash
        ok = False
    v["anchored"] = bool(ok)
    if not ok:
        v["note"] = "the inclusion proof does not reconstruct the head"
        return v
    if trusted_witnesses is not None:
        wv = verify_witnessed_checkpoint(sth, anchor.get("cosignatures") or [], trusted_witnesses,
                                         threshold=threshold, issuer_key=log_key)
        v["witnessed"], v["cosigner_count"] = bool(wv.get("witnessed")), int(wv.get("cosigner_count") or 0)
        if not v["witnessed"]:
            v["note"] = wv.get("note")
    return v


def verify_receipt_inclusion(receipt, proof, sth, log_key=None):
    """Verify OFFLINE (P8.2c) that a receipt is in an append-only receipt log: the receipt's
    hash is the proof's entry; the RFC-6962 inclusion proof reconstructs the head; the head
    is an authentic Signed Tree Head of the RECEIPT log signed by `log_key` (the log key the
    caller names; with none, nothing is included); and proof and head describe the same
    tree. No network."""
    v = {"included": False, "sth_authentic": False, "log_matches": None, "receipt_hash": None,
         "index": None, "tree_size": None, "note": None}
    if not isinstance(receipt, dict) or not isinstance(proof, dict) or not isinstance(sth, dict):
        v["note"] = "receipt, proof and sth must be objects"
        return v
    h = receipt_hash(receipt)
    v["receipt_hash"] = h
    if _hex_text(proof.get("entry_hex")) != h:
        v["note"] = "the proof is not for this receipt"
        return v
    sv = verify_sth(sth, issuer_key=log_key)
    v["sth_authentic"] = bool(sv.get("sth_authentic"))
    if log_key is not None:
        v["log_matches"] = sv.get("issuer_matches")
    if sth.get("log_id") != _RECEIPT_LOG_ID:
        v["note"] = "the head is not a %s head" % _RECEIPT_LOG_ID
        return v
    try:
        idx, size = _wire_int(proof.get("index")), _wire_int(proof.get("tree_size"))
        root = _unhex(str(sth.get("root_hash_hex")))
        path = _wire_path(proof.get("proof_hex"))
    except (TypeError, ValueError, OverflowError):
        # OverflowError: `"index": Infinity` survives `json.loads` and `int(float('inf'))`
        # raises it. See the note on the public-inputs handler above.
        v["note"] = "malformed proof"
        return v
    v["index"], v["tree_size"] = idx, size
    if size != sth.get("tree_size") or \
            not _same_hex(proof.get("root_hash_hex"), sth.get("root_hash_hex")):
        v["note"] = "the proof and the head describe different trees"
        return v
    if not v["sth_authentic"]:
        v["note"] = sv.get("note") or "the head is not authentic"
        return v
    if log_key is None:
        v["note"] = "no log key was named: the head must be signed by a log key the caller names"
        return v
    if not v["log_matches"]:
        v["note"] = "the head is not signed by the expected log key"
        return v
    ok = verify_inclusion(idx, size, _lh(h), root, path)
    v["included"] = bool(ok)
    if not ok:
        v["note"] = "the inclusion proof does not reconstruct the head"
    return v


_REGISTRY_FORMAT = "polaris-registry/1"


def _registry_canonical(r):
    """The bytes a publishing authority signs for its registry (P8.3). MUST match
    polaris_web/app.py's _registry_statement (pinned by the canonical oracle)."""
    if not isinstance(r, dict):
        r = {}
    statement = {k: r.get(k) for k in
                 ("format", "publisher", "instance", "authorities", "contexts", "trust",
                  "relying_parties", "issued_at", "expires_at", "algorithm")}
    return _canonical_json(statement)


#: The largest integer both languages hold exactly. JavaScript reads a larger one as the nearest
#: double, so 2**64 and 2**64 + 1 are one number in the TypeScript SDK and two here.
_MAX_SAFE_INTEGER = 2 ** 53 - 1


def _safe_int(x):
    """An integer, not a boolean, that JavaScript holds exactly."""
    return isinstance(x, int) and not isinstance(x, bool) and abs(x) <= _MAX_SAFE_INTEGER


def _hex_text(x):
    """A hex field (a key or a digest) as both languages compare it: a non-empty string, in lower
    case; anything else None. JavaScript's String() reads a one-element list as its element where
    Python's str() writes the brackets, so a signed `public_key_hex: [K]` matched K in the
    TypeScript SDK alone; and `str(x or "")` read null, 0 and false as one empty key (2026-10-01)."""
    return x.lower() if isinstance(x, str) and x else None


def _same_hex(a, b):
    """Both are hex text and the same in any case; a value with none matches nothing."""
    t = _hex_text(a)
    return t is not None and t == _hex_text(b)


def _hex_in(x, texts):
    """`x` is hex text and one of `texts`; a value with none is in no list, even one holding None."""
    t = _hex_text(x)
    return t is not None and t in texts


def _same_id(a, b):
    """Two agency or context ids name the same one only when both are strings, or both integers
    JavaScript holds exactly, and equal: what the TypeScript SDK's `===` gives on values both
    languages read alike. `==` let a missing id match a null one (None == None) and True match 1,
    where `===` refused both (2026-10-01)."""
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    return _safe_int(a) and _safe_int(b) and a == b


def _registry_publisher_key(reg):
    """The registered key the registry itself lists for its publisher, or None."""
    pub = reg.get("publisher") if isinstance(reg.get("publisher"), dict) else {}
    for a in (reg.get("authorities") if isinstance(reg.get("authorities"), list) else []):
        if isinstance(a, dict) and _same_id(a.get("agency_id"), pub.get("agency_id")) \
                and _status_of(a) == "active" and a.get("public_key_hex"):
            return _hex_text(a["public_key_hex"])
    return None


def verify_registry(reg, now=None, max_window_seconds=None, trusted_anchors=None):
    """Verify a signed registry (P8.3) OFFLINE: the publisher's ML-DSA-65 signature over
    SHA3-256(canonical); self-consistency (the signing key is the key the registry itself
    lists for its publisher, so a stranger cannot publish a registry in an authority's name);
    freshness; and, with trusted_anchors, whether the publisher is one the consumer trusts.
    No network. Discovery then reads the verified registry: registry_service,
    registry_authority, registry_trusts."""
    if not isinstance(reg, dict):
        reg = {}
    v = {"registry_authentic": False, "fresh": None, "issuer_trusted": None,
         "publisher": reg.get("publisher"),
         "services": reg.get("instance", {}).get("services") if isinstance(reg.get("instance"), dict) else None,
         "witnesses": [], "note": None}
    alg, pk_hex, sig_hex = reg.get("algorithm"), reg.get("public_key_hex"), reg.get("signature_hex")
    if reg.get("format") != _REGISTRY_FORMAT:
        v["note"] = "not a %s" % _REGISTRY_FORMAT
        return v
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder registry -- not authenticatable offline"
        return v
    try:
        sig, pk = _unhex(str(sig_hex)), _unhex(str(pk_hex))
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    listed = _registry_publisher_key(reg)
    if listed is None or listed != _hex_text(pk_hex):
        v["note"] = "the registry is not signed by the key it lists for its own publisher"
        return v
    digest = _canonical_digest(_registry_canonical, reg)
    if digest is None:
        v["note"] = _NOT_JSON
        return v
    if not _accepted_alg(alg):
        v["note"] = "unknown or unaccepted signature algorithm: %r" % alg
        return v
    size_problem = _size_problem(alg, pk, sig)   # before either witness runs: see _size_problem
    if size_problem is not None:
        v["note"] = size_problem
        return v
    primary = _verify_liboqs(digest, sig, pk, alg)
    witness = _verify_cryptography(digest, sig, pk, alg)
    ran = []
    if primary is not None:
        ran.append("liboqs=%s" % ("valid" if primary else "INVALID"))
    if witness is not None:
        ran.append("cryptography=%s" % ("valid" if witness else "INVALID"))
    v["witnesses"] = ran
    if primary is None and witness is None:
        v["note"] = "no ML-DSA-65 verifier available"
        return v
    if primary is not None and witness is not None and primary != witness:
        v["note"] = "the two witnesses DISAGREE -- treat as invalid"
        return v
    ok = primary if primary is not None else witness
    v["registry_authentic"] = bool(ok)
    if not ok:
        v["note"] = "registry signature is invalid"
        return v
    try:
        now = _instant(now)
        ia, ea = _parse_iso(reg["issued_at"]), _parse_iso(reg["expires_at"])
        fresh = ia <= now < ea
        if max_window_seconds is not None and not _window_within(ia, ea, max_window_seconds):
            fresh = False
        v["fresh"] = fresh
    except Exception:
        v["fresh"] = False
        v["note"] = "issued_at/expires_at or the caller's `now` are not valid instants"
    if trusted_anchors is not None:
        try:
            v["issuer_trusted"] = _hex_in(pk_hex, {_hex_text(k) for k in trusted_anchors})
        except TypeError:
            v["issuer_trusted"] = False
    return v


def registry_service(reg, kind):
    """The service entry of the given kind from a (verified) registry, or None."""
    inst = reg.get("instance") if isinstance(reg, dict) and isinstance(reg.get("instance"), dict) else {}
    for s in (inst.get("services") if isinstance(inst.get("services"), list) else []):
        if isinstance(s, dict) and s.get("kind") == kind:
            return s
    return None


def registry_speaks(reg, format_string):
    """P8.8b negotiation, consumer side: whether a registry advertises `format_string` as
    `name/MAJOR`. A consumer MUST NOT send an instance a format it does not advertise, MUST
    reject an artifact at a major it does not implement, and never needs a minor: minors only
    add what a verifier may ignore (wire spec section 6). Total over hostile input."""
    name, _, major = str(format_string or "").partition("/")
    inst = reg.get("instance") if isinstance(reg, dict) else None
    proto = inst.get("protocol") if isinstance(inst, dict) else None
    formats = proto.get("formats") if isinstance(proto, dict) else None
    return bool(name) and isinstance(formats, dict) and str(formats.get(name)) == major


def registry_key_status(reg, public_key_hex):
    """The status the registry lists for `public_key_hex` ('active', 'retired', 'compromised'),
    wherever the key appears (an authority's `keys` register, else its configured key), or
    None when the registry does not list the key at all."""
    # _hex_text, not the `_hexstr` this read before: it said "anything else compares to nothing"
    # and returned "" for any non-string, so two of them compared equal (2026-10-01).
    for a in (reg.get("authorities") if isinstance(reg, dict) and isinstance(reg.get("authorities"), list) else []):
        if not isinstance(a, dict):
            continue
        for k in (a.get("keys") if isinstance(a.get("keys"), list) else []):
            if isinstance(k, dict) and _same_hex(k.get("public_key_hex"), public_key_hex):
                return _status_of(k)
        if _same_hex(a.get("public_key_hex"), public_key_hex):
            return _status_of(a)
    return None


def registry_authority(reg, public_key_hex):
    """The authority entry whose active key is `public_key_hex` (its configured key, or any
    key its `keys` register lists as active), or None."""
    want = _hex_text(public_key_hex)
    if want is None:
        return None
    for a in (reg.get("authorities") if isinstance(reg, dict) and isinstance(reg.get("authorities"), list) else []):
        if isinstance(a, dict) and _hex_text(a.get("public_key_hex")) == want \
                and _status_of(a) == "active":
            return a
        for k in (a.get("keys") if isinstance(a, dict) and isinstance(a.get("keys"), list) else []):
            if isinstance(k, dict) and _same_hex(k.get("public_key_hex"), public_key_hex) \
                    and _status_of(k) == "active":
                return a
    return None


def registry_trusts(reg, attested_public_key_hex, context_id):
    """The attesting agency ids that, per the registry's trust graph, attest the given key IN
    the given context (non-transitive, in-context, like every Polaris trust decision)."""
    want = _hex_text(attested_public_key_hex)
    out = []
    if want is None:
        return out
    for t in (reg.get("trust") if isinstance(reg, dict) and isinstance(reg.get("trust"), list) else []):
        if isinstance(t, dict) and _hex_text(t.get("attested_public_key_hex")) == want \
                and _same_id(t.get("context_id"), context_id):
            out.append(t.get("attesting_agency_id"))
    return sorted(x for x in out if x is not None)


_EXCHANGE_REQUEST_FORMAT = "polaris-exchange-request/1"


def _exchange_request_canonical(e):
    """The bytes a REQUESTER signs for an exchange envelope (P8.2d): the SHA3-256 of its
    request body (canonical JSON), the target, the context, a nonce and the time. A client
    builds exactly these bytes; the gateway rebuilds them and verifies under the requester's
    registered key. MUST match polaris_web/app.py's _exchange_request_statement."""
    if not isinstance(e, dict):
        e = {}
    statement = {k: e.get(k) for k in
                 ("format", "requester", "target", "context_id", "request_hash", "nonce",
                  "issued_at", "algorithm")}
    return _canonical_json(statement)


def canonical_body_hash(obj):
    """SHA3-256 hex of a JSON body in canonical form (sorted keys, compact) -- what an exchange
    envelope's request_hash and a receipt's response_hash bind."""
    return hashlib.sha3_256(_canonical_json(obj)).hexdigest()


def verify_exchange_request(envelope, requester_key=None, trusted_manifests=None, body=None, now=None):
    """Verify a requester's signed exchange envelope OFFLINE (P8.2d): the ML-DSA-65 signature
    over SHA3-256(canonical) under the key the envelope names (with requester_key: that it is
    the expected requester); with trusted_manifests, that the requester is attested in the
    envelope's context by an authority the verifier trusts (the section 4 rule), decided at
    `now` (manifest freshness and each attestation's window; None is the wall clock, as for
    verify_exchange_receipt), under the edge's signature rule (WIRE-SPEC 3.14), with
    `attestation_signed` saying whether the edge was signed; with body, that request_hash binds
    it. A third party holding the envelope and the matching receipt (exchange_evidence) proves
    both sides of an exchange with no access to either body."""
    if not isinstance(envelope, dict):
        envelope = {}
    req = envelope.get("requester") if isinstance(envelope.get("requester"), dict) else {}
    claimed = _hex_text(req.get("public_key_hex"))
    pk_hex = _hex_text(envelope.get("public_key_hex"))
    v = {"request_authentic": False, "requester_matches": None, "requester_authorized": None,
         "attestation_signed": None,
         "body_bound": None, "requester": envelope.get("requester"), "target": envelope.get("target"),
         "context_id": envelope.get("context_id"), "request_hash": envelope.get("request_hash"),
         "nonce": envelope.get("nonce"), "issued_at": envelope.get("issued_at"), "witnesses": [], "note": None}
    if envelope.get("format") != _EXCHANGE_REQUEST_FORMAT:
        v["note"] = "not a %s" % _EXCHANGE_REQUEST_FORMAT
        return v
    alg = envelope.get("algorithm")
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder envelope -- not authenticatable offline"
        return v
    # The signature envelope's key is the verification key (as for every artifact); it MUST be
    # the key the signed statement claims for the requester, or the envelope lies about itself.
    if pk_hex != claimed:
        v["note"] = "the envelope's public_key_hex does not match the signed requester key"
        return v
    try:
        sig, pk = _unhex(str(envelope.get("signature_hex"))), _unhex(pk_hex)
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    digest = _canonical_digest(_exchange_request_canonical, envelope)
    if digest is None:
        v["note"] = _NOT_JSON
        return v
    if not _accepted_alg(alg):
        v["note"] = "unknown or unaccepted signature algorithm: %r" % alg
        return v
    size_problem = _size_problem(alg, pk, sig)   # before either witness runs: see _size_problem
    if size_problem is not None:
        v["note"] = size_problem
        return v
    primary = _verify_liboqs(digest, sig, pk, alg)
    witness = _verify_cryptography(digest, sig, pk, alg)
    ran = []
    if primary is not None:
        ran.append("liboqs=%s" % ("valid" if primary else "INVALID"))
    if witness is not None:
        ran.append("cryptography=%s" % ("valid" if witness else "INVALID"))
    v["witnesses"] = ran
    if primary is None and witness is None:
        v["note"] = "no ML-DSA-65 verifier available"
        return v
    if primary is not None and witness is not None and primary != witness:
        v["note"] = "the two witnesses DISAGREE -- treat as invalid"
        return v
    ok = primary if primary is not None else witness
    v["request_authentic"] = bool(ok)
    if not ok:
        v["note"] = "envelope signature is invalid"
        return v
    if requester_key is not None:
        v["requester_matches"] = (pk_hex is not None and pk_hex == _hex_text(requester_key))
    if trusted_manifests is not None:
        ctx = envelope.get("context_id")
        authorized = False
        for m in (trusted_manifests if isinstance(trusted_manifests, (list, tuple)) else []):
            mv = verify_manifest(m, now=now)
            if not (mv.get("manifest_authentic") and mv.get("fresh")):
                continue
            for att in mv.get("attestations") or []:
                if isinstance(att, dict) and pk_hex is not None and _hex_text(att.get("attested_public_key_hex")) == pk_hex \
                        and _same_id(att.get("context_id"), ctx) \
                        and _attestation_window_open(att, now):
                    # WIRE-SPEC 3.14, as for a credential. Until 2026-10-15 a badly signed edge,
                    # or one signed by a key the manifest does not anchor, authorized here.
                    admitted, signed = _edge_signature_admits(att, m, mv, pk_hex, now, False)
                    if admitted:
                        authorized, v["attestation_signed"] = True, signed
                        break
            if authorized:
                break
        v["requester_authorized"] = authorized
    if body is not None:
        h = _canonical_or_none(canonical_body_hash, body)
        v["body_bound"] = h is not None and h == _hex_text(envelope.get("request_hash"))
    return v


def _alg_for_key_length(pk_hex):
    """The accepted parameter set a public key's length identifies, for an artifact whose
    `algorithm` is not a signed field (the mint statement); None when no accepted set fits."""
    try:
        n = len(_unhex(pk_hex or ""))
    except (ValueError, TypeError):
        return None
    for name, (_cls, pk_len, _sig_len) in _ACCEPTED.items():
        if n == pk_len:
            return name
    return None


def verify_exchange_mint(mint, responder_key=None):
    """Verify a responder-signed MINT statement OFFLINE (P8.2b): the responder service's
    ML-DSA signature over SHA3-256(canonical) with two witnesses, and (with responder_key)
    that the expected responder agency's registered key signed it. `algorithm` is not a
    signed field of this artifact; the declared value is used when present, else the
    parameter set the key's length identifies. An audit holding the statement a service sent
    to mint a receipt can confirm who asked for it. Total over hostile input."""
    if not isinstance(mint, dict):
        mint = {}
    v = {"mint_authentic": False, "responder_matches": None,
         "responder_agency_id": mint.get("responder_agency_id"), "context_id": mint.get("context_id"),
         "requester_public_key_hex": mint.get("requester_public_key_hex"), "occurred_at": mint.get("occurred_at"),
         "witnesses": [], "note": None}
    if mint.get("format") != _EXCHANGE_MINT_FORMAT:
        v["note"] = "not a %s" % _EXCHANGE_MINT_FORMAT
        return v
    pk_hex, sig_hex = mint.get("public_key_hex"), mint.get("signature_hex")
    alg = mint.get("algorithm") if mint.get("algorithm") is not None else _alg_for_key_length(pk_hex)
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder mint -- not authenticatable offline"
        return v
    if not _accepted_alg(alg):
        v["note"] = "unknown or unaccepted signature algorithm: %r" % alg
        return v
    try:
        sig, pk = _unhex(sig_hex), _unhex(pk_hex)
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    digest = _canonical_digest(_exchange_mint_canonical, mint)
    ok, ran, note = _two_witness_verify(digest, sig, pk, alg)
    v["witnesses"] = ran
    if ok is not True:
        v["note"] = note or "signature INVALID"
        return v
    v["mint_authentic"] = True
    if responder_key is not None:
        v["responder_matches"] = _same_hex(pk_hex, responder_key)
    return v


def exchange_evidence(envelope, receipt):
    """The evidentiary chain of one exchange (P8.2d): the requester-signed envelope and the
    responder-signed receipt agree on the requester key, the context, the request hash and the
    instant. Neither carries a body. True/False; None on malformed input."""
    if not isinstance(envelope, dict) or not isinstance(receipt, dict):
        return None
    req_e = envelope.get("requester") if isinstance(envelope.get("requester"), dict) else {}
    req_r = receipt.get("requester") if isinstance(receipt.get("requester"), dict) else {}
    return (_same_hex(req_e.get("public_key_hex"), req_r.get("public_key_hex"))
            and _same_id(envelope.get("context_id"), receipt.get("context_id"))
            and _same_hex(envelope.get("request_hash"), receipt.get("request_hash"))
            and envelope.get("issued_at") == receipt.get("occurred_at"))


_SIGNED_DOCUMENT_FORMAT = "polaris-signed-document/1"


def _signed_document_canonical(d):
    """The bytes a signer signs for a document container (P8.5). MUST match
    polaris_web/app.py's _signed_document_statement (pinned by the canonical oracle)."""
    if not isinstance(d, dict):
        d = {}
    statement = {k: d.get(k) for k in
                 ("format", "document", "signer", "on_behalf_of", "purpose", "signed_at",
                  "algorithm")}
    return _canonical_json(statement)


def document_signature_material(doc):
    """What a long-term-validation timestamp over a signed document binds: the canonical
    statement AND the signature, so the timestamp proves the SIGNATURE existed at its instant.
    MUST match polaris_web/app.py's _document_signature_material."""
    if not isinstance(doc, dict):
        return b""
    canonical = _canonical_or_none(_signed_document_canonical, doc)
    if canonical is None:
        return None   # not JSON: it binds nothing, and timestamp_binds answers None
    return canonical + b"\n" + str(doc.get("signature_hex") or "").lower().encode("utf-8")


def is_revoked_leaf(feed, leaf_hex):
    """True iff the given leaf (SHA3-256(token_value) hex -- the same value a signed document
    records as credential_hash) is listed in the feed. Membership only; verify the feed first."""
    if not isinstance(feed, dict):
        return False
    leaves = feed.get("revoked_leaves")
    if not isinstance(leaves, (list, tuple, set)):
        return False
    return str(leaf_hex or "").lower() in {str(x).lower() for x in leaves}


def attach_ltv(doc, timestamp=None, manifest=None, epoch_checkpoint=None, revocation_feed=None, timestamps=None):
    """Attach long-term-validation evidence to a signed document (outside the signed
    statement): a timestamp over document_signature_material(doc) -- from a second authority
    if you want time independent of the signer -- and the signer's manifest, epoch checkpoint
    and revocation feed at that instant. Returns a new container."""
    out = dict(doc) if isinstance(doc, dict) else {}
    ltv = dict(out.get("ltv") or {}) if isinstance(out.get("ltv"), dict) else {}
    if timestamps:   # P8.5b: further timestamps (a quorum of independent authorities) beside ltv.timestamp
        ltv["timestamps"] = list(ltv.get("timestamps") or []) + [t for t in timestamps if isinstance(t, dict)]
    for k, val in (("timestamp", timestamp), ("manifest", manifest),
                   ("epoch_checkpoint", epoch_checkpoint), ("revocation_feed", revocation_feed)):
        if val is not None:
            ltv[k] = val
    out["ltv"] = ltv
    return out


def _fewest_authorities(keys):
    """How many different authorities a set of keys shows for certain, each key given as the set of its
    owners: the fewest that could hold them all (WIRE-SPEC 3.12). An owner with a key of its own is one
    of them; a key that is left has several owners, none of them counted yet, and any could hold it."""
    certain = {owner for owners in keys if len(owners) == 1 for owner in owners}
    left = frozenset(owners for owners in keys if not owners & certain)
    if not left:
        return len(certain)
    one = min(left, key=lambda owners: (len(owners), sorted(owners)))
    return len(certain) + 1 + min(_fewest_authorities(rest) for rest in {
        frozenset(owners for owners in left if owner not in owners) for owner in one})


#: How long before the document's own signed_at a timestamp may be and still count (WIRE-SPEC 3.12): the
#: clocks of the signer and of a timestamp authority may differ by this much.
_SIGNED_AT_TOLERANCE_SECONDS = 300


def _timestamp_fault(entry, signature_note, listed, list_given, same_key, before_signing):
    """Why a timestamp shows nothing, whatever instant is asked about, or None (WIRE-SPEC 3.12).
    `same_key` says that the key which signed the document made it, and `before_signing` that its
    instant is too long before the document's own signed_at."""
    if not entry["authentic"]:
        return "timestamp_authentic: %s" % (signature_note or "the timestamp is not authentic")
    if not entry["binds"]:
        return "timestamp_binds: the timestamp is not over this statement and signature"
    if entry["trusted"] is None:
        return "no trusted timestamp-authority anchors given"
    if not entry["trusted"]:
        return "timestamp authority not trusted"
    if not entry["independent"]:
        return "timestamp_independent: " + (
            "the key that signed the document made the timestamp" if same_key else
            "the trust list gives the key that made the timestamp to the signer's own authority")
    if listed.problem is not None:
        return listed.problem
    if list_given and entry["key_status_per_trust_list"] != "active":
        return ("timestamp authority key not active at its timestamp's instant per the trust list (%s)"
                % (entry["key_status_per_trust_list"] or "not listed then"))
    if before_signing:
        return "the timestamp states an instant more than five minutes before the document's signed_at"
    return None


#: What the verdict says of a good timestamp made after the instant it judges the document at.
_LATER_TIMESTAMP = "later than the instant the document is judged at"


def verify_signed_document(doc, now=None, trusted_anchors=None, document_bytes=None, trust_list=None, timestamp_anchors=None,
                           require_anchored=False, trusted_witnesses=None, witness_threshold=1, timestamp_quorum=1,
                           timestamp_log_key=None):
    """Verify a signed document OFFLINE (P8.5): the signer's ML-DSA-65 signature over
    SHA3-256(canonical) (two witnesses); with trusted_anchors, signer trust; with
    document_bytes, that the container binds them. `signer` is the signer's own word, as `authority`
    is a timestamp's: whose key it is, the trust list or the anchors say. Then LONG-TERM VALIDATION
    from the embedded evidence, decided at one instant and not now, so it holds after the key is
    rotated or retired.

    The evidence is not signed, and neither is the order of its timestamps, so ltv.timestamp and
    ltv.timestamps are read alike. A timestamp shows that the signature existed by the instant it
    states. It counts when it is authentic and binds the statement AND signature, when its key is
    among `timestamp_anchors` (distinct from the signer anchors) and is not the signer's own, and,
    with a trust list, when that key was active at that instant for the timestamp's authority. The
    signer's own keys are the signing key and, with a trust list, each key that the list gives a name
    it gives the signing key. One that states an instant more than five minutes before the document's
    own `signed_at` does not count; a `signed_at` that is absent or states no instant is not compared.
    The document is valid long term if at the instant T of one of the counted timestamps

      * `timestamp_quorum` different authorities have stamped it, by T. Two keys are one authority's
        when the trust list gives them a name in common, and with no list each key is one;
      * with `require_anchored`, one of those timestamps is anchored (inclusion evidence in the
        authority's append-only timestamp log), under a head signed by `timestamp_log_key` and, when
        `trusted_witnesses` are given, cosigned by `witness_threshold` of them. The log key has no
        default: the product signs a timestamp with the agency key and the log's head with the
        instance key, so with none named nothing is anchored;
      * the signer's key was active. The signer's manifest shows it within its window; with a trust
        list the list has to show it at T, and the manifest at T or at a counted timestamp before it;
      * for a holder-authorized signature, the signer's revocation feed held at T and did not list
        the credential. A trust list says nothing of a credential;
      * and the signer is trusted: its key among `trusted_anchors`, or active on a trust list one of
        them publishes. The manifest is the signer's own word, so with no anchors nothing is valid.

    `ltv.instant` is the earliest such T, which need not be the instant of ltv.timestamp, and
    `independent_timestamps`, `timestamp_anchored`, `timestamp_witnessed` and the signer's fields are
    about it. When there is none, it is the earliest instant by which the quorum and the anchor are
    met, or the last timestamp's when they never are, and `note` gives the reasons. The fields named
    timestamp_authentic, _binds, _authority_trusted, _independent and _authority_key_status are about
    ltv.timestamp. `ltv.timestamps` has one entry for each timestamp, with its own `instant`, whether
    it counted (`qualifies`) and, if not, why (`note`).

    A trust list judges each key as its own authority uses it: a compromise counts whichever
    authority's entry records it, a retirement only for the authority whose name the entry has, or any
    retirement when no entry has the name of that authority (_key_status_for). The list must be
    authentic, fresh, signed by one of `trusted_anchors`, and readable in every entry: any other says
    nothing of any key, so the document is not valid long term, and `note` gives the reason. With no
    anchors its publisher is not judged and its words are reported, as every other fact is, beside a
    valid_long_term of False. No network."""
    if not isinstance(doc, dict):
        doc = {}
    d = doc.get("document") if isinstance(doc.get("document"), dict) else {}
    v = {"document_authentic": False, "signer_trusted": None, "binds": None,
         "signer": doc.get("signer"), "on_behalf_of": doc.get("on_behalf_of"),
         "digest_hex": d.get("digest_hex"), "signed_at": doc.get("signed_at"),
         "ltv": {"present": False, "timestamp_authentic": None, "timestamp_binds": None, "instant": None,
                 "timestamp_authority_trusted": None, "timestamp_independent": None,
                 "timestamps": [], "independent_timestamps": 0, "timestamp_anchored": None, "timestamp_witnessed": None,
                 "timestamp_authority_key_status_per_trust_list": None,
                 "signer_key_active_at_instant": None, "credential_unrevoked_at_instant": None,
                 "signer_key_status_per_trust_list": None},
         "valid_long_term": False, "witnesses": [], "note": None}
    alg, pk_hex, sig_hex = doc.get("algorithm"), doc.get("public_key_hex"), doc.get("signature_hex")
    if doc.get("format") != _SIGNED_DOCUMENT_FORMAT:
        v["note"] = "not a %s" % _SIGNED_DOCUMENT_FORMAT
        return v
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder signature -- not authenticatable offline"
        return v
    try:
        sig, pk = _unhex(str(sig_hex)), _unhex(str(pk_hex))
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    digest = _canonical_digest(_signed_document_canonical, doc)
    if digest is None:
        v["note"] = _NOT_JSON
        return v
    if not _accepted_alg(alg):
        v["note"] = "unknown or unaccepted signature algorithm: %r" % alg
        return v
    size_problem = _size_problem(alg, pk, sig)   # before either witness runs: see _size_problem
    if size_problem is not None:
        v["note"] = size_problem
        return v
    primary = _verify_liboqs(digest, sig, pk, alg)
    witness = _verify_cryptography(digest, sig, pk, alg)
    ran = []
    if primary is not None:
        ran.append("liboqs=%s" % ("valid" if primary else "INVALID"))
    if witness is not None:
        ran.append("cryptography=%s" % ("valid" if witness else "INVALID"))
    v["witnesses"] = ran
    if primary is None and witness is None:
        v["note"] = "no ML-DSA-65 verifier available"
        return v
    if primary is not None and witness is not None and primary != witness:
        v["note"] = "the two witnesses DISAGREE -- treat as invalid"
        return v
    ok = primary if primary is not None else witness
    v["document_authentic"] = bool(ok)
    if not ok:
        v["note"] = "document signature is invalid"
        return v
    # WIRE-SPEC 3.12: `document.digest_algorithm` MUST be SHA3-256 and `digest_hex` its lowercase
    # hex, as for a timestamp (3.9). Until 2026-10-01 neither was checked in any verifier here: a
    # document labelled MD5, or carrying an uppercase digest, was authentic.
    dh = d.get("digest_hex")
    if not (d.get("digest_algorithm") == "SHA3-256" and isinstance(dh, str) and len(dh) == 64
            and all(c in "0123456789abcdef" for c in dh)):
        v["document_authentic"] = False
        v["note"] = "a signed document binds a lowercase SHA3-256 digest (digest_algorithm SHA3-256)"
        return v
    signer_key = _hex_text(pk_hex)
    if trusted_anchors is not None:
        try:
            v["signer_trusted"] = _hex_in(pk_hex, {_hex_text(k) for k in trusted_anchors})
        except TypeError:
            v["signer_trusted"] = False
    if document_bytes is not None:
        v["binds"] = (isinstance(document_bytes, (bytes, bytearray))
                      and hashlib.sha3_256(bytes(document_bytes)).hexdigest() == _hex_text(d.get("digest_hex")))
    ltv = doc.get("ltv") if isinstance(doc.get("ltv"), dict) else None
    if not ltv:
        v["note"] = "no long-term-validation evidence attached"
        return v
    L = v["ltv"]
    L["present"] = True
    signer, material = doc.get("signer"), document_signature_material(doc)
    listed = _ListedKeys(trust_list, now, None, trusted_anchors)
    # Each timestamp by itself. A cryptographically authentic one is not yet TRUSTED time evidence:
    # anyone can mint an ML-DSA key and sign a timestamp, and a signer's own key (or a thief holding
    # it) can backdate one, so its authority is one the verifier trusts (timestamp_anchors, distinct
    # from the signer anchors) and its key is not the signing key nor, where a trust list gives names,
    # another key of the signer's authority. With a trust list that key was active, for the
    # timestamp's authority, at the instant the timestamp itself states.
    signers = listed.owners(signer_key)
    try:
        signed_at = _parse_iso(doc.get("signed_at"))
    except Exception:
        signed_at = None    # the format signs the member and asks for no instant in it: nothing to compare
    first, further = ltv.get("timestamp"), ltv.get("timestamps")
    L["timestamp_authentic"] = L["timestamp_binds"] = L["timestamp_independent"] = False
    when = None    # the instant the document is judged at; ltv.timestamp's until a timestamp counts
    good = []      # (its instant, the instant as stated, its key's owners, its entry), of each that counts
    for ts in [first] + (list(further) if isinstance(further, (list, tuple)) else []):
        if not isinstance(ts, dict):
            continue
        tv = verify_timestamp(ts, anchor_keys=timestamp_anchors)
        ts_key = _hex_text(ts.get("public_key_hex"))
        try:
            made = _parse_iso(ts.get("issued_at"))
        except Exception:
            made = None       # and the timestamp is not authentic (verify_timestamp)
        entry = {"authority": ts.get("authority"), "instant": ts.get("issued_at"),
                 "authentic": bool(tv.get("timestamp_authentic")), "binds": bool(timestamp_binds(ts, material)),
                 "trusted": tv.get("issuer_trusted"),
                 "independent": bool(ts_key) and ts_key != signer_key and signers.isdisjoint(listed.owners(ts_key)),
                 "anchored": None, "witnessed": None,
                 "key_status_per_trust_list": listed.used_by(ts.get("authority"), ts_key, made)}
        if isinstance(ts.get("anchor"), dict):
            av = verify_timestamp_anchor(ts, log_key=timestamp_log_key, trusted_witnesses=trusted_witnesses,
                                         threshold=witness_threshold)
            entry["anchored"], entry["witnessed"] = bool(av.get("anchored")), av.get("witnessed")
        # signed_at is under the document's signature, so a timestamp authority's key does not move it.
        before_signing = (signed_at is not None and made is not None
                          and (signed_at - made).total_seconds() > _SIGNED_AT_TOLERANCE_SECONDS)
        entry["note"] = _timestamp_fault(entry, tv.get("note"), listed, trust_list is not None, ts_key == signer_key, before_signing)
        entry["qualifies"] = entry["note"] is None
        if entry["qualifies"]:
            good.append((made, ts.get("issued_at"), listed.owners(ts_key), entry))
        L["timestamps"].append(entry)
        if ts is first:
            L["instant"], when = entry["instant"], made
            L["timestamp_authentic"], L["timestamp_binds"] = entry["authentic"], entry["binds"]
            L["timestamp_authority_trusted"], L["timestamp_independent"] = entry["trusted"], entry["independent"]
            L["timestamp_authority_key_status_per_trust_list"] = entry["key_status_per_trust_list"]
    good.sort(key=lambda g: g[:2])
    # The signer's evidence. Its signatures are checked once; what changes with the instant is
    # whether the manifest and the feed hold then, and what the list says of the key.
    manifest, feed = ltv.get("manifest"), ltv.get("revocation_feed")
    obo = doc.get("on_behalf_of") if isinstance(doc.get("on_behalf_of"), dict) else {}
    own_manifest = own_feed = revoked = False
    if isinstance(manifest, dict):
        mv = verify_manifest(manifest)
        own_manifest = bool(mv.get("manifest_authentic") and signer_key is not None
                            and _hex_text(manifest.get("public_key_hex")) == signer_key
                            and any(isinstance(a, dict) and _hex_text(a.get("public_key_hex")) == signer_key
                                    and _status_of(a) == "active" for a in mv.get("anchors") or []))
    if obo.get("credential_hash") and isinstance(feed, dict):
        fv = verify_revocation_feed(feed, issuer_key=signer_key)
        own_feed = bool(fv.get("feed_authentic") and fv.get("issuer_matches") is not False)
        revoked = is_revoked_leaf(feed, obo["credential_hash"])

    def holds(signed, at):
        window = {"fresh": False}
        if at is not None:
            _verify_window(signed, window, at, None)
        return window["fresh"]

    manifest_from = next((g[0] for g in good if own_manifest and holds(manifest, g[0])), None)

    def signer_evidence(at):
        """What the evidence shows of the signer at an instant, in the verdict's fields. A fact that
        holds for a window is shown within it; the list alone can show the key active after it."""
        word = listed.used_by(signer, signer_key, at)
        return {"signer_key_status_per_trust_list": word,
                "signer_key_active_at_instant": own_manifest and (
                    holds(manifest, at) or (word == "active" and manifest_from is not None and manifest_from <= at)),
                "credential_unrevoked_at_instant":
                    (own_feed and holds(feed, at) and not revoked) if obo.get("credential_hash") else None}

    def suffices(shown):
        return (shown["signer_key_active_at_instant"] and shown["credential_unrevoked_at_instant"] is not False
                and (trust_list is None or shown["signer_key_status_per_trust_list"] == "active"))

    # A timestamp shows that the document existed by its instant and nothing of an earlier one, and up
    # to quorum - 1 of the authorities may be lying. So the document is shown to have existed at the
    # instant by which a whole quorum, and the anchored timestamp where one is asked for, have
    # stamped it, and at each later one: the earliest of these at which the signer's evidence holds
    # decides. No timestamp added to the container undoes that, and their order is no part of it.
    quorum = max(1, int(timestamp_quorum or 1))
    keys, anchored, existed = set(), not require_anchored, []
    for made, stated, owners, entry in good:
        keys.add(owners)
        anchored = anchored or bool(entry["anchored"] and (trusted_witnesses is None or entry["witnessed"]))
        if existed or (anchored and _fewest_authorities(frozenset(keys)) >= quorum):
            existed.append((made, stated))
    decided = next((e for e in existed if suffices(signer_evidence(e[0]))), None)
    if good:
        when, L["instant"] = decided or (existed[0] if existed else good[-1][:2])
    L.update(signer_evidence(when))
    keys = set()
    L["timestamp_anchored"], L["timestamp_witnessed"] = False, None if trusted_witnesses is None else False
    for made, _stated, owners, entry in good:
        if made > when:
            entry["qualifies"], entry["note"] = False, _LATER_TIMESTAMP
            continue
        keys.add(owners)
        if entry["anchored"]:
            L["timestamp_anchored"] = True
            if trusted_witnesses is not None and entry["witnessed"]:
                L["timestamp_witnessed"] = True
    L["independent_timestamps"] = _fewest_authorities(frozenset(keys))
    listed_by_trusted_publisher = trusted_anchors is not None and L["signer_key_status_per_trust_list"] == "active"
    # A trust anchor set names who may sign. The signer's own manifest says only that the key
    # was active in ITS OWN view, so the signer must be one of the anchors, or be listed active
    # at the instant by a trust list one of them publishes. With no anchors that held by default
    # before this change, so a stranger's signature with a trusted authority's timestamp was
    # valid long-term.
    signer_trust_ok = v["signer_trusted"] is True or listed_by_trusted_publisher
    v["valid_long_term"] = decided is not None and signer_trust_ok
    if not v["valid_long_term"]:
        # One list, joined once: the note read "failed: , signer not trusted" when only the trust
        # gates failed, each clause carrying its own leading separator (before this change).
        why = sorted({e["note"] for e in L["timestamps"]} - {None, _LATER_TIMESTAMP})
        if not L["timestamps"]:
            why.append("no timestamp in the evidence")
        if listed.problem is not None and listed.problem not in why:
            why.append(listed.problem)
        if L["independent_timestamps"] < quorum:
            why.append("timestamp quorum not met (%d of %d independent authorities)" % (L["independent_timestamps"], quorum))
        if require_anchored and not L["timestamp_anchored"]:
            why.append("no anchored timestamp under an anchored policy"
                       + ("" if timestamp_log_key is not None else " (no timestamp log key was named)"))
        elif require_anchored and trusted_witnesses is not None and not L["timestamp_witnessed"]:
            why.append("the anchor's head is not witnessed by a trusted witness")
        if existed and existed[0][0] > good[0][0]:
            why.append("the timestamps this policy asks for are complete only at %s, the instant judged" % L["instant"])
        if not L["signer_key_active_at_instant"]:
            why.append("signer_key_active_at_instant: the signer's manifest does not show its key active at the instant")
        if trust_list is not None and listed.problem is None and L["signer_key_status_per_trust_list"] != "active":
            why.append("signer key not active at the instant per the trust list")
        if L["credential_unrevoked_at_instant"] is False:
            if when is None or not isinstance(feed, dict):
                why.append("no revocation feed at the instant for a holder-authorized signature")
            elif own_feed and holds(feed, when):
                why.append("credential revoked at the instant")
            else:
                why.append("no authentic, fresh revocation feed from the signer at the instant")
        if trusted_anchors is None:
            why.append("no signer anchors were given, so signer trust was not evaluated")
        elif not signer_trust_ok:
            why.append("signer not trusted: its key is not among the trusted anchors nor active on a "
                       "trust list they publish")
        v["note"] = "long-term validation failed: " + ", ".join(why)
    return v


_ID_TOKEN_FORMAT = "polaris-id-token/1"


def _id_token_canonical(t):
    """The bytes an issuing agency signs for an ID token (P8.4). MUST match polaris_web/app.py's
    _id_token_statement (pinned by the canonical oracle)."""
    if not isinstance(t, dict):
        t = {}
    statement = {k: t.get(k) for k in
                 ("format", "iss", "sub", "aud", "nonce", "context_id", "disclosure_level", "acr",
                  "enrollment", "auth_time", "iat", "exp", "algorithm")}
    return _canonical_json(statement)


def verify_id_token(tok, audience=None, nonce=None, now=None, trusted_anchors=None):
    """Verify a polaris-id-token/1 OFFLINE (P8.4) as a relying party: the issuing agency's
    ML-DSA-65 signature (two witnesses); that it was issued to THIS audience and carries the
    nonce this login started with; freshness (iat <= now < exp); and, with trusted_anchors,
    that the issuer is one the relying party trusts. The subject is a credential hash, never
    a token or a person. No network."""
    if not isinstance(tok, dict):
        tok = {}
    v = {"token_authentic": False, "audience_matches": None, "nonce_matches": None, "fresh": None,
         "issuer_trusted": None, "sub": tok.get("sub"), "acr": tok.get("acr"), "enrollment": tok.get("enrollment"),
         "context_id": tok.get("context_id"), "disclosure_level": tok.get("disclosure_level"),
         "witnesses": [], "note": None}
    alg, pk_hex, sig_hex = tok.get("algorithm"), tok.get("public_key_hex"), tok.get("signature_hex")
    if tok.get("format") != _ID_TOKEN_FORMAT:
        v["note"] = "not a %s" % _ID_TOKEN_FORMAT
        return v
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder token -- not authenticatable offline"
        return v
    try:
        sig, pk = _unhex(str(sig_hex)), _unhex(str(pk_hex))
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    digest = _canonical_digest(_id_token_canonical, tok)
    if digest is None:
        v["note"] = _NOT_JSON
        return v
    if not _accepted_alg(alg):
        v["note"] = "unknown or unaccepted signature algorithm: %r" % alg
        return v
    size_problem = _size_problem(alg, pk, sig)   # before either witness runs: see _size_problem
    if size_problem is not None:
        v["note"] = size_problem
        return v
    primary = _verify_liboqs(digest, sig, pk, alg)
    witness = _verify_cryptography(digest, sig, pk, alg)
    ran = []
    if primary is not None:
        ran.append("liboqs=%s" % ("valid" if primary else "INVALID"))
    if witness is not None:
        ran.append("cryptography=%s" % ("valid" if witness else "INVALID"))
    v["witnesses"] = ran
    if primary is None and witness is None:
        v["note"] = "no ML-DSA-65 verifier available"
        return v
    if primary is not None and witness is not None and primary != witness:
        v["note"] = "the two witnesses DISAGREE -- treat as invalid"
        return v
    ok = primary if primary is not None else witness
    v["token_authentic"] = bool(ok)
    if not ok:
        v["note"] = "token signature is invalid"
        return v
    # Compared as the TypeScript SDK's `===` compares them (_same_id): `==` let a signed
    # "aud": true match audience 1, and a nonce of 1.0 match 1 (2026-10-15).
    if audience is not None:
        v["audience_matches"] = bool(_same_id(tok.get("aud"), audience))
    if nonce is not None:
        v["nonce_matches"] = bool(_same_id(tok.get("nonce"), nonce))
    try:
        now = _instant(now)
        v["fresh"] = _parse_iso(tok["iat"]) <= now < _parse_iso(tok["exp"])
    except Exception:
        v["fresh"] = False
        v["note"] = "iat/exp or the caller's `now` are not valid instants"
    if trusted_anchors is not None:
        try:
            v["issuer_trusted"] = _hex_in(pk_hex, {_hex_text(k) for k in trusted_anchors})
        except TypeError:
            v["issuer_trusted"] = False
    return v


_TRUST_LIST_FORMAT = "polaris-trust-list/1"


def _trust_list_canonical(t):
    """The bytes a publisher signs for a trust list (P8.7b). MUST match polaris_web/app.py's
    _trust_list_statement (pinned by the canonical oracle)."""
    if not isinstance(t, dict):
        t = {}
    statement = {k: t.get(k) for k in ("format", "publisher", "keys", "issued_at", "expires_at", "algorithm")}
    return _canonical_json(statement)


def _trust_list_publisher_key(tl):
    pub = tl.get("publisher") if isinstance(tl.get("publisher"), dict) else {}
    for k in (tl.get("keys") if isinstance(tl.get("keys"), list) else []):
        if isinstance(k, dict) and _same_id(k.get("agency_id"), pub.get("agency_id")) and k.get("status") == "active" and k.get("public_key_hex"):
            yield _hex_text(k["public_key_hex"])


def verify_trust_list(tl, now=None, max_window_seconds=None, trusted_anchors=None):
    """Verify a signed trust list OFFLINE (P8.7b): the publisher's ML-DSA-65 signature; that it is
    signed by a key the list itself carries as ACTIVE for its publisher (an impostor cannot publish
    a trust list in an authority's name, and a publisher cannot sign one under a key it has
    retired); freshness; and, with trusted_anchors, whether the publisher is trusted."""
    if not isinstance(tl, dict):
        tl = {}
    v = {"trust_list_authentic": False, "fresh": None, "issuer_trusted": None,
         "publisher": tl.get("publisher"), "key_count": len(tl.get("keys")) if isinstance(tl.get("keys"), list) else 0,
         "witnesses": [], "note": None}
    alg, pk_hex, sig_hex = tl.get("algorithm"), tl.get("public_key_hex"), tl.get("signature_hex")
    if tl.get("format") != _TRUST_LIST_FORMAT:
        v["note"] = "not a %s" % _TRUST_LIST_FORMAT
        return v
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder trust list -- not authenticatable offline"
        return v
    try:
        sig, pk = _unhex(str(sig_hex)), _unhex(str(pk_hex))
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    if not _hex_in(pk_hex, set(_trust_list_publisher_key(tl))):
        v["note"] = "the trust list is not signed by a key it lists as active for its own publisher"
        return v
    digest = _canonical_digest(_trust_list_canonical, tl)
    if digest is None:
        v["note"] = _NOT_JSON
        return v
    if not _accepted_alg(alg):
        v["note"] = "unknown or unaccepted signature algorithm: %r" % alg
        return v
    size_problem = _size_problem(alg, pk, sig)   # before either witness runs: see _size_problem
    if size_problem is not None:
        v["note"] = size_problem
        return v
    primary = _verify_liboqs(digest, sig, pk, alg)
    witness = _verify_cryptography(digest, sig, pk, alg)
    ran = []
    if primary is not None:
        ran.append("liboqs=%s" % ("valid" if primary else "INVALID"))
    if witness is not None:
        ran.append("cryptography=%s" % ("valid" if witness else "INVALID"))
    v["witnesses"] = ran
    if primary is None and witness is None:
        v["note"] = "no ML-DSA-65 verifier available"
        return v
    if primary is not None and witness is not None and primary != witness:
        v["note"] = "the two witnesses DISAGREE -- treat as invalid"
        return v
    ok = primary if primary is not None else witness
    v["trust_list_authentic"] = bool(ok)
    if not ok:
        v["note"] = "trust list signature is invalid"
        return v
    try:
        now = _instant(now)
        ia, ea = _parse_iso(tl["issued_at"]), _parse_iso(tl["expires_at"])
        fresh = ia <= now < ea
        if max_window_seconds is not None and not _window_within(ia, ea, max_window_seconds):
            fresh = False
        v["fresh"] = fresh
    except Exception:
        v["fresh"] = False
        v["note"] = "issued_at/expires_at or the caller's `now` are not valid instants"
    if trusted_anchors is not None:
        try:
            v["issuer_trusted"] = _hex_in(pk_hex, {_hex_text(k) for k in trusted_anchors})
        except TypeError:
            v["issuer_trusted"] = False
    return v


#: A key's status is the first of these that any entry of the list gives it (WIRE-SPEC 3.19). One
#: signing key may serve several agencies, and a list then carries it once for each: a compromise
#: recorded for one of them is the key's, and one of them retiring it leaves it active for the others.
_KEY_STATUS_ORDER = ("compromised", "unknown", "active", "retired")


def _entry_status(entry, instant):
    """What one entry of a trust list gives its key at an instant, or None before it is registered."""
    def _at(field):
        val = entry.get(field)
        if not val:
            return None
        try:
            return _parse_iso(val if str(val).endswith("Z") or "+" in str(val) else str(val) + "Z")
        except Exception:
            return None
    status = entry.get("status")
    reg, ret, comp = _at("registered_at"), _at("retired_at"), _at("compromised_at")
    # The compromise first, and from its own instant whatever the status word and the registration
    # say: a key can be stolen before the day it was to be used. One that is stated without an
    # instant this verifier can read is a compromise at every instant.
    stated = status == "compromised" or entry.get("compromised_at") is not None
    if stated and (comp is None or instant >= comp):
        return "compromised"
    # 2026-09-17: this fell through to "active" for ANY status the list carried,
    # including 'COMPROMISED', 'Compromised', 'suspended', None and 1. The wire
    # specification fixes the vocabulary to lowercase active|retired|compromised, so an
    # out-of-vocabulary value is not a forgery path; it is a fail-OPEN default in a key
    # revocation function, which is the one place a default should say "unknown".
    # `verify_cross_authority` rejects only on exactly "compromised", so 'COMPROMISED'
    # read as a usable key.
    #
    # The test is membership in the VOCABULARY, not equality with "active", and the
    # difference is the whole correctness of this function. A key marked `compromised`,
    # asked about an instant BEFORE its `compromised_at`, WAS active then: that is the
    # entire reason `compromised_at` exists separately from the status, since a
    # compromise is usually discovered after it happened. The first form of this guard
    # returned "unknown" for exactly that case and the timestamp-transparency drill
    # caught it, which is what that drill is for.
    if status not in ("active", "retired", "compromised"):
        return "unknown"
    if reg is not None and instant < reg:
        return None
    # A retirement stated without an instant this verifier can read has happened, and a registration
    # stated so has not: the entry then gives its key as active at no instant.
    if (status == "retired" or entry.get("retired_at") is not None) and (ret is None or instant >= ret):
        return "retired"
    if reg is None and entry.get("registered_at") is not None:
        return None
    return "active"


def _listed_uses(tl, public_key_hex, instant):
    """What each entry of a trust list that carries this key says of it at an instant, as
    (the name in the entry, its word or None) pairs; empty when the key or the instant cannot be read."""
    want = _hex_text(public_key_hex)
    if not isinstance(tl, dict) or want is None:
        return []
    try:
        instant = _instant(instant)
    except ValueError:
        return []
    return [(k.get("name"), _entry_status(k, instant))
            for k in (tl.get("keys") if isinstance(tl.get("keys"), list) else [])
            if isinstance(k, dict) and _hex_text(k.get("public_key_hex")) == want]


def key_status_at(tl, public_key_hex, instant=None):
    """A key's status AT AN INSTANT per a (verified) trust list: 'compromised' from its
    compromised_at (which may predate the discovery), 'retired' from its retired_at, 'active'
    from its registration, 'unknown' for a status word outside the vocabulary, None if the list does
    not carry the key or the instant precedes its registration. An instant that is stated and cannot
    be read counts against the key; one with no offset is UTC. Every entry that carries the key is
    read, compared without regard to the case of its hex digits, and _KEY_STATUS_ORDER says which word
    decides. Decides cross-authority trust independently of the signer's own word; long-term validity
    asks the same entries about one authority's use of the key (_key_status_for). `instant` is read as
    every `now` here is (_instant); one that cannot be read answers None."""
    given = {word for _name, word in _listed_uses(tl, public_key_hex, instant)}
    return next((word for word in _KEY_STATUS_ORDER if word in given), None)


def _key_status_for(tl, public_key_hex, authority, instant):
    """The status at an instant of a key as ONE authority uses it, which is what long-term validation
    asks of a (verified) trust list for a signer and for a timestamp authority (WIRE-SPEC 3.12).

    A compromise is a fact about the key, so `compromised`, and a word this verifier does not know,
    count from any entry. A retirement is one authority's act over its own use of the key, so beside
    that the entries of `authority` itself decide, the ones with exactly its name: another authority's
    entry neither retires the key for it nor keeps it active. Its agency_id is not read, since every
    instance numbers its agencies itself. When no entry has its name, or it states none, the list does
    not say whose use a retirement ended: the key is active only if no entry gives it as retired."""
    uses = _listed_uses(tl, public_key_hex, instant)
    name = authority.get("name") if isinstance(authority, dict) else None
    named = isinstance(name, str) and name != ""
    everyone = {word for _name, word in uses}
    own = {word for listed_name, word in uses if named and listed_name == name}
    return next((word for word in ("compromised", "unknown") if word in everyone),
                next((word for word in ("retired", "active") if word in (own or everyone)), None))


def verify_exchange_receipt(receipt, now=None, trusted_manifests=None, responder_key=None,
                            request_body=None, response_body=None, max_window_seconds=None):
    """Verify an exchange receipt OFFLINE (P8.2). Establishes, WITHOUT the payload, that an
    exchange occurred and was authorized: the responder's ML-DSA-65 signature over
    SHA3-256(canonical) with two witnesses; (with responder_key) that the expected responder
    signed it; and (with trusted_manifests) that some authority the relying party trusts
    attests the REQUESTER's key in the receipt's context -- the same non-transitive trust, and
    the same edge signature rule, as a foreign credential (`attestation_signed` says whether the
    edge was signed). A party that also holds the request and/or response body may pass it to
    confirm the commitment binds (request_hash == SHA3-256(body)); a party that does not still
    obtains the responder's signed attestation of occurrence and authorization; a receipt is signed
    by the responder alone, so the REQUESTER'S participation is proven by the envelope it signed
    (exchange_evidence checks the pair). Returns a verdict dict; reveals nothing
    about the payload."""
    if not isinstance(receipt, dict):
        receipt = {}
    v = {"receipt_authentic": False, "responder_matches": None, "requester_authorized": None,
         "attestation_signed": None,
         "request_bound": None, "response_bound": None, "via": None,
         "requester": receipt.get("requester"), "responder": None,
         "context_id": receipt.get("context_id"), "occurred_at": receipt.get("occurred_at"),
         "witnesses": [], "note": None}
    if receipt.get("format") != _EXCHANGE_RECEIPT_FORMAT:
        v["note"] = "not a %s" % _EXCHANGE_RECEIPT_FORMAT
        return v
    alg, pk_hex, sig_hex = receipt.get("algorithm"), receipt.get("public_key_hex"), receipt.get("signature_hex")
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder receipt -- not authenticatable offline"
        return v
    try:
        sig, pk = _unhex(sig_hex), _unhex(pk_hex)
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    digest = _canonical_digest(_exchange_receipt_canonical, receipt)
    ok, ran, note = _two_witness_verify(digest, sig, pk, alg)
    v["witnesses"] = ran
    if ok is None:
        v["note"] = note
        return v
    if not ok:
        v["note"] = note or "receipt signature is invalid"
        return v
    v["receipt_authentic"] = True
    if responder_key is not None:
        v["responder_matches"] = _same_hex(pk_hex, responder_key)
    # The responder a receipt names is its signer's claim until `responder_key` shows the signer
    # IS that responder (2026-09-30: a stranger's receipt reported the victim it named).
    if v["responder_matches"] is True:
        v["responder"] = receipt.get("responder")
    # Payload binding, only for a party that holds the bodies: the commitment must match.
    if request_body is not None:
        h = hashlib.sha3_256(request_body if isinstance(request_body, bytes) else str(request_body).encode("utf-8")).hexdigest()
        v["request_bound"] = (h == _hex_text(receipt.get("request_hash")))
    if response_body is not None:
        h = hashlib.sha3_256(response_body if isinstance(response_body, bytes) else str(response_body).encode("utf-8")).hexdigest()
        v["response_bound"] = (h == _hex_text(receipt.get("response_hash")))
    # Authorization: some trusted manifest attests the REQUESTER's key in the receipt's context.
    if trusted_manifests is not None:
        req_key = _hex_text((receipt.get("requester") or {}).get("public_key_hex")) if isinstance(receipt.get("requester"), dict) else None
        ctx = receipt.get("context_id")
        via = signed_edge = None
        for manifest in (trusted_manifests if isinstance(trusted_manifests, (list, tuple)) else []):
            mv = verify_manifest(manifest, now=now, max_window_seconds=max_window_seconds)
            if not (mv["manifest_authentic"] and mv["fresh"]):
                continue
            for att in mv["attestations"]:
                if not isinstance(att, dict):
                    continue
                # The receipt's context, exactly (WIRE-SPEC 3.8 and section 4 step 2), as the
                # request path compares it. Before 1.0.0-rc.64 a receipt stating no context
                # was authorized by an attestation from ANY context.
                if req_key is not None and _hex_text(att.get("attested_public_key_hex")) == req_key and \
                   _same_id(att.get("context_id"), ctx) and \
                   _attestation_window_open(att, now):
                    # WIRE-SPEC 3.14, as for a credential (until 2026-10-15 any signature counted).
                    admitted, signed = _edge_signature_admits(att, manifest, mv, req_key, now, False)
                    if admitted:
                        via, signed_edge = mv["authority"], signed
                        break
            if via:
                break
        v["requester_authorized"] = bool(via)
        v["via"] = via
        v["attestation_signed"] = signed_edge if via else None
    return v


# ---------------------------------------------------------------------------
# P3.3: the transparency log over the audit-anchor roots.
#
# The audit anchor log (AnchorBatch) is append-only at the database. This turns
# its sequence of Merkle roots into a PUBLIC, append-only, independently verifiable
# transparency log in the style of RFC 6962 (Certificate Transparency), using
# SHA3-256 to match the rest of Polaris: a leaf is hashed with a 0x00 prefix, an
# interior node with a 0x01 prefix, so a leaf can never be presented as a node.
#
# The log publishes a SIGNED TREE HEAD (STH: {tree_size, root_hash, timestamp},
# signed by the authority) and, between any two sizes, a CONSISTENCY PROOF: the
# cryptographic evidence that the smaller tree is a prefix of the larger one --
# that the log only ever appended, never rewrote or dropped history. A monitor
# that has cached an old STH verifies each new STH is consistent with it; a fork
# (two different roots at one size) or a rewrite fails the proof. All of this is
# verified here with no Polaris code, no database, and no key but the published one.
# ---------------------------------------------------------------------------
_STH_FORMAT = "polaris-transparency-sth/1"


def _lh(entry):
    """RFC 6962 leaf hash, SHA3-256(0x00 || entry). `entry` is a log entry -- an anchor
    root hex string -- taken as its UTF-8 bytes."""
    return hashlib.sha3_256(b"\x00" + entry.encode("utf-8")).digest()


def _ih(left, right):
    """RFC 6962 interior node hash, SHA3-256(0x01 || left || right), over two digests."""
    return hashlib.sha3_256(b"\x01" + left + right).digest()


def _largest_pow2_below(n):
    k = 1
    while k < n:
        k <<= 1
    return k >> 1


def merkle_tree_head(entries):
    """RFC 6962 Merkle Tree Hash over an ordered list of log entries (anchor root hex
    strings). Returns the tree head digest (bytes)."""
    n = len(entries)
    if n == 0:
        return hashlib.sha3_256(b"").digest()
    if n == 1:
        return _lh(entries[0])
    k = _largest_pow2_below(n)
    return _ih(merkle_tree_head(entries[:k]), merkle_tree_head(entries[k:]))


def consistency_proof(m, entries):
    """RFC 6962 consistency proof that the first `m` entries form a prefix of `entries`.
    Returns a list of digests. (Generator side, for drills and reference.)"""
    def sub(m, ents, b):
        n = len(ents)
        if m == n:
            return [] if b else [merkle_tree_head(ents)]
        k = _largest_pow2_below(n)
        if m <= k:
            return sub(m, ents[:k], b) + [merkle_tree_head(ents[k:])]
        return sub(m - k, ents[k:], False) + [merkle_tree_head(ents[:k])]
    if m <= 0 or m > len(entries):
        return []
    return sub(m, entries, True)


def verify_consistency(m, n, root1, root2, proof):
    """Verify a consistency proof (RFC 6962 §2.1.4): the size-`m` tree with head `root1`
    is a prefix of the size-`n` tree with head `root2`. root1/root2/proof are digests.
    True iff the log only appended between the two heads. The sizes are read by `_wire_int`, as
    verify_inclusion reads its index and size: `true`, `"1"`, null, `1.5` and a negative number
    are refused (False), and `1.0` is 1. Until 2026-10-21 a direct call read `true` as 1 and
    raised TypeError on `"1"`, null and `1.0`."""
    try:
        m, n = _wire_int(m), _wire_int(n)
    except (ValueError, OverflowError):  # OverflowError: past a float's range, as in verify_inclusion
        return False
    if m < 0 or n < m:
        return False
    if m == n:
        return not proof and root1 == root2
    if m == 0:
        return not proof
    if not proof:
        return False
    node, last = m - 1, n - 1
    while node & 1:
        node >>= 1
        last >>= 1
    it = iter(proof)
    if node:
        h1 = h2 = next(it, None)
        if h1 is None:
            return False
    else:
        h1 = h2 = root1
    while node:
        if node & 1:
            s = next(it, None)
            if s is None:
                return False
            h1, h2 = _ih(s, h1), _ih(s, h2)
        elif node < last:
            s = next(it, None)
            if s is None:
                return False
            h2 = _ih(h2, s)
        node >>= 1
        last >>= 1
    while last:
        s = next(it, None)
        if s is None:
            return False
        h2 = _ih(h2, s)
        last >>= 1
    return h1 == root1 and h2 == root2 and next(it, None) is None


def inclusion_proof(idx, entries):
    """RFC 6962 inclusion proof for the entry at `idx`. Returns a list of digests."""
    def sub(i, ents):
        n = len(ents)
        if n <= 1:
            return []
        k = _largest_pow2_below(n)
        if i < k:
            return sub(i, ents[:k]) + [merkle_tree_head(ents[k:])]
        return sub(i - k, ents[k:]) + [merkle_tree_head(ents[:k])]
    if idx < 0 or idx >= len(entries):
        return []
    return sub(idx, entries)


def verify_inclusion(idx, tree_size, leaf, root, proof):
    """Verify (RFC 6962 §2.1.1) that `leaf` (a leaf digest) is the entry at `idx` in a
    tree of `tree_size` with head `root`. The index and the size are read by `_wire_int`, as
    the anchor and receipt callers read a proof's: `true`, `"1"`, null, `1.5` and a negative
    number are refused (False), and `1.0` is 1. Until 2026-10-21 a direct call read `true`
    as 1 and raised TypeError on `"1"`, null and, as an index, `1.0` and `1.5`."""
    try:
        idx, tree_size = _wire_int(idx), _wire_int(tree_size)
    except (ValueError, OverflowError):
        # OverflowError: `_finite` takes an integer past a float's range (10**400) as a float.
        return False
    if idx < 0 or idx >= tree_size:
        return False
    fn, sn = idx, tree_size - 1
    r = leaf
    for p in proof:
        if sn == 0:
            return False
        if (fn & 1) or (fn == sn):
            r = _ih(p, r)
            if not (fn & 1):
                while fn != 0 and not (fn & 1):
                    fn >>= 1
                    sn >>= 1
        else:
            r = _ih(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def _sth_canonical(sth):
    """The canonical bytes an authority signs for a Signed Tree Head. MUST match app.py's
    _sth_statement: sorted-keys compact JSON of exactly these fields."""
    statement = {k: sth.get(k) for k in
                 ("format", "log_id", "tree_size", "root_hash_hex", "timestamp")}
    return _canonical_json(statement)


def verify_sth(sth, issuer_key=None):
    """Verify a Signed Tree Head OFFLINE (P3.3): the signature over SHA3-256(canonical)
    with two witnesses, and (with issuer_key) that it is signed by the expected log key.
    Returns a verdict dict. Append-only consistency between two heads, and timestamp
    monotonicity, are verify_log_consistency and the monitor's concern."""
    if not isinstance(sth, dict):
        sth = {}
    v = {"sth_authentic": False, "tree_size": sth.get("tree_size"),
         "root_hash_hex": sth.get("root_hash_hex"), "issuer_matches": None,
         "witnesses": [], "note": None}
    if sth.get("format") != _STH_FORMAT:
        v["note"] = "not a %s" % _STH_FORMAT
        return v
    # A log can sign any value here. verify_receipt_inclusion and verify_timestamp_anchor
    # compare a proof's size with this one by `!=`, under which a signed `true` is 1 and
    # `7.0` is 7, so until 2026-10-15 a proof was included under either head. The rule is
    # verify_log_consistency's, and it now holds for every caller.
    size = sth.get("tree_size")
    if not _signed_count(size):
        v["note"] = "tree_size is not an integer from 0 to 2**53 - 1"
        return v
    alg, pk_hex, sig_hex = sth.get("algorithm"), sth.get("public_key_hex"), sth.get("signature_hex")
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder STH -- not authenticatable offline"
        return v
    try:
        sig, pk = _unhex(sig_hex), _unhex(pk_hex)
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    digest = _canonical_digest(_sth_canonical, sth)
    ok, ran, note = _two_witness_verify(digest, sig, pk, alg)
    v["witnesses"] = ran
    if ok is None:
        v["note"] = note
        return v
    v["sth_authentic"] = bool(ok)
    if not ok:
        v["note"] = note or "STH signature is invalid"
    if issuer_key is not None:
        v["issuer_matches"] = _same_hex(pk_hex, issuer_key)
    return v


def verify_log_consistency(old_sth, new_sth, proof, issuer_key=None):
    """Decide whether new_sth is an append-only extension of old_sth (P3.3), using a
    consistency proof. Both STHs must be authentic and signed by `issuer_key` (the log key
    the caller names; with none, nothing is consistent); the newer tree must be at least as
    large; and the proof must show the older head is a prefix of the newer. Returns
    {consistent, fork, note}. fork=True means the log rewrote or dropped history -- the
    tampering a monitor exists to catch."""
    ov = verify_sth(old_sth, issuer_key=issuer_key)
    nv = verify_sth(new_sth, issuer_key=issuer_key)
    if not (ov["sth_authentic"] and nv["sth_authentic"]):
        return {"consistent": False, "fork": False,
                "note": "an STH is not authentic (%s)" % (nv if ov["sth_authentic"] else ov)["note"]}
    if issuer_key is None:
        return {"consistent": False, "fork": False,
                "note": "no log key was named: both heads must be signed by a log key the caller names"}
    if not (ov["issuer_matches"] and nv["issuer_matches"]):
        return {"consistent": False, "fork": False, "note": "an STH is not signed by the expected log key"}
    if (old_sth.get("log_id") != new_sth.get("log_id")):
        return {"consistent": False, "fork": False, "note": "the STHs are from different logs"}
    m, n = old_sth.get("tree_size"), new_sth.get("tree_size")
    # `isinstance(True, int)` is True in Python, so a bool walked past this guard and then
    # behaved as 1. Signed heads are not out of reach of the adversary here: the whole point
    # of a consistency proof is to catch a log that REWRITES its own history, so the log can
    # sign. A head carrying `"tree_size": true`, offered with a real 1->5 consistency proof
    # and the real one-entry root, satisfied every other part of this verdict and was
    # reported as an append-only extension. This is the same reason `_finite` refuses bools.
    if not _signed_count(m) or not _signed_count(n):
        return {"consistent": False, "fork": False, "note": "a tree_size is missing or invalid"}
    if n < m:
        return {"consistent": False, "fork": True,
                "note": "the newer STH is SMALLER (tree shrank from %d to %d) -- a rewrite" % (m, n)}
    try:
        root1, root2 = _unhex(old_sth["root_hash_hex"]), _unhex(new_sth["root_hash_hex"])
        pf = [_unhex(h) for h in (proof or [])]
    except (ValueError, TypeError, KeyError):
        return {"consistent": False, "fork": False, "note": "root_hash_hex or proof is not valid hex"}
    if m == n:
        ok = root1 == root2
        return {"consistent": ok, "fork": not ok,
                "note": "same size; heads %s" % ("match" if ok else "DIFFER -- a fork at size %d" % m)}
    if verify_consistency(m, n, root1, root2, pf):
        return {"consistent": True, "fork": False, "note": "append-only from %d to %d" % (m, n)}
    return {"consistent": False, "fork": True,
            "note": "consistency proof FAILED: the size-%d head is not a prefix of the size-%d head "
                    "-- the log rewrote history" % (m, n)}


# ---------------------------------------------------------------------------
# P3.3b: witness cosignatures, and the proof of a split view.
#
# A single monitor catches a log that REWRITES its own history (the old head it cached is
# no longer a prefix of the new one). It cannot, alone, catch a SPLIT VIEW: a log that
# shows one head to one observer and a different head at the same size to another, each
# internally consistent. Two defences, both here and both verified offline:
#
#   - Witness cosignatures. An independent witness cosigns a head with its OWN key only
#     when that head is consistent with the last head it cosigned. A relying party requires
#     a head to carry cosignatures from at least K distinct trusted witnesses, so a split
#     view needs K witnesses to equivocate, not just the log.
#   - The equivocation proof. Two Signed Tree Heads for one log, both validly signed by the
#     log key, at the same size with different roots, ARE a non-repudiable proof the log
#     signed two histories. It is what two gossiping observers produce the moment they
#     compare the heads they were shown.
# ---------------------------------------------------------------------------
_COSIGNATURE_FORMAT = "polaris-transparency-cosignature/1"


def _cosignature_canonical(cosig):
    """The canonical bytes a witness signs to cosign a log head. MUST match the witness's
    signer: sorted-keys compact JSON of exactly these fields."""
    statement = {k: cosig.get(k) for k in ("format", "log_id", "tree_size", "root_hash_hex")}
    return _canonical_json(statement)


def verify_cosignature(cosig, witness_key=None):
    """Verify a witness cosignature over a log head (P3.3b): the signature over
    SHA3-256(canonical) with two witnesses, and (with witness_key) that it is from the
    expected witness. Returns a verdict dict."""
    # An unsigned `anchor` is attacker-writable by design, and `verify_witnessed_checkpoint`
    # calls this for every element of the `cosignatures` list it carries. One string in that
    # list raised AttributeError out of `verify_timestamp_anchor`, whose docstring ends
    # "Total on hostile input." The sibling Python SDK already guards this exact spot.
    if not isinstance(cosig, dict):
        cosig = {}
    v = {"cosignature_authentic": False, "log_id": cosig.get("log_id"),
         "tree_size": cosig.get("tree_size"), "root_hash_hex": cosig.get("root_hash_hex"),
         "witness": cosig.get("public_key_hex"), "witness_matches": None, "witnesses": [], "note": None}
    if cosig.get("format") != _COSIGNATURE_FORMAT:
        v["note"] = "not a %s" % _COSIGNATURE_FORMAT
        return v
    # The size is a signed count, read as verify_sth reads a head's. Read only where a
    # cosignature was counted over a head, a cosignature checked here alone was authentic at
    # `true`, `1.0` or 2**53 (until 2026-10-21).
    if not _signed_count(cosig.get("tree_size")):
        v["note"] = "the cosignature's tree_size is not an integer from 0 to 2**53 - 1"
        return v
    alg, pk_hex, sig_hex = cosig.get("algorithm"), cosig.get("public_key_hex"), cosig.get("signature_hex")
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder cosignature -- not authenticatable offline"
        return v
    try:
        sig, pk = _unhex(sig_hex), _unhex(pk_hex)
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    digest = _canonical_digest(_cosignature_canonical, cosig)
    ok, ran, note = _two_witness_verify(digest, sig, pk, alg)
    v["witnesses"] = ran
    if ok is None:
        v["note"] = note
        return v
    v["cosignature_authentic"] = bool(ok)
    if not ok:
        v["note"] = note or "cosignature signature is invalid"
    if witness_key is not None:
        v["witness_matches"] = _same_hex(pk_hex, witness_key)
    return v


def verify_witnessed_checkpoint(sth, cosignatures, trusted_witnesses, threshold=1, issuer_key=None):
    """Decide whether a log head carries enough independent witnessing to resist a split
    view (P3.3b): the STH is log-authentic AND at least `threshold` DISTINCT trusted
    witnesses have cosigned this exact head (same log_id, tree_size, root_hash). Returns
    {witnessed, cosigner_count, note}."""
    # A threshold is a whole number of witnesses, at least one: -1 was met by no cosignature at
    # all, and a string raised (2026-09-30).
    if not _finite(threshold) or not float(threshold).is_integer() or threshold < 1:
        return {"witnessed": False, "cosigner_count": 0,
                "note": "the witness threshold must be a whole number of at least 1, got %r" % (threshold,)}
    sv = verify_sth(sth, issuer_key=issuer_key)
    if not sv["sth_authentic"]:
        return {"witnessed": False, "cosigner_count": 0, "note": "the STH is not log-authentic"}
    if issuer_key is not None and sv["issuer_matches"] is False:
        return {"witnessed": False, "cosigner_count": 0, "note": "the STH is not signed by the expected log key"}
    trusted = {_hex_text(t) for t in (trusted_witnesses or [])}
    seen = set()
    # A list, or nothing witnessed: `True` raised TypeError out of verify_timestamp_anchor,
    # which says it is total on hostile input (2026-09-28).
    for c in (cosignatures if isinstance(cosignatures, list) else []):
        cv = verify_cosignature(c)
        if not cv["cosignature_authentic"]:
            continue
        # verify_cosignature has read the size as a signed count: by `==` alone a witness's
        # signed `true` was the size 1, and `1.0` was 1, so either counted toward the threshold
        # where the TypeScript SDK counts neither (until 2026-10-21).
        if (c.get("log_id") == sth.get("log_id") and c.get("tree_size") == sth.get("tree_size")
                and _same_hex(c.get("root_hash_hex"), sth.get("root_hash_hex"))):
            w = _hex_text(c.get("public_key_hex"))
            if w is not None and w in trusted:
                seen.add(w)
    n = len(seen)
    ok = n >= threshold
    return {"witnessed": ok, "cosigner_count": n,
            "note": ("%d distinct trusted witness cosignature(s) over this head (threshold %d)" % (n, threshold))
                    if ok else ("only %d trusted witness cosignature(s), need %d" % (n, threshold))}


def verify_equivocation(sth_a, sth_b, log_key):
    """Given two Signed Tree Heads for one log, decide whether they are a PROVEN
    equivocation -- non-repudiable evidence the log signed two conflicting histories
    (P3.3b). Proven iff both are validly signed by `log_key`, carry the same log_id, and
    conflict: the same tree_size with a DIFFERENT root_hash. This is the split view a lone
    monitor cannot catch and two gossiping observers can. Returns {proven, note}."""
    a = verify_sth(sth_a, issuer_key=log_key)
    b = verify_sth(sth_b, issuer_key=log_key)
    if not (a["sth_authentic"] and a["issuer_matches"] and b["sth_authentic"] and b["issuer_matches"]):
        return {"proven": False, "note": "both heads must be validly signed by the log key to prove equivocation"}
    if sth_a.get("log_id") != sth_b.get("log_id"):
        return {"proven": False, "note": "the heads are for different logs"}
    if sth_a.get("tree_size") == sth_b.get("tree_size"):
        if not _same_hex(sth_a.get("root_hash_hex"), sth_b.get("root_hash_hex")):
            return {"proven": True,
                    "note": "PROVEN equivocation: the log signed two different roots at tree_size %s"
                            % sth_a.get("tree_size")}
        return {"proven": False, "note": "the two heads are identical (no equivocation)"}
    return {"proven": False,
            "note": "different sizes; consistency between them is decided by verify_log_consistency, "
                    "and equivocation there is a smaller head shown NOT to be a prefix of the larger"}


# ---------------------------------------------------------------------------
# P3.3c: external-ledger publication.
#
# Witnesses attest the heads they were shown; an external LEDGER is the complete, ordered,
# public record. The log publishes each head into an independent append-only ledger -- a
# ledger IS an append-only log, so this reuses the machinery above: publishing a head is
# appending its entry to the ledger, and the receipt is the ledger's own signed head plus
# an inclusion proof. A relying party that requires a publication receipt knows the head is
# recorded in a place the log does not control and cannot later erase, and the full set of
# published heads is publicly enumerable. Where the ledger lives -- a file bulletin, a
# public chain -- is a driver choice; this verifies the receipt whatever the backend.
# ---------------------------------------------------------------------------
_PUBLICATION_FORMAT = "polaris-transparency-publication/1"


def _publication_entry(log_id, tree_size, root_hash_hex):
    """The stable string a ledger records to publish a log head. It binds the head's full
    identity so a receipt cannot be transplanted onto a different head."""
    return "polaris-published-head/1|%s|%s|%s" % (log_id, tree_size, (root_hash_hex or "").lower())


def verify_publication(log_sth, receipt, ledger_key):
    """Verify that a log head was published to an independent append-only ledger (P3.3c).
    The receipt carries the LEDGER's own signed tree head and an inclusion proof; this
    confirms the head's entry is a leaf in the ledger and the ledger head is signed by the
    trusted ledger key. So the log cannot use a head it has not publicly committed, and the
    ledger (being append-only) cannot later drop it. Returns {published, ledger_size, note}."""
    # 2026-09-17: every one of these took an artifact straight off the wire and
    # dereferenced it with no type guard. For the fork detectors that is the whole point of
    # the function: two artifacts from two different sources, compared.
    receipt = receipt if isinstance(receipt, dict) else {}
    log_sth = log_sth if isinstance(log_sth, dict) else {}
    v = {"published": False, "ledger_size": None, "note": None}
    if receipt.get("format") != _PUBLICATION_FORMAT:
        v["note"] = "not a %s" % _PUBLICATION_FORMAT
        return v
    # Only the ledger's head goes through verify_sth here, so its size rule never reached the
    # log head's, and the entry below writes that size with "%s": a head of size `"1"` wrote the
    # integer head's entry and was published, and under a ledger that recorded the head's own
    # spelling, `true`, `1.0`, null and -1 were published too (until 2026-10-21).
    if not _signed_count(log_sth.get("tree_size")):
        v["note"] = "the log head's tree_size is not an integer from 0 to 2**53 - 1"
        return v
    # The receipt is unsigned, so its size is read as an inclusion proof's is: by `!=` alone,
    # `true` was the size 1. A size `_wire_int` refuses binds no head.
    try:
        receipt_size = _wire_int(receipt.get("tree_size"))
    except (ValueError, OverflowError):  # OverflowError: past a float's range, as in verify_inclusion
        receipt_size = None
    if (receipt.get("log_id") != log_sth.get("log_id")
            or receipt_size != log_sth.get("tree_size")
            or not _same_hex(receipt.get("root_hash_hex"), log_sth.get("root_hash_hex"))):
        v["note"] = "the receipt does not bind to this log head"
        return v
    ledger_sth = receipt.get("ledger_sth")
    ledger_sth = ledger_sth if isinstance(ledger_sth, dict) else {}
    lv = verify_sth(ledger_sth, issuer_key=ledger_key)
    if not lv["sth_authentic"]:
        v["note"] = "the ledger's signed head is not authentic (%s)" % lv["note"]
        return v
    if ledger_key is not None and lv["issuer_matches"] is False:
        v["note"] = "the ledger head is not signed by the trusted ledger key"
        return v
    v["ledger_size"] = ledger_sth.get("tree_size")
    entry = _publication_entry(log_sth.get("log_id"), log_sth.get("tree_size"), log_sth.get("root_hash_hex"))
    try:
        idx = _wire_int(receipt["leaf_index"])
        root = _unhex(ledger_sth["root_hash_hex"])
        proof = _wire_path(receipt.get("inclusion_proof_hex"))
    except (ValueError, TypeError, KeyError, OverflowError):
        # OverflowError: a receipt whose `leaf_index` is the bare literal `Infinity`.
        v["note"] = "the receipt's leaf_index, proof, or ledger root is malformed"
        return v
    # `tree_size` came out of an attacker-signed ledger STH and went straight into a
    # comparison inside verify_inclusion: `"1"` raised TypeError on `idx >= tree_size`. The
    # sibling call in verify_timestamp_anchor wraps this in try/except with the comment "a
    # hostile proof shape is a refusal, never a crash"; this one did not.
    ledger_size = ledger_sth.get("tree_size")
    if not _signed_count(ledger_size):
        v["note"] = "the ledger head's tree_size is not an integer from 0 to 2**53 - 1"
        return v
    if verify_inclusion(idx, ledger_size, _lh(entry), root, proof):
        v["published"] = True
        v["note"] = ("the head is recorded at index %d in ledger %r (ledger size %s)"
                     % (idx, ledger_sth.get("log_id"), ledger_sth.get("tree_size")))
    else:
        v["note"] = "the inclusion proof does not place this head in the ledger"
    return v


# --- 013: a checkpoint of the transparency logs, anchored in Bitcoin -----------------------
#
# A checkpoint is the canonical JSON of the instance's tree heads. Its SHA-256 goes to public
# OpenTimestamps calendars, which commit many digests at once in a Bitcoin transaction, and the
# proof that comes back is a path of operations from the digest to the Merkle root in a block
# header. Nothing here trusts the OpenTimestamps client, a calendar, a block explorer's JSON or
# the record that served the anchor: the proof is parsed and every operation replayed here, and
# each block header is read from the 80 raw bytes a source the caller names returned, hashed
# here, and checked against the proof of work it declares. Sources must agree byte for byte, and
# by default two are required (the caller's own node may stand alone if it says so).

_CHAIN_CHECKPOINT_FORMAT = "polaris-chain-checkpoint/1"
_CHAIN_ANCHOR_FORMAT = "polaris-chain-anchor/1"
_STH_STATEMENT = ("format", "log_id", "tree_size", "root_hash_hex", "timestamp")
_OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
_OTS_BITCOIN = bytes.fromhex("0588960d73d71901")   # BitcoinBlockHeaderAttestation
_OTS_MAX_PROOF = 64 * 1024                         # bytes; a Bitcoin proof is about 2 KiB
_OTS_MAX_MSG = 4096                                # the format's own bound on a message
_OTS_MAX_DEPTH = 256                               # the format's own bound on nesting
_BITCOIN_POW_LIMIT = 0x00000000FFFF << 208         # mainnet's easiest target (bits 0x1d00ffff)


def chain_checkpoint(heads):
    """The checkpoint bytes over a list of tree heads (013): the canonical JSON (sorted keys,
    no spaces, UTF-8) of {format, heads}, the heads in log_id order. A head is a signed tree
    head as the log serves it, so the anchor covers the instance's signature too; a head of
    only the five statement fields is a checkpoint as well (013 step 1 anchored one)."""
    heads = sorted((dict(h) for h in heads), key=lambda h: str(h.get("log_id")))
    return _canonical_json({"format": _CHAIN_CHECKPOINT_FORMAT, "heads": heads})


class _OtsReader:
    """The OpenTimestamps serialization, read from the format alone: no client code."""

    def __init__(self, data):
        self.data, self.pos = data, 0

    def take(self, n):
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError("the proof ends early")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def varuint(self):
        value, shift = 0, 0
        while True:
            b = self.take(1)[0]
            value |= (b & 0x7F) << shift
            if not b & 0x80:
                return value
            shift += 7
            if shift > 63:
                raise ValueError("a length in the proof does not fit 64 bits")

    def varbytes(self, max_len, min_len=0):
        n = self.varuint()
        if not min_len <= n <= max_len:
            raise ValueError("a field of %d bytes is outside %d..%d" % (n, min_len, max_len))
        return self.take(n)


def _ots_unary(tag):
    """The hash a unary operation tag names, or None for a tag that is not one."""
    name = {0x08: "sha256", 0x02: "sha1", 0x03: "ripemd160"}.get(tag)
    if name is None:
        return None
    return lambda msg: hashlib.new(name, msg).digest()


def _ots_walk(r, msg, depth, found):
    """Read one timestamp node for `msg`, appending (height, message) for each Bitcoin block
    attestation beneath it. Every operation is applied here as it is read."""
    if depth > _OTS_MAX_DEPTH:
        raise ValueError("the proof nests deeper than %d" % _OTS_MAX_DEPTH)

    def branch(tag):
        if tag == 0x00:
            kind = r.take(8)
            payload = _OtsReader(r.varbytes(8192))
            if kind == _OTS_BITCOIN:
                height = payload.varuint()
                if payload.pos != len(payload.data):
                    raise ValueError("a Bitcoin attestation carries bytes after its height")
                found.append((height, msg))
            return                                  # pending and other chains: not evidence here
        if tag in (0xF0, 0xF1):                     # append, prepend
            arg = r.varbytes(_OTS_MAX_MSG, min_len=1)
            nxt = msg + arg if tag == 0xF0 else arg + msg
        elif tag == 0xF2:                           # reverse (deprecated)
            nxt = msg[::-1]
        elif tag == 0xF3:                           # hexlify
            nxt = msg.hex().encode("ascii")
        else:
            fn = _ots_unary(tag)
            if fn is None:
                raise ValueError("the proof uses an operation this verifier does not know: 0x%02x" % tag)
            try:
                nxt = fn(msg)
            except ValueError:
                raise ValueError("this Python cannot compute operation 0x%02x" % tag) from None
        if len(nxt) > _OTS_MAX_MSG:
            raise ValueError("an operation's result exceeds %d bytes" % _OTS_MAX_MSG)
        _ots_walk(r, nxt, depth + 1, found)

    tag = r.take(1)[0]
    while tag == 0xFF:
        branch(r.take(1)[0])
        tag = r.take(1)[0]
    branch(tag)


def ots_bitcoin_attestations(proof, digest):
    """[(height, message)]: each Bitcoin block attestation in an OpenTimestamps proof of
    `digest` (SHA-256), with the message the path computes there, which is the block's Merkle
    root in header byte order when the proof is genuine. Raises ValueError for a proof that is
    not for this digest or does not parse; an empty list means it is still pending."""
    if not isinstance(proof, (bytes, bytearray)) or len(proof) > _OTS_MAX_PROOF:
        raise ValueError("the proof is not bytes of at most %d" % _OTS_MAX_PROOF)
    r = _OtsReader(bytes(proof))
    if r.take(len(_OTS_MAGIC)) != _OTS_MAGIC:
        raise ValueError("not an OpenTimestamps proof")
    if r.varuint() != 1:
        raise ValueError("an OpenTimestamps proof of a major version this verifier does not read")
    if r.take(1)[0] != 0x08:
        raise ValueError("the proof is not over a SHA-256 digest")
    if r.take(32) != digest:
        raise ValueError("the proof is for another digest")
    found = []
    _ots_walk(r, digest, 0, found)
    if r.pos != len(r.data):
        raise ValueError("the proof carries bytes after its timestamp")
    return found


def bitcoin_header(header_hex):
    """The fields of an 80-byte Bitcoin block header, given as hex: its hash (as explorers
    display it), the Merkle root in header byte order, its time, and whether its hash meets the
    target its own bits declare, a target no easier than mainnet allows. Raises ValueError for
    anything that is not 80 bytes of hex."""
    raw = _unhex(header_hex)
    if len(raw) != 80:
        raise ValueError("a block header is 80 bytes")
    h = hashlib.sha256(hashlib.sha256(raw).digest()).digest()
    bits = int.from_bytes(raw[72:76], "little")
    exponent, mantissa = bits >> 24, bits & 0x007FFFFF
    target = mantissa >> 8 * (3 - exponent) if exponent <= 3 else mantissa << 8 * (exponent - 3)
    pow_ok = (not bits & 0x00800000 and 0 < target <= _BITCOIN_POW_LIMIT
              and int.from_bytes(h, "little") <= target)
    return {"block_hash": h[::-1].hex(), "merkle_root": raw[36:68],
            "time": int.from_bytes(raw[68:72], "little"), "pow_ok": pow_ok}


def _checkpoint_heads(text):
    """The heads of a checkpoint given as text, or (None, why). The text must be exactly the
    canonical bytes, so the heads read back are the ones that were hashed."""
    try:
        doc = _json_loads(text)
    except ValueError:
        return None, "the checkpoint is not JSON"
    if not isinstance(doc, dict) or doc.get("format") != _CHAIN_CHECKPOINT_FORMAT:
        return None, "the checkpoint is not a %s" % _CHAIN_CHECKPOINT_FORMAT
    heads = doc.get("heads")
    if not isinstance(heads, list) or not heads or not all(isinstance(h, dict) for h in heads):
        return None, "the checkpoint lists no heads"
    if chain_checkpoint(heads) != text.encode("utf-8") or set(doc) != {"format", "heads"}:
        return None, "the checkpoint is not in canonical form"
    out = []
    for h in heads:
        if (h.get("format") != _STH_FORMAT or not isinstance(h.get("log_id"), str)
                or not _safe_int(h.get("tree_size")) or h["tree_size"] < 0
                or _hex_text(h.get("root_hash_hex")) is None or not isinstance(h.get("timestamp"), str)):
            return None, "a head in the checkpoint is not a tree-head statement"
        # The algorithm a head names when it carries a signature: reported, not verified here
        # (verify_sth decides a head's signature against the log key).
        alg = h.get("algorithm") if isinstance(h.get("signature_hex"), str) else None
        out.append({"log_id": h["log_id"], "tree_size": h["tree_size"],
                    "root_hash_hex": h["root_hash_hex"], "timestamp": h["timestamp"],
                    "signature_algorithm": alg if isinstance(alg, str) else None})
    if len({h["log_id"] for h in out}) != len(out):
        return None, "the checkpoint names one log twice"
    return out, None


def chain_anchor_heights(anchor):
    """The block heights an anchor's proof attests, so a caller knows which headers to read
    before calling verify_chain_anchor. Empty when the anchor cannot be read or is pending."""
    try:
        data = anchor["checkpoint"].encode("utf-8")
        found = ots_bitcoin_attestations(_unhex(anchor["proof_hex"]), hashlib.sha256(data).digest())
    except (KeyError, TypeError, ValueError, AttributeError):
        return []
    return sorted({height for height, _ in found})


def verify_chain_anchor(anchor, headers_by_source, min_sources=2):
    """Decide whether an anchor's checkpoint is committed in a Bitcoin block (013).

    `anchor` is a polaris-chain-anchor/1 object: the checkpoint text and the OpenTimestamps
    proof as hex (any block fields it also carries are not read). `headers_by_source` maps each
    source the caller chose to {height: header hex} as that source returned it. The anchor holds
    when, for a height the proof attests, at least `min_sources` sources returned the same
    header, that header meets its declared proof of work, and its Merkle root is what the path
    computes. Any two sources disagreeing about a header is a refusal, not a vote. The earliest
    such block is reported. Returns {anchored, block_height, block_hash, block_time, sources,
    heads, checkpoint_sha256, note}."""
    anchor = anchor if isinstance(anchor, dict) else {}
    v = {"anchored": False, "block_height": None, "block_hash": None, "block_time": None,
         "sources": [], "heads": [], "checkpoint_sha256": None, "note": None}
    if anchor.get("format") != _CHAIN_ANCHOR_FORMAT:
        v["note"] = "not a %s" % _CHAIN_ANCHOR_FORMAT
        return v
    text = anchor.get("checkpoint")
    if not isinstance(text, str):
        v["note"] = "the anchor carries no checkpoint text"
        return v
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    v["checkpoint_sha256"] = digest.hex()
    if "checkpoint_sha256" in anchor and not _same_hex(anchor["checkpoint_sha256"], digest.hex()):
        v["note"] = "the anchor's checkpoint_sha256 is not the digest of its checkpoint"
        return v
    heads, why = _checkpoint_heads(text)
    if heads is None:
        v["note"] = why
        return v
    v["heads"] = heads
    try:
        found = ots_bitcoin_attestations(_unhex(anchor.get("proof_hex")), digest)
    except (TypeError, ValueError) as exc:
        v["note"] = "the proof does not open: %s" % exc
        return v
    if not found:
        v["note"] = "pending: no Bitcoin block holds this checkpoint yet"
        return v
    if not isinstance(headers_by_source, dict):
        headers_by_source = {}
    if not _safe_int(min_sources) or min_sources < 1:
        v["note"] = "min_sources must be a positive integer"
        return v
    misses = []
    for height, msg in sorted(found, key=lambda f: f[0]):
        seen = {}
        for source, headers in sorted(headers_by_source.items(), key=lambda s: str(s[0])):
            # A height key may be an integer or, from a JSON file, its decimal text.
            hx = headers.get(height, headers.get(str(height))) if isinstance(headers, dict) else None
            if hx is not None:
                seen[source] = hx.lower() if isinstance(hx, str) else hx
        if len({repr(x) for x in seen.values()}) > 1:
            v["note"] = "the sources disagree about block %d: %s" % (height, ", ".join(sorted(map(str, seen))))
            return v
        if len(seen) < min_sources:
            misses.append("block %d: %d of %d sources" % (height, len(seen), min_sources))
            continue
        try:
            header = bitcoin_header(next(iter(seen.values())))
        except (TypeError, ValueError) as exc:
            v["note"] = "the header for block %d is malformed: %s" % (height, exc)
            return v
        if not header["pow_ok"]:
            v["note"] = "the header for block %d does not meet its proof of work" % height
            return v
        if header["merkle_root"] != msg:
            v["note"] = ("block %d's Merkle root is %s; the proof computes %s"
                         % (height, header["merkle_root"][::-1].hex(), msg[::-1].hex()))
            return v
        v.update(anchored=True, block_height=height, block_hash=header["block_hash"],
                 block_time=header["time"], sources=sorted(map(str, seen)),
                 note="in Bitcoin block %d, read from %d source(s)" % (height, len(seen)))
        return v
    v["note"] = "too few sources for any attested block (%s)" % "; ".join(misses)
    return v


def _pack_exit(verdict, signature_only):
    """The exit status for a pack verification, as one rule in one place.

        0  the signature verified AND either issuer trust was evaluated and held, or the
           caller explicitly asked for signature-only
        2  abstain: the signature did not verify, the key is not in the trust root, or no
           trust root was given and the caller did not say that was deliberate

    2 is the tool's existing "abstain" code (see the accept/abstain mapping on the stapled
    path); this reuses it rather than minting a third meaning for a third state.

    The case this exists for: before 2026-09-17, `issuer_trusted in (None, True)` collapsed
    "checked, and it is trusted" together with "nobody asked me to check", so a credential
    signed by any key at all exited 0. Measured in lab/interop/verifier_trust_default.py.
    """
    if not verdict.get("signature_valid"):
        return 2
    if verdict.get("issuer_trusted") is False:
        return 2
    if verdict.get("issuer_trusted") is None and not signature_only:
        print("abstain: the signature is genuine, but no --issuer-anchor was given, so "
              "nothing here establishes that the key belongs to an issuer you trust. A "
              "genuine signature is not a trusted issuer. Pass --issuer-anchor to decide "
              "it, or --signature-only to say that cryptographic validity alone is the "
              "question you are asking.", file=sys.stderr)
        return 2
    return 0


def _load_anchor(path):
    with open(path) as f:
        data = _json_loads(f.read())
    if isinstance(data, list):
        return [str(x) for x in data]
    if not isinstance(data, dict):
        # `null` or a number reached `key in data` and raised TypeError, which the presentation
        # and grant paths did not catch: a traceback and exit 1 where the table says 3.
        raise ValueError("anchor file must be a list of hex keys or carry a 'public_keys_hex' list")
    for key in ("public_keys_hex", "public_key_hex", "anchors", "keys"):
        if key in data:
            v = data[key]
            return [str(x) for x in (v if isinstance(v, list) else [v])]
    raise ValueError("anchor file must be a list of hex keys or carry a "
                     "'public_keys_hex' list")


# --- P8.6: the wallet protocol surface -- offline presentation and QR/NFC framing ------------
#
# A presentation is the UNSIGNED wrapper a holder hands a verifier: the issuer-signed
# credential (the authenticity pack), optionally a stapled issuer-signed status assertion
# (P3.6) so authorization is decidable OFFLINE, optionally a ZK membership proof, the context
# and disclosure level, and an opaque presentation code. Its authenticity lives in the signed
# objects inside it, never in the wrapper. For QR/NFC transfer the wrapper is compressed,
# base64url-encoded and split into digest-tied frames (polaris-qr/1); a receiver rejects mixed,
# missing or altered frames before it ever parses the payload.
_PRESENTATION_FORMAT = "polaris-presentation/1"

# P9.4: the pairwise handle. The domain tag is inside the hash so a handle cannot be
# confused with any other SHA3-256 value in the protocol, and so a future construction
# can be told apart from this one by its tag rather than by its length.
#: The whitespace a pairwise handle or a nullifier is trimmed of: ASCII only. `strip()` also
#: removed a file separator and other Unicode spaces, and JavaScript's `trim()` a byte-order mark,
#: so one scope gave two handles (2026-10-01).
_ASCII_WS = " \t\n\r\x0b\x0c"
_PAIRWISE_TAG = "polaris-pairwise/1"


def pairwise_handle(holder_public_key_hex, verifier_scope):
    """The per-verifier handle a relying party should key its records by.

    `SHA3-256("polaris-pairwise/1|" || holder_public_key_hex || "|" || verifier_scope)`.

    The holder computes it and the verifier RECOMPUTES it from what it has already verified,
    so it is not something the holder can choose. In a presentation that is the holder key when
    the holder proof is `proved` (the issuer bound that key to the credential shown, and it signed
    this verifier's nonce), else the credential's own `token_value`; in an agent grant it is the
    bound holder key that signed the grant. The same value at the same verifier gives the same handle, which is what
    makes an account work; at a different verifier the handle is unrecognizable.

    What this does and does not buy, stated exactly, because the difference matters:

    A verifier that stores the handle instead of the token value cannot pool its records
    with another verifier and match people. That is the realistic threat, since it is the
    stored key that gets shared, sold, subpoenaed or breached.

    It does NOT hide the raw credential from a verifier that is looking at it. A plain
    presentation carries the token value, the issuer's signature and the holder's public
    key, each stable across verifiers, so two verifiers who deliberately keep the raw
    material can still correlate. Withholding the raw material needs the ZK path without the
    credential, where the scoped nullifier (P9.3) is the handle, once verify_zk_against_root has
    verified its proof, and the verifier sees no stable value at all.
    verify_presentation reports which of the two a given presentation gives, under
    `correlation`, rather than letting a caller assume the stronger one.

    A service that trusts more than one issuer either requires the holder proof or keeps the
    issuer beside the handle, because without the holder proof the handle is made from the
    credential's own name, which each issuer gives by itself.

    Returns None on input it cannot use, because a verifier must not silently key its
    records on the hash of an empty string, which would collide every holder into one. Text
    that has no UTF-8 encoding (an unpaired surrogate) is such input.
    """
    if not isinstance(holder_public_key_hex, str) or not holder_public_key_hex.strip(_ASCII_WS):
        return None
    if verifier_scope is None or not str(verifier_scope).strip(_ASCII_WS):
        return None
    material = "%s|%s|%s" % (_PAIRWISE_TAG, holder_public_key_hex.strip(_ASCII_WS).lower(),
                             str(verifier_scope).strip(_ASCII_WS))
    try:
        return hashlib.sha3_256(material.encode("utf-8")).hexdigest()
    except UnicodeEncodeError:   # an unpaired surrogate has no UTF-8
        return None


def handles_link(a, b):
    """Do two pairwise handles name the same holder at the same verifier?

    Exact match on lowercase hex. As with a nullifier, comparing handles ACROSS verifiers
    is meaningless: the values are uncorrelated by construction, so a False cannot be read
    as "different person". The honest answer across scopes is that you cannot tell.
    """
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return a.strip(_ASCII_WS).lower() == b.strip(_ASCII_WS).lower()
_QR_FORMAT = "polaris-qr/1"
_QR_PREFIX = "PLRS1"
QR_FRAME_BYTES = 1800   # a QR version-40 byte-mode frame holds 2953; 1800 leaves margin for any encoder


def presentation_payload(presentation):
    """The canonical bytes of a presentation for transfer (sorted keys, compact)."""
    return json.dumps(presentation if isinstance(presentation, dict) else {}, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


# v9.335: a decoder that is total on hostile input is also resource-bounded. The largest
# legitimate presentation (an ML-DSA-87 pack, a stapled assertion, a proof bundle) is well
# under 100 KiB; a compressible payload can expand a thousandfold, so the decompressor runs
# with an output limit and every bound is checked before the work it guards.
_QR_MAX_FRAMES = 9999                     # the format's four-digit index
_QR_MAX_COMPRESSED = 512 * 1024           # bytes of compressed payload (base64 adds a third)
_QR_MAX_DECOMPRESSED = 2 * 1024 * 1024    # bytes after inflation


def encode_presentation_frames(presentation, frame_bytes=QR_FRAME_BYTES):
    """Split a presentation into polaris-qr/1 frames: PLRS1/<total>/<index>/<sha3-256 of the
    payload>/<chunk>, where the payload is base64url(zlib(canonical JSON)). Every frame names
    the payload digest, so a receiver ties frames of one transfer together and detects any
    altered chunk after reassembly. No frame exceeds frame_bytes."""
    import base64
    import zlib
    payload = base64.urlsafe_b64encode(zlib.compress(presentation_payload(presentation), 9)).rstrip(b"=").decode("ascii")
    digest = hashlib.sha3_256(payload.encode("ascii")).hexdigest()
    head = len("%s/%d/%d/%s/" % (_QR_PREFIX, 9999, 9999, digest))
    chunk = max(16, int(frame_bytes) - head)
    chunks = [payload[i:i + chunk] for i in range(0, len(payload), chunk)] or [""]
    return ["%s/%d/%d/%s/%s" % (_QR_PREFIX, len(chunks), i, digest, c) for i, c in enumerate(chunks)]


def decode_presentation_frames(frames):
    """Reassemble polaris-qr/1 frames (any order, duplicates tolerated) into a presentation.
    Returns (presentation, None) or (None, reason). Total: hostile input yields a reason,
    never a crash; mixed transfers, a missing frame, and an altered chunk are all refused."""
    import base64
    import zlib
    if not isinstance(frames, (list, tuple)):
        return None, "frames must be a list of strings"
    if len(frames) > 2 * _QR_MAX_FRAMES:
        return None, "too many frames (the format carries at most %d)" % _QR_MAX_FRAMES
    parts, total, digest, size = {}, None, None, 0
    for f in frames:
        if not isinstance(f, str):
            return None, "a frame is not a string"
        size += len(f)
        if size > _QR_MAX_COMPRESSED * 4 // 3 + 128 * _QR_MAX_FRAMES:
            return None, "payload exceeds the compressed-size bound (%d bytes)" % _QR_MAX_COMPRESSED
        bits = f.strip().split("/", 4)
        if len(bits) != 5 or bits[0] != _QR_PREFIX:
            return None, "not a %s frame" % _QR_FORMAT
        try:
            t, i = int(bits[1]), int(bits[2])
        except ValueError:
            return None, "malformed frame header"
        if total is None:
            total, digest = t, bits[3]
        if t != total or bits[3] != digest:
            return None, "frames from different transfers were mixed"
        if not (0 < total <= _QR_MAX_FRAMES and 0 <= i < total):
            return None, "frame index out of range"
        if i in parts and parts[i] != bits[4]:
            return None, "conflicting duplicate frame"
        parts[i] = bits[4]
    if total is None:
        return None, "no frames"
    missing = [i for i in range(total) if i not in parts]
    if missing:
        return None, "missing frame(s) %s" % missing
    payload = "".join(parts[i] for i in range(total))
    if len(payload) > _QR_MAX_COMPRESSED * 4 // 3 + 4:
        return None, "payload exceeds the compressed-size bound (%d bytes)" % _QR_MAX_COMPRESSED
    # 2026-09-17: this line sat OUTSIDE the try below, so a non-ASCII character in a frame
    # raised UnicodeEncodeError out of a function whose docstring says "Total: hostile input
    # yields a reason, never a crash". A QR or NFC payload is exactly where a stray byte
    # arrives. The CLI happened to survive because UnicodeEncodeError subclasses ValueError,
    # and then printed the wrong diagnosis; a library caller got the raise.
    try:
        payload_bytes = payload.encode("ascii")
    except UnicodeEncodeError:
        return None, "a frame carries a non-ASCII character; the payload is base64url only"
    if hashlib.sha3_256(payload_bytes).hexdigest() != digest:
        return None, "payload digest mismatch (a frame was altered)"
    try:
        data = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        if len(data) > _QR_MAX_COMPRESSED:
            return None, "payload exceeds the compressed-size bound (%d bytes)" % _QR_MAX_COMPRESSED
        d = zlib.decompressobj()
        raw = d.decompress(data, _QR_MAX_DECOMPRESSED)
        if d.unconsumed_tail or not d.eof:
            return None, "payload exceeds the decompressed-size bound (%d bytes): refused before inflating further" % _QR_MAX_DECOMPRESSED
        obj = _json_loads(raw.decode("utf-8"))
    except Exception as e:  # noqa: BLE001 -- any decoding failure (incl. recursion depth) is a clean refusal
        return None, "undecodable payload: %s" % type(e).__name__
    if not isinstance(obj, dict) or obj.get("format") != _PRESENTATION_FORMAT:
        return None, "not a %s" % _PRESENTATION_FORMAT
    return obj, None


_EPOCH_LEAVES_FORMAT = "polaris-epoch-leaves/1"        # P9.2 (v9.350)


def _epoch_leaves_canonical(b):
    """The bytes an authority signs for a published anonymity set (P9.2). MUST match app.py's
    _epoch_leaves_statement; the canonical oracle pins the pair."""
    if not isinstance(b, dict):
        b = {}
    statement = {k: b.get(k) for k in
                 ("format", "authority", "epoch_id", "context_id", "merkle_root",
                  "leaf_count", "leaves_root_hex", "issued_at", "expires_at", "algorithm")}
    return _canonical_json(statement)


def _leaves_root(leaves):
    """The commitment over a leaf set: SHA3-256 of the sorted, newline-joined hexes. The same
    construction the revocation feed uses, so it is checkable with SHA3-256 alone."""
    uniq = sorted({str(x).lower() for x in (leaves or [])})
    return hashlib.sha3_256("\n".join(uniq).encode("utf-8")).hexdigest()


def verify_epoch_leaves(bundle, now=None, max_window_seconds=None, anchor_keys=None,
                        epoch_checkpoint=None):
    """Verify OFFLINE that a published anonymity set is authentic and complete (P9.2).

    A holder needs the epoch's leaf set to prove membership on their OWN device: the set is
    the anonymity set, and a set only its issuer holds is not one. This checks the authority's
    signature over the statement, that the leaves riding beside it match the committed
    leaves_root_hex, that the count agrees, freshness, and, with an epoch checkpoint, that the
    bundle describes the same epoch root the authority published there. The checkpoint must
    verify first, its format and its signature, under the bundle's key or one of `anchor_keys`;
    for one that does not, `epoch_matches` is None and the note says why.

    It deliberately does NOT recompute the Poseidon Merkle root: that needs the proving
    library, and a verifier that required it would not be standalone. The commitment is
    SHA3-256 over the set, so the leaves are tamper-evident in any language."""
    v = {"leaves_authentic": False, "fresh": None, "issuer_trusted": None,
         "commitment_matches": None, "count_matches": None, "epoch_matches": None,
         "leaf_count": None, "witnesses": [], "note": None}
    if not isinstance(bundle, dict) or bundle.get("format") != _EPOCH_LEAVES_FORMAT:
        v["note"] = "not a %s" % _EPOCH_LEAVES_FORMAT
        return v
    alg, pk_hex, sig_hex = bundle.get("algorithm"), bundle.get("public_key_hex"), bundle.get("signature_hex")
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder bundle -- not authenticatable offline"
        return v
    try:
        sig, pk = _unhex(sig_hex), _unhex(pk_hex)
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    ok, ran, note = _two_witness_verify(_canonical_digest(_epoch_leaves_canonical, bundle), sig, pk, alg)
    v["witnesses"] = ran
    if ok is None:
        v["note"] = note
        return v
    if not ok:
        v["note"] = note or "the bundle signature is invalid"
        return v
    # The commitment must match the published set, and a mismatch is a REFUSAL, not a note.
    # A caller who read `leaves_authentic: true` would take all_leaves_hex as the anonymity
    # set, and member_index would place the holder inside a crowd that does not exist: an
    # attacker who swaps every member but one leaves the signature genuine and the holder
    # believing they are hidden. That is anonymity-set poisoning, and it defeats the entire
    # purpose of the bundle. verify_revocation_feed refuses the same shape of tamper for the
    # same reason, and these two must not disagree about what a broken commitment means.
    leaves = bundle.get("all_leaves_hex")
    hex_ok = _leaves_are_hex(leaves)
    leaves = leaves if isinstance(leaves, list) else []
    v["leaf_count"] = len(leaves)
    v["commitment_matches"] = (hex_ok and _leaves_root(leaves) == _hex_text(bundle.get("leaves_root_hex")))
    # An integer, not a boolean: `True == 1` read `"leaf_count": true` as one leaf, which the
    # TypeScript SDK's `===` refuses (2026-09-30).
    v["count_matches"] = (_signed_count(bundle.get("leaf_count")) and len(leaves) == bundle.get("leaf_count"))
    if not v["commitment_matches"]:
        v["note"] = "the published leaves do not match the committed leaves_root_hex"
        return v
    if not v["count_matches"]:
        v["note"] = "the published leaf count does not match the signed one"
        return v
    v["leaves_authentic"] = True
    _verify_window(bundle, v, now, max_window_seconds)
    anchors = None if anchor_keys is None else {_hex_text(a) for a in anchor_keys}
    if anchors is not None:
        v["issuer_trusted"] = _hex_in(pk_hex, anchors)
    if isinstance(epoch_checkpoint, dict):
        # A checkpoint is the authority's published word only once it verifies, under the key that
        # signed the bundle or a key the caller trusts. Before this change any dict's root was compared
        # here, so a dict of another format with a signature of 00, or a bare {merkle_root}, matched.
        cv = verify_epoch_checkpoint(epoch_checkpoint)
        epoch = epoch_checkpoint.get("epoch")
        if not cv["checkpoint_authentic"]:
            v["note"] = ("the epoch checkpoint does not verify (%s), so the bundle was not compared with it"
                         % (cv["note"] or "its signature is invalid"))
        elif not _hex_in(epoch_checkpoint.get("public_key_hex"), {_hex_text(pk_hex)} | (anchors or set())):
            v["note"] = ("the epoch checkpoint is signed by neither the bundle's key nor a trust anchor, so "
                         "the bundle was not compared with it")
        else:
            v["epoch_matches"] = _same_hex(bundle.get("merkle_root"),
                                           epoch.get("root_hex") if isinstance(epoch, dict) else None)
            if v["epoch_matches"] is False:
                v["note"] = "the bundle names a different epoch root than the published checkpoint"
    return v


def member_index(bundle, leaf_seed_hex):
    """Where is this holder's leaf in the published set (P9.2)? Returns an index or None.

    The holder computes their own leaf seed from data only they hold and looks it up HERE, on
    their own device. The issuer is never asked, so it never learns which member is proving."""
    leaves = bundle.get("all_leaves_hex") if isinstance(bundle, dict) else None
    if not isinstance(leaves, list):
        return None
    target = str(leaf_seed_hex or "").lower()
    for i, x in enumerate(leaves):
        if str(x).lower() == target:
            return i
    return None


_HOLDER_BINDING_FORMAT = "polaris-holder-binding/1"    # P9.1 (v9.349)
_HOLDER_PROOF_FORMAT = "polaris-holder-proof/1"


def _holder_binding_canonical(b):
    """The bytes the ISSUER signs for a holder key binding (P9.1). MUST match app.py's
    _holder_binding_statement; the canonical oracle pins the pair."""
    if not isinstance(b, dict):
        b = {}
    statement = {k: b.get(k) for k in
                 ("format", "token_value", "holder_public_key_hex", "holder_algorithm",
                  "bound_at", "status", "issued_at", "expires_at", "algorithm")}
    return _canonical_json(statement)


def _holder_proof_canonical(pr):
    """The bytes the HOLDER signs to prove they hold the bound key (P9.1).

    Deliberately narrow: the credential it is about, the context it is presented in, the
    verifier's nonce (a verifier that issued another value refuses the proof), and the
    instant. It does NOT cover the presented code, so a duress presentation carrying this
    proof is byte-indistinguishable from a consenting one."""
    if not isinstance(pr, dict):
        pr = {}
    statement = {k: pr.get(k) for k in
                 ("format", "token_value", "context_id", "verifier_nonce", "issued_at", "algorithm")}
    return _canonical_json(statement)


def verify_holder_binding(binding, credential=None, now=None, max_window_seconds=None, anchor_keys=None):
    """Verify OFFLINE that an ISSUER bound a holder public key to a credential (P9.1): the
    issuer's signature over the canonical statement, freshness, the binding's status, and
    (with `credential`) that it is about THIS credential and signed by the same issuer key.
    Total on hostile input."""
    v = {"binding_authentic": False, "fresh": None, "issuer_trusted": None, "bound_to_credential": None,
         "status": None, "holder_public_key_hex": None, "holder_algorithm": None,
         "witnesses": [], "note": None}
    if not isinstance(binding, dict) or binding.get("format") != _HOLDER_BINDING_FORMAT:
        v["note"] = "not a %s" % _HOLDER_BINDING_FORMAT
        return v
    v["status"] = binding.get("status")
    v["holder_public_key_hex"] = binding.get("holder_public_key_hex")
    v["holder_algorithm"] = binding.get("holder_algorithm")
    alg, pk_hex, sig_hex = binding.get("algorithm"), binding.get("public_key_hex"), binding.get("signature_hex")
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder binding -- not authenticatable offline"
        return v
    try:
        sig, pk = _unhex(sig_hex), _unhex(pk_hex)
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    ok, ran, note = _two_witness_verify(_canonical_digest(_holder_binding_canonical, binding), sig, pk, alg)
    v["witnesses"] = ran
    if ok is None:
        v["note"] = note
        return v
    v["binding_authentic"] = bool(ok)
    if not ok:
        v["note"] = note or "the binding signature is invalid"
        return v
    _verify_window(binding, v, now, max_window_seconds)
    if anchor_keys is not None:
        v["issuer_trusted"] = _hex_in(pk_hex, {_hex_text(a) for a in anchor_keys})
    if isinstance(credential, dict):
        v["bound_to_credential"] = (
            _wire_text_equal(binding.get("token_value"), credential.get("token_value"))
            and _same_hex(pk_hex, credential.get("public_key_hex")))
        if not v["bound_to_credential"]:
            v["note"] = "the binding is not about this credential, or not signed by its issuer key"
    return v


def verify_holder_proof(proof, binding=None, expected_nonce=None, expected_context=None,
                        now=None, max_age_seconds=300):
    """Verify OFFLINE that the party presenting a credential HOLDS the key its issuer bound
    to it (P9.1): the holder's signature over the canonical statement, and, with `binding`,
    that the signing key is the bound one and the binding is active.

    `expected_nonce` is the value the verifier issued for this presentation; a proof that
    names another value does not match (`nonce_matches`). `max_age_seconds` bounds how
    old a proof may be. Total on hostile input."""
    v = {"proof_authentic": False, "key_matches_binding": None, "nonce_matches": None,
         "context_matches": None, "fresh": None, "witnesses": [], "note": None}
    if not isinstance(proof, dict) or proof.get("format") != _HOLDER_PROOF_FORMAT:
        v["note"] = "not a %s" % _HOLDER_PROOF_FORMAT
        return v
    alg, pk_hex, sig_hex = proof.get("algorithm"), proof.get("public_key_hex"), proof.get("signature_hex")
    if alg == _PLACEHOLDER or not pk_hex:
        v["note"] = "placeholder holder proof -- not authenticatable offline"
        return v
    try:
        sig, pk = _unhex(sig_hex), _unhex(pk_hex)
    except (ValueError, TypeError):
        v["note"] = "signature_hex/public_key_hex are not valid hex"
        return v
    ok, ran, note = _two_witness_verify(_canonical_digest(_holder_proof_canonical, proof), sig, pk, alg)
    v["witnesses"] = ran
    if ok is None:
        v["note"] = note
        return v
    v["proof_authentic"] = bool(ok)
    if not ok:
        v["note"] = note or "the holder proof signature is invalid"
        return v
    # A nonce and a context read as the TypeScript SDK reads them: str() spelled true "True" and
    # 1e-05 "1e-05" where String() spells them "true" and "0.00001", and == read True as context 1
    # (2026-10-01).
    if expected_nonce is not None:
        v["nonce_matches"] = _wire_text_equal(proof.get("verifier_nonce"), expected_nonce)
    if expected_context is not None:
        v["context_matches"] = _same_id(proof.get("context_id"), expected_context)
    from datetime import timedelta
    try:
        ref = _instant(now)
    except ValueError:  # a caller's bad `now` is a refusal, not a crash
        ref = None
    try:
        issued = _parse_iso(proof.get("issued_at"))
    except Exception:  # noqa: BLE001 -- an unparseable instant is a refusal, never a crash
        issued = None
    if issued is not None and ref is not None:
        # A proof may be a minute ahead of the verifier's clock and no older than max_age.
        v["fresh"] = (issued <= ref + timedelta(seconds=60)) and ((ref - issued).total_seconds() <= int(max_age_seconds or 300))
    else:
        v["fresh"] = False
        v["note"] = "unparseable issued_at"
    if isinstance(binding, dict):
        # The proof names the credential it is about (`token_value`, inside what the holder
        # signed), and that must be the one the binding binds. Until 2026-09-30 only the key
        # was compared, so a proof a holder made for one credential passed with another
        # bound to the same holder key.
        v["key_matches_binding"] = (
            _same_hex(pk_hex, binding.get("holder_public_key_hex"))
            and _wire_text_equal(proof.get("token_value"), binding.get("token_value"))
            and _status_of(binding) == "active")
        if not v["key_matches_binding"]:
            v["note"] = ("the proof is not signed by the key the issuer bound to this credential, "
                         "is about another credential, or the binding is revoked")
    return v



# ---------------------------------------------------------------------------
# P9.8: the delegated agent grant.
#
# A person wants an agent to act for them, and the honest way to arrange that is NOT to
# hand over the credential. A credential is unbounded, non-expiring, covers everything the
# person can do, and cannot be taken back without revoking the person. A grant is the
# opposite of each: named actions, stated limits, an expiry, and a revocation handle that
# belongs to the grant alone.
#
# That last property is the one to hold on to. Revoking a grant does not revoke the human's
# credential, and it does not involve the issuer at all: the holder signs a revocation with
# the same key that signed the grant, and any service checks it offline. A person can end
# their agent's authority without asking permission from, or being observed by, the
# authority that issued their identity.
#
# The chain is five signatures deep and each link is checked separately, so a verdict says
# which one broke:
#
#   1. the ISSUER signs the credential                    (verify_pack)
#   2. the ISSUER signs the holder-key binding            (verify_holder_binding)
#   3. the HOLDER key signs the grant                     here
#   4. the HOLDER key signs a revocation, if any          here
#   5. the AGENT key signs its action against a nonce     here
#
# Link 5 matters as much as link 3: without it, a grant is a bearer token, and anyone who
# copies it in transit becomes the agent. With it, the agent must hold a key the grant names.
#
# What a service learns, stated exactly, because "the agent acts without revealing who" is
# easy to overclaim. It learns that the grant is genuine, unexpired, covers the action it is
# being asked to perform, is not revoked, and chains to a holder key an issuer bound to a
# real credential. Under a plain binding it ALSO sees that credential's token value, so the
# verdict reports `correlation` exactly as verify_presentation does: "exposed" here, and
# "bounded" only when the chain is carried by the zero-knowledge path. The grant hides the
# HUMAN from the agent's actions, not the credential from the service.
# ---------------------------------------------------------------------------

_AGENT_GRANT_FORMAT = "polaris-agent-grant/1"
_GRANT_REVOCATION_FORMAT = "polaris-grant-revocation/1"
_AGENT_PROOF_FORMAT = "polaris-agent-proof/1"


def _agent_grant_canonical(g):
    """The bytes a HOLDER signs to delegate. MUST match polaris_web/app.py's
    _agent_grant_statement; the canonical oracle pins the pair.

    `limits` and `actions` are inside the signed statement, which is the whole point: a
    grant whose limits could be edited after signing would be an unbounded grant with a
    limits field on it.
    """
    if not isinstance(g, dict):
        g = {}
    statement = {k: g.get(k) for k in
                 ("format", "grant_id", "agent_public_key_hex", "agent_algorithm", "actions",
                  "limits", "context_id", "issued_at", "expires_at", "algorithm")}
    return _canonical_json(statement)


def _grant_revocation_canonical(r):
    """The bytes a HOLDER signs to end a grant. Deliberately tiny: the grant id, the
    instant, nothing else. No reason field, and none will be added.

    A reason would be a place to record that a revocation was coerced, or was not, and a
    field that can say "this was under duress" is a field a coercer can demand be left
    empty. The revocation says the grant is over and says nothing about why."""
    if not isinstance(r, dict):
        r = {}
    statement = {k: r.get(k) for k in ("format", "grant_id", "revoked_at", "algorithm")}
    return _canonical_json(statement)


def _agent_proof_canonical(pr):
    """The bytes an AGENT signs to act. Names the grant, the action and the nonce the
    service issued, so a copy is refused wherever another nonce was issued or another
    action is asked."""
    if not isinstance(pr, dict):
        pr = {}
    statement = {k: pr.get(k) for k in
                 ("format", "grant_id", "action", "service_nonce", "issued_at", "algorithm")}
    return _canonical_json(statement)


def _signed_by(obj, canonical, key_hex, alg):
    """Two-witness signature check over a canonical statement. Returns (ok, witnesses, note)
    with ok None when no verifier is installed, so a caller abstains rather than accepting.
    A canonical of None is a statement that is not JSON."""
    if canonical is None:
        return None, [], _NOT_JSON
    try:
        sig, pk = _unhex(str(obj.get("signature_hex") or "")), _unhex(str(key_hex or ""))
    except (ValueError, TypeError):
        return None, [], "signature_hex/public_key_hex are not valid hex"
    if not _accepted_alg(alg):
        return None, [], "unknown or unaccepted signature algorithm: %r" % alg
    return _two_witness_verify(hashlib.sha3_256(canonical).digest(), sig, pk, alg)


def _verify_standalone(obj, fmt, canonical, key):
    """Check ONE delegation artifact's signature, and nothing else.

    Authenticity is not authority, and for these two artifacts the gap is the whole point. A
    revocation can be perfectly signed and still powerless, because the signer is not the
    grant's holder. A proof can be perfectly signed and still meaningless, because the key
    is not the one the grant names. `verify_agent_grant` decides those relationships; this
    decides only whether the bytes were signed by the key they claim, which is what a
    verifier needs before it can ask anything else.
    """
    v = {"authentic": False, "witnesses": [], "note": None}
    if not isinstance(obj, dict) or obj.get("format") != fmt:
        v["note"] = "not a %s" % fmt
        return v
    ok, ran, note = _signed_by(obj, _canonical_or_none(canonical, obj), obj.get("public_key_hex"), obj.get("algorithm"))
    v["witnesses"] = ran
    if ok is None:
        v["note"] = note
        return v
    v["authentic"] = bool(ok)
    if not ok:
        v["note"] = note or "the signature is invalid"
    return v


def verify_grant_revocation(revocation, now=None):
    """Is this grant revocation genuinely signed? Authenticity only.

    Whether it ENDS a particular grant is a separate question with a separate answer:
    verify_agent_grant checks that it names that grant and was signed by that grant's own
    holder. Anyone may publish a perfectly valid revocation; only the holder may end the
    grant."""
    return _verify_standalone(revocation, _GRANT_REVOCATION_FORMAT, _grant_revocation_canonical,
                              "revocation")


def verify_agent_proof(proof, now=None):
    """Is this agent proof genuinely signed? Authenticity only.

    Whether the signing key is the one the grant NAMES is checked by verify_agent_grant.
    Without that second check a copied grant would be a bearer token, since any key could
    produce a perfectly authentic proof."""
    return _verify_standalone(proof, _AGENT_PROOF_FORMAT, _agent_proof_canonical, "proof")


# ---------------------------------------------------------------------------
# P3.8: a verification RESULT as a W3C Verifiable Credential, verified.
#
# The sibling of the mdoc bridge and the same shape of claim. A general VC verifier can parse
# this document and read its validity window; it cannot verify the proof, because the
# cryptosuite is `polaris-mldsa-jcs-2026` and the registered Data Integrity suites are
# classical. Naming a registered suite to make such a verifier accept the proof would be a
# false statement about how the proof was made, on top of trading the post-quantum property.
#
# Canonicalisation is JCS (RFC 8785) over the document minus its proof, not RDF Dataset
# Canonicalization, because `-rdfc-` needs a full JSON-LD processor and this verifier must stay
# import-standalone. A verifier that could not check its own format would be worse than one
# that used a simpler canonicalisation and said so.
# ---------------------------------------------------------------------------

_VC_CRYPTOSUITE = "polaris-mldsa-jcs-2026"
_VC_TYPE = "PolarisVerificationResult"
_VC_FORBIDDEN_SUBJECT = frozenset({"token_value", "tokenValue", "token_id", "individual_id",
                                   "legal_name", "name", "date_of_birth", "birthDate",
                                   "address", "portrait"})


def _vc_canonical(document):
    """JCS-style canonical bytes of the document minus its proof. MUST match
    polaris_web/vc.py's canonical_bytes."""
    body = {k: v for k, v in document.items() if k != "proof"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def verify_verifiable_credential(document, anchor_keys=None, now=None):
    """Decide a Polaris verification-result credential OFFLINE. Total on hostile input.

    Reports what a general VC verifier can establish (`structure_valid`, `fresh`) apart from
    what only a Polaris-aware verifier can (`proof_authentic`), and states the difference in
    `verifier_interop`, so a caller cannot report a parse as a verification.
    """
    v = {"structure_valid": False, "proof_authentic": False, "fresh": None,
         "issuer_trusted": None, "subject": None, "verifier_interop": None,
         "witnesses": [], "note": None}
    if isinstance(document, (bytes, bytearray)):
        try:
            document = _json_loads(document.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            v["note"] = "the credential is not decodable JSON"
            return v
    if not isinstance(document, dict):
        v["note"] = "the credential is not an object"
        return v
    types = document.get("type")
    if not (isinstance(types, list) and "VerifiableCredential" in types and _VC_TYPE in types):
        v["note"] = "not a %s; this bridge does not borrow a standard credential type" % _VC_TYPE
        return v
    subject = document.get("credentialSubject")
    if not isinstance(subject, dict):
        v["note"] = "the credential has no subject object"
        return v
    leaked = sorted(set(subject) & _VC_FORBIDDEN_SUBJECT)
    if leaked:
        v["note"] = ("the subject carries %s: this document attests a verification RESULT, and "
                     "those are identity attributes or the correlation handle the presentation "
                     "layer bounds" % ", ".join(leaked))
        return v
    v["structure_valid"] = True
    v["subject"] = subject
    v["verifier_interop"] = ("structure and validity window only: the proof cryptosuite is "
                             "%s, which no general Data Integrity verifier knows, because the "
                             "registered suites are classical" % _VC_CRYPTOSUITE)

    proof = document.get("proof")
    if not isinstance(proof, dict):
        v["note"] = "the credential carries no proof"
        return v
    if proof.get("cryptosuite") != _VC_CRYPTOSUITE:
        v["note"] = ("unexpected cryptosuite %r; a document naming a REGISTERED suite would be "
                     "asserting something false about how its proof was made"
                     % proof.get("cryptosuite"))
        return v

    try:
        now_dt = _instant(now)
        vf, vu = _parse_iso(document["validFrom"]), _parse_iso(document["validUntil"])
        v["fresh"] = bool(vf <= now_dt < vu)
    except Exception:  # noqa: BLE001 -- an unreadable window is a refusal, never a crash
        v["fresh"] = False
        v["note"] = "the credential's validity window is not readable"

    alg = proof.get("polarisAlgorithm")
    key_hex = proof.get("polarisPublicKeyHex")
    try:
        sig = _unhex(str(proof.get("proofValue") or ""))
        pk = _unhex(str(key_hex or ""))
    except (ValueError, TypeError):
        v["note"] = "proofValue or the public key is not valid hex"
        return v
    if not _accepted_alg(alg):
        v["note"] = "unknown or unaccepted signature algorithm: %r" % alg
        return v
    ok, ran, note = _two_witness_verify(
        _canonical_digest(_vc_canonical, document), sig, pk, alg)
    v["witnesses"] = ran
    if ok is None:
        v["note"] = note
        return v
    v["proof_authentic"] = bool(ok)
    if not ok:
        v["note"] = note or "the credential proof is invalid"
        return v
    if anchor_keys is not None:
        v["issuer_trusted"] = _hex_in(key_hex, {_hex_text(a) for a in anchor_keys})
    return v


# ---------------------------------------------------------------------------
# P3.7: the ISO/IEC 18013-5 mdoc bridge, verified.
#
# A FORMAT bridge, not a trust bridge, and the verdict says so in a field rather than in a
# comment nobody reads. A reader that speaks 18013-5 can parse this document, walk its
# namespaces and verify each disclosed element against the signed Mobile Security Object,
# which is the standard's whole selective-disclosure mechanism. It cannot verify the issuer
# signature, because that signature is ML-DSA-65 (COSE algorithm -49) and the standard
# mandates ES256, ES384, ES512 or EdDSA.
#
# -49 means what RFC 9964 registers: pure ML-DSA-65, empty context, over the COSE
# Sig_structure itself (-50 the same for ML-DSA-87). So the witnesses are handed those bytes,
# under the algorithm the PROTECTED header names, and never also a digest of them: until
# 2026-10-14 this checked a signature over SHA3-256 of the structure, which no RFC 9964
# verifier accepts, and accepting both forms would give one document two meanings.
#
# That is not a gap to be closed by signing classically. Signing classically to satisfy an
# mDL reader would trade the property this system exists to have for the appearance of
# interoperability. So `structure_valid` and `digests_match` are what an off-the-shelf reader
# can establish, `issuer_authentic` is what only a Polaris-aware verifier can, and
# `reader_interop` names the difference so nobody reports the first as the third.
#
# cbor2 is a dependency of the app, not of this verifier, which must stay import-standalone.
# So the parse is done here, by hand, over the subset of CBOR an mdoc actually uses. That
# subset is small and the alternative is a detached verifier that cannot check an mdoc at all.
# ---------------------------------------------------------------------------

_MDOC_DOC_TYPE = "id.polaris.credential.1"
_MDOC_NAMESPACE = "id.polaris.1"
#: The COSE algorithm of each parameter set a COSE signature may be under (RFC 9964).
_COSE_ALGS = {"ML-DSA-65": -49, "ML-DSA-87": -50}
_MDOC_FORBIDDEN = frozenset({"token_value", "token_id", "individual_id", "legal_name",
                             "date_of_birth", "signature_hex", "public_key_hex"})


#: How deep a CBOR document may nest. `_cbor_load` recurses once per level and had no
#: counter: 996 nested arrays, 997 bytes of input, raised RecursionError out of
#: `verify_mdoc`, whose catch clause does not list it. Worse with the recursion limit raised,
#: which embedders do: measured in a subprocess, 100,000 nested arrays returned SIGSEGV, and
#: a segmentation fault is not an exception anybody can catch. 64 is deeper than any mdoc.
_CBOR_MAX_DEPTH = 64

#: How many elements one CBOR array, or pairs one map, may state, refused as the head that
#: states the count is read; and how many data items one decode may read, an item counting
#: once as its head is read (the outermost item, each element, each key and each value, and a
#: tag's content as an item of its own). The numbers polaris-oid4vp's decoder holds, written
#: here because this module imports nothing from that package. With them, one decode's work
#: stays in proportion to its input.
_CBOR_MAX_ENTRIES = 1024
_CBOR_MAX_ITEMS = 4096

#: A document larger than this is refused before it is decoded: polaris-oid4vp's
#: MAX_DEVICE_RESPONSE_BYTES, the bound that package sets on a wallet's DeviceResponse.
_MDOC_MAX_BYTES = 512 * 1024


def _cbor_kind(value):
    """What a decoded CBOR map key is, in words, and never what it holds: a refusal's
    reason names a key this way, because a text key can be as long as the input."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "a boolean"
    if isinstance(value, int):
        return "an integer"
    if isinstance(value, (bytes, bytearray)):
        return "a byte string"
    if isinstance(value, str):
        return "a text string"
    return type(value).__name__


def _cbor_load(buf, i=0, depth=0, count=None):
    """Decode one CBOR item at offset i. Returns (value, next_offset).

    Handles the subset an mdoc uses: unsigned and negative integers, byte and text strings,
    arrays, maps, tag 24 over a byte string, and the simple values false, true, null and
    undefined. Anything else, a float or another tag included, raises ValueError, which the
    callers turn into a refusal: a verifier that guessed at an encoding it did not implement
    would be deciding on bytes it had not read. So does a map that repeats a key.

    A tag-24 item comes back as ("tag", 24, inner, raw), `raw` being the item exactly as it sat
    in `buf`, tag and length headers included: an element's digest is over the bytes received,
    never over a re-encoding of them.

    `depth` is the nesting counter. It raises ValueError like every other refusal here, so
    the existing handlers catch it without being widened to RecursionError, which fires at a
    point that depends on how much stack the caller had already spent.

    `count` is the decode's item count, a one-element list every item read adds to; a call
    without one starts a decode of its own.
    """
    if count is None:
        count = [0]
    count[0] += 1
    if count[0] > _CBOR_MAX_ITEMS:
        raise ValueError("CBOR holds more than %d data items" % _CBOR_MAX_ITEMS)
    if depth > _CBOR_MAX_DEPTH:
        raise ValueError("CBOR nests deeper than %d levels" % _CBOR_MAX_DEPTH)
    if i >= len(buf):
        raise ValueError("truncated CBOR")
    start = i
    ib = buf[i]; major, info = ib >> 5, ib & 0x1F
    i += 1
    if info < 24:
        val = info
    elif info == 24:
        val = buf[i]; i += 1
    elif info == 25:
        val = int.from_bytes(buf[i:i + 2], "big"); i += 2
    elif info == 26:
        val = int.from_bytes(buf[i:i + 4], "big"); i += 4
    elif info == 27:
        val = int.from_bytes(buf[i:i + 8], "big"); i += 8
    elif info == 31:
        raise ValueError("indefinite-length CBOR is not deterministic and is refused")
    else:
        raise ValueError("reserved CBOR additional information %d" % info)
    if major == 0:
        return val, i
    if major == 1:
        return -1 - val, i
    if major in (2, 3):
        end = i + val
        if end > len(buf):
            raise ValueError("truncated CBOR string")
        raw = buf[i:end]
        return (raw if major == 2 else raw.decode("utf-8")), end
    if major == 4:
        if val > _CBOR_MAX_ENTRIES:
            raise ValueError("a CBOR array states %d elements, over the %d entry limit" % (val, _CBOR_MAX_ENTRIES))
        out = []
        for _ in range(val):
            item, i = _cbor_load(buf, i, depth + 1, count)
            out.append(item)
        return out, i
    if major == 5:
        if val > _CBOR_MAX_ENTRIES:
            raise ValueError("a CBOR map states %d pairs, over the %d entry limit" % (val, _CBOR_MAX_ENTRIES))
        out = {}
        for _ in range(val):
            k, i = _cbor_load(buf, i, depth + 1, count)
            v, i = _cbor_load(buf, i, depth + 1, count)
            # A CBOR map with a list or map as its key raised `TypeError: unhashable type`
            # here, which the mdoc handler does not catch. A non-scalar key is not a key.
            if isinstance(k, (list, dict, tuple)):
                raise ValueError("a CBOR map key must be a scalar, got %s" % type(k).__name__)
            # RFC 9052 s3: header labels MUST be unique, and a message that repeats one MUST be
            # rejected as malformed. Until 2026-10-28 every map here kept the last value, so a
            # protected header or an issuerSigned map could carry a key twice and be read by its
            # second value. Keys compare as decoded: 1 and true, 0 and false, or null and
            # undefined, which this decoder cannot tell apart, are a repeat too.
            if k in out:
                raise ValueError("a CBOR map repeats the key (%s)" % _cbor_kind(k))
            out[k] = v
        return out, i
    if major == 6:
        # Until 2026-10-28 any tag came back as ("tag", n, inner), a value the docstring above
        # says is refused.
        if val != 24:
            raise ValueError("CBOR tag %d is outside the mdoc subset (tag 24 only)" % val)
        inner, i = _cbor_load(buf, i, depth + 1, count)
        # RFC 8949 s3.4.5.1: tag 24 wraps a byte string holding the encoded item. Until
        # 2026-10-28 it wrapped anything, and the MSO path read a map under it as if it were
        # bytes, which raised KeyError out of verify_mdoc instead of returning a verdict.
        if not isinstance(inner, (bytes, bytearray)):
            raise ValueError("CBOR tag 24 must wrap a byte string, got %s" % type(inner).__name__)
        return ("tag", val, inner, bytes(buf[start:i])), i
    if major == 7:
        # Until 2026-10-28 every other value came back as its raw integer: a float16 1.0 was
        # read as 15360.
        if info not in (20, 21, 22, 23):
            # One line, so the SDK mutation drill's inversion of it is a real one.
            raise ValueError("CBOR major type 7 with additional information %d (a float, or another simple value) is outside the mdoc subset" % info)
        return {20: False, 21: True, 22: None, 23: None}[info], i
    raise ValueError("unsupported CBOR major type %d" % major)


def _cbor_decode(buf):
    v, i = _cbor_load(buf, 0)
    if i != len(buf):
        raise ValueError("trailing bytes after the CBOR document (%d)" % (len(buf) - i))
    return v


def verify_mdoc(document_bytes, anchor_keys=None, now=None):
    """Decide an ISO 18013-5-structured Polaris credential OFFLINE. Total on hostile input.

    Reports three separate things, because collapsing them is how a format bridge gets read
    as a trust bridge:

      structure_valid   the document parses as an mdoc and names the Polaris docType
      digests_match     every disclosed element's digest matches the signed MSO. This is what
                        an off-the-shelf 18013-5 reader can establish for itself.
      issuer_authentic  the MSO's COSE_Sign1 verifies under ML-DSA: pure ML-DSA over its
                        Sig_structure, under the COSE algorithm its protected header names
                        (-49 or -50, RFC 9964), with the key Polaris carries in the
                        unprotected header. Only a Polaris-aware verifier can do this; an
                        unmodified mDL reader will not know the algorithm and MUST NOT be
                        told the document is therefore invalid.

    `reader_interop` states the bound in words, so a caller cannot report the second as the
    third by accident.
    """
    v = {"structure_valid": False, "digests_match": None, "issuer_authentic": False,
         "doc_type": None, "elements": None, "fresh": None, "issuer_trusted": None,
         "reader_interop": None, "witnesses": [], "note": None}
    if isinstance(document_bytes, str):
        try:
            document_bytes = _unhex(document_bytes)
        except (ValueError, TypeError):
            v["note"] = "the document is neither bytes nor valid hex"
            return v
    if not isinstance(document_bytes, (bytes, bytearray)):
        v["note"] = "the document is not bytes"
        return v
    if len(document_bytes) > _MDOC_MAX_BYTES:
        # Before any decoding, as polaris-oid4vp bounds a DeviceResponse.
        v["note"] = "the document is %d bytes, over the %d byte limit" % (len(document_bytes), _MDOC_MAX_BYTES)
        return v
    try:
        doc = _cbor_decode(bytes(document_bytes))
    except (ValueError, UnicodeDecodeError, IndexError, TypeError) as e:
        v["note"] = "the document is not decodable CBOR (%s)" % e
        return v
    if not isinstance(doc, dict) or doc.get("docType") != _MDOC_DOC_TYPE:
        v["note"] = ("not a %s; this bridge deliberately does not claim the mDL docType, "
                     "because a Polaris credential is not a driving licence" % _MDOC_DOC_TYPE)
        return v
    signed = doc.get("issuerSigned")
    if not isinstance(signed, dict):
        v["note"] = "the document has no issuerSigned structure"
        return v
    v["structure_valid"] = True
    v["doc_type"] = doc["docType"]
    v["reader_interop"] = ("structure and digests only: the issuer signature is ML-DSA "
                           "(COSE -49/-50), which ISO 18013-5 does not list, so an unmodified "
                           "reader can check every element against the MSO but not the "
                           "signature over it")

    auth = signed.get("issuerAuth")
    if not (isinstance(auth, list) and len(auth) == 4):
        v["note"] = "issuerAuth is not a COSE_Sign1 quadruple"
        return v
    protected, unprotected, payload, signature = auth
    if not isinstance(protected, (bytes, bytearray)) or not isinstance(payload, (bytes, bytearray)):
        v["note"] = "the COSE_Sign1 protected header or payload is not a byte string"
        return v

    # The MSO, out of its tag-24 wrapper.
    try:
        tagged = _cbor_decode(bytes(payload))
        if not (isinstance(tagged, tuple) and tagged[0] == "tag" and tagged[1] == 24):
            raise ValueError("the MSO is not wrapped in tag 24")
        mso = _cbor_decode(tagged[2])
    except (ValueError, UnicodeDecodeError, IndexError, TypeError) as e:
        v["note"] = "the Mobile Security Object does not decode (%s)" % e
        return v
    if not isinstance(mso, dict) or mso.get("docType") != _MDOC_DOC_TYPE:
        v["note"] = "the MSO's docType does not match the document's"
        return v
    if mso.get("digestAlgorithm") != "SHA-256":
        # A one-tuple: the decoder returns tag 24 as a tuple, which a bare % reads as its arguments.
        v["note"] = "unsupported MSO digest algorithm: %r" % (mso.get("digestAlgorithm"),)
        return v

    # DIGESTS: what an off-the-shelf reader can check for itself.
    name_spaces, value_digests = signed.get("nameSpaces"), mso.get("valueDigests")
    ns_items = name_spaces.get(_MDOC_NAMESPACE) if isinstance(name_spaces, dict) else None
    committed = value_digests.get(_MDOC_NAMESPACE) if isinstance(value_digests, dict) else None
    if not isinstance(ns_items, list) or not isinstance(committed, dict):
        v["note"] = "the document's namespace or the MSO's digests are missing or malformed"
        return v
    elements, ok = {}, True
    for tagged_item in ns_items:
        try:
            if not (isinstance(tagged_item, tuple) and tagged_item[0] == "tag" and tagged_item[1] == 24):
                raise ValueError("an element is not wrapped in tag 24")
            item = _cbor_decode(tagged_item[2])
            # The digest is over the TAGGED, encoded item exactly as received, not the inner
            # map: digesting the inner map is the classic way an mdoc fails to interoperate
            # with itself. Until 2026-10-28 it was over a minimal re-encoding of the received
            # item, so the same item under a longer tag or length header, which needs no key,
            # matched here and not at a reader that hashes the bytes it received.
            digest = hashlib.sha256(tagged_item[3]).digest()
            did = item["digestID"]
            if committed.get(did) != digest:
                ok = False
            name = str(item.get("elementIdentifier"))
            if name in _MDOC_FORBIDDEN:
                v["note"] = ("the document carries %r, a correlation handle the presentation "
                             "layer bounds; an mdoc is not a way around that" % name)
                v["digests_match"] = False
                return v
            elements[name] = item.get("elementValue")
        except (ValueError, KeyError, TypeError, UnicodeDecodeError, IndexError) as e:
            v["note"] = "an element does not decode (%s)" % e
            v["digests_match"] = False
            return v
    v["digests_match"] = ok
    v["elements"] = elements
    if not ok:
        v["note"] = "an element's digest does not match the signed MSO"
        return v

    # FRESHNESS, from the MSO's own validity window.
    valid = mso.get("validityInfo") or {}
    try:
        now_dt = _instant(now)
        vf, vu = _parse_iso(valid["validFrom"]), _parse_iso(valid["validUntil"])
        v["fresh"] = bool(vf <= now_dt < vu)
    except Exception:  # noqa: BLE001 -- an unreadable window is a refusal, never a crash
        v["fresh"] = False
        v["note"] = "the MSO's validity window is not readable"

    # THE SIGNATURE: what only a Polaris-aware verifier can decide. A signature that is not a
    # byte string is refused before bytes(), which reads an integer as a length to allocate.
    if not isinstance(signature, (bytes, bytearray)):
        v["note"] = "the COSE signature is not a byte string"
        return v
    key_hex = unprotected.get("polaris_public_key_hex") if isinstance(unprotected, dict) else None
    alg = unprotected.get("polaris_algorithm") if isinstance(unprotected, dict) else None
    try:
        sig, pk = bytes(signature), _unhex(str(key_hex or ""))
    except (ValueError, TypeError):
        v["note"] = "the COSE signature or public key is not usable"
        return v
    if not _accepted_alg(alg):
        v["note"] = "unknown or unaccepted signature algorithm: %r" % (alg,)
        return v
    ok2, ran, note = _cose_sign1_verdict(bytes(protected), bytes(payload), sig, pk, alg)
    v["witnesses"] = ran
    if ok2 is None:
        v["note"] = note
        return v
    v["issuer_authentic"] = bool(ok2)
    if not ok2:
        v["note"] = note or "the MSO signature is invalid"
        return v
    if anchor_keys is not None:
        v["issuer_trusted"] = _hex_in(key_hex, {_hex_text(a) for a in anchor_keys})
    return v


def _cose_sign1_verdict(protected, payload, signature, pk, alg):
    """A COSE_Sign1 signature decided as RFC 9964 defines it: (ok, witnesses, note), as
    `_two_witness_verify` returns them.

    The algorithm is the one the PROTECTED header names, because that is the one the signature
    covers: -49 is ML-DSA-65 and -50 is ML-DSA-87. `alg`, what the caller was told (an mdoc's
    unprotected polaris_algorithm, which nobody signed), must be that set or the answer is False.
    The witnesses then verify pure ML-DSA, empty context, over the Sig_structure ITSELF, never a
    digest of it, and nothing else is tried, so one signature has one meaning."""
    try:
        header = _cbor_decode(bytes(protected))
    except (ValueError, UnicodeDecodeError, IndexError, TypeError) as e:
        return False, [], "the COSE protected header does not decode (%s)" % e
    cose_alg = header.get(1) if isinstance(header, dict) else None
    if cose_alg is None or cose_alg != _COSE_ALGS.get(alg):
        return False, [], ("the protected header names COSE algorithm %r and %s is %s (RFC 9964): "
                           "a signature is checked under the algorithm it covers or not at all"
                           % (cose_alg, alg, _COSE_ALGS.get(alg, "no COSE algorithm")))
    return _two_witness_verify(_cbor_sig_structure(bytes(protected), bytes(payload)), signature, pk, alg)


def _cbor_bstr_header(n):
    """The CBOR header bytes for a byte string of length n. Deterministic encoding only."""
    if n < 24:
        return bytes([0x40 | n])
    if n < 256:
        return bytes([0x58, n])
    if n < 65536:
        return bytes([0x59]) + n.to_bytes(2, "big")
    return bytes([0x5A]) + n.to_bytes(4, "big")


def _cbor_text(s):
    raw = s.encode("utf-8")
    n = len(raw)
    if n < 24:
        return bytes([0x60 | n]) + raw
    if n < 256:
        return bytes([0x78, n]) + raw
    return bytes([0x79]) + n.to_bytes(2, "big") + raw


def _cbor_sig_structure(protected, payload):
    """["Signature1", protected, h'', payload] in deterministic CBOR.

    Built by hand so the detached verifier stays import-standalone. Signing the payload alone
    instead of this structure leaves the algorithm unauthenticated, which lets an attacker
    relabel a signature's algorithm; that is why the structure exists at all.
    """
    return (b"\x84" + _cbor_text("Signature1")
            + _cbor_bstr_header(len(protected)) + protected
            + b"\x40"
            + _cbor_bstr_header(len(payload)) + payload)


def _wire_text(x):
    """A string, or an integer JavaScript holds exactly, as the text the TypeScript SDK's String()
    gives it; anything else None. `str(x or "")` read 0 as missing, and `str()` writes 1.0 as
    "1.0" and True as "True" where String() writes "1" and "true", so a proof naming nonce 0
    failed here and passed there."""
    if isinstance(x, str):
        return x
    if _safe_int(x):
        return str(x)
    return None


def _wire_text_equal(signed, expected):
    """The signed field names the expected value: both have a wire text and it is the same. A
    value with none (absent, null, a boolean, a fraction, a container) matches nothing; compared
    bare, None == None let a proof naming no nonce match an expected nonce of 1.5 (2026-10-01)."""
    t = _wire_text(signed)
    return t is not None and t == _wire_text(expected)


def verify_agent_grant(grant, binding=None, credential=None, now=None, requested_action=None,
                       revocation=None, agent_proof=None, expected_nonce=None,
                       anchor_keys=None, verifier_scope=None, expected_context=None, signature_only=False):
    """Decide a delegated agent grant OFFLINE (P9.8). Total on hostile input.

    Every link is reported separately, because a service that only sees one boolean cannot
    tell "this grant was revoked" from "this agent does not hold the key it names", and
    those call for different responses. `usable` is all five links of WIRE-SPEC 3.17, each
    CHECKED: the credential's issuer signature (and, with `anchor_keys`, an issuer among
    them), the issuer's binding of the holder key, the holder's grant covering the requested
    action, no holder revocation, and the agent's proof naming this action and this
    service's nonce, made while the grant was in force. With no `anchor_keys` the issuer is
    not evaluated and the grant is not usable, unless the caller asks for genuine signatures
    alone (`signature_only=True`).

    The grant's `context_id` is signed by the holder; with `expected_context` (this service's
    context) it must name that context, reported as `context_matches`, or the grant is not
    usable here.

    With `verifier_scope`, `pairwise_handle` is derived from the holder key that signed the grant,
    and only when `principal_bound` is true. Use the handle, like every other name in a verdict,
    only when `usable` is true.
    """
    v = {"grant_authentic": False, "fresh": None, "principal_bound": None,
         "credential_authentic": None, "issuer_trusted": None,
         "action_in_scope": None, "limits": None, "revoked": None, "agent_proved": None,
         "context_matches": None,
         "pairwise_handle": None, "correlation": None, "usable": False,
         "witnesses": [], "note": None}
    if not isinstance(grant, dict) or grant.get("format") != _AGENT_GRANT_FORMAT:
        v["note"] = "not a %s" % _AGENT_GRANT_FORMAT
        return v
    holder_key = grant.get("public_key_hex")
    ok, ran, note = _signed_by(grant, _canonical_or_none(_agent_grant_canonical, grant), holder_key, grant.get("algorithm"))
    v["witnesses"] = ran
    if ok is None:
        v["note"] = note
        return v
    if not ok:
        v["note"] = note or "the grant signature is invalid"
        return v
    # WIRE-SPEC 3.17: `grant_id` is the revocation handle and names this grant alone. A grant
    # without one as text could never be revoked once a revocation names a grant as text
    # (2026-10-01), so it is not a grant.
    if _wire_text(grant.get("grant_id")) is None:
        v["note"] = "a grant names itself: its grant_id is its revocation handle"
        return v
    v["grant_authentic"] = True

    _verify_window(grant, v, now, None)

    # The context is inside the statement the holder signed, and until 2026-10-15 nothing read
    # it: a grant the holder scoped to one context was usable at a service in another.
    if expected_context is not None:
        v["context_matches"] = bool(_same_id(grant.get("context_id"), expected_context))
        if not v["context_matches"]:
            v["note"] = ("the grant names context %r, not this service's %r"
                         % (grant.get("context_id"), expected_context))

    # Links 1 and 2: the holder key must be one an ISSUER bound to a real credential, or the
    # grant is signed by a key that speaks for nobody.
    if binding is not None:
        # 2026-09-30: link 1 was never checked. The binding was compared with the credential
        # (same token, same signing key), but the credential's own signature was not verified,
        # a binding with no credential beside it counted as bound, and `anchor_keys` reached a
        # field nothing read. So a chain an attacker signed end to end, under a key of their
        # own, was bound and usable when checked against the real issuer's anchor, even with
        # a credential signature that does not verify. WIRE-SPEC 3.17 names "the issuer's
        # signature on the credential" as a link a verifier MUST check.
        cv = verify_pack(credential, anchor_keys) if isinstance(credential, dict) else None
        v["credential_authentic"] = bool(cv and cv.get("signature_valid"))
        if anchor_keys is not None:
            v["issuer_trusted"] = bool(cv and cv.get("issuer_trusted"))
        bv = verify_holder_binding(binding, credential=credential, now=now, anchor_keys=anchor_keys)
        # 2026-09-27: the binding must also be ACTIVE. A revoked binding is published so that
        # "a verifier sees that the holder has no usable key" (WIRE-SPEC, holder binding), and
        # verify_holder_proof has required it since P9.1; this path read authenticity,
        # freshness and the key but not the status, so a grant signed with a key the issuer had
        # revoked (the lost-device case, where the key is what the thief holds) was bound and
        # usable.
        active = _status_of(binding) == "active" if isinstance(binding, dict) else False
        v["principal_bound"] = bool(
            bv["binding_authentic"] and bv["fresh"] is not False and active
            and _same_hex(bv["holder_public_key_hex"], holder_key)
            and (bv["bound_to_credential"] is not False)
            and v["credential_authentic"] and v["issuer_trusted"] is not False)
        if not v["principal_bound"]:
            if cv is None:
                why = "no credential: a binding binds nothing until the credential it names is checked"
            elif not v["credential_authentic"]:
                why = "the credential's signature does not verify" + (": %s" % cv["note"] if cv.get("note") else "")
            elif v["issuer_trusted"] is False:
                why = "the credential's issuer key is not in the trusted anchors"
            elif bv["binding_authentic"] and not active:
                why = "the issuer revoked the binding"
            else:
                why = bv["note"] or "binding did not verify"
            v["note"] = "the grant's signing key is not one an issuer bound to a credential (%s)" % why
        if verifier_scope is not None:
            # "Of the bound holder key" (conformance/SPEC.md): an unbound key names no principal here.
            if v["principal_bound"]:
                v["pairwise_handle"] = pairwise_handle(bv["holder_public_key_hex"], verifier_scope)
            v["correlation"] = "exposed"

    # Scope. An absent or empty action list grants NOTHING: a grant that named no actions
    # and was read as unrestricted would be the credential hand-over this exists to replace.
    actions = grant.get("actions")
    actions = list(actions) if isinstance(actions, (list, tuple)) else []
    if requested_action is not None:
        # As text on both sides, as both SDKs read them: str() spelled true "True" where the
        # TypeScript SDK's String() spells it "true" (2026-10-01).
        want = _wire_text(requested_action)
        v["action_in_scope"] = want is not None and any(_wire_text(a) == want for a in actions)
        if not v["action_in_scope"]:
            v["note"] = "the action %r is not in the grant's scope %r" % (requested_action, actions)
    v["limits"] = grant.get("limits") if isinstance(grant.get("limits"), dict) else {}

    # Link 4: revocation, by the SAME holder key, naming this grant. The issuer is not
    # consulted and never learns the grant existed.
    if revocation is not None:
        v["revoked"] = False
        if not isinstance(revocation, dict) or revocation.get("format") != _GRANT_REVOCATION_FORMAT:
            v["note"] = "the revocation is not a %s" % _GRANT_REVOCATION_FORMAT
        elif not _wire_text_equal(revocation.get("grant_id"), grant.get("grant_id")):
            v["note"] = "the revocation names a different grant"
        else:
            rok, rran, rnote = _signed_by(revocation, _canonical_or_none(_grant_revocation_canonical, revocation),
                                          revocation.get("public_key_hex"), revocation.get("algorithm"))
            if rok is None:
                v["note"] = rnote
            elif not rok:
                v["note"] = rnote or "the revocation signature is invalid"
            elif not _same_hex(revocation.get("public_key_hex"), holder_key):
                # Anyone may publish bytes; only the holder may end the grant.
                v["note"] = "the revocation is signed by a key other than the grant's holder"
            else:
                v["revoked"] = True
                v["note"] = "the holder revoked this grant"

    # Link 5: the agent must PROVE it holds the key the grant names, or the grant is a
    # bearer token and whoever copied it is the agent.
    if agent_proof is not None:
        v["agent_proved"] = False
        if not isinstance(agent_proof, dict) or agent_proof.get("format") != _AGENT_PROOF_FORMAT:
            v["note"] = "the agent proof is not a %s" % _AGENT_PROOF_FORMAT
        elif not _wire_text_equal(agent_proof.get("grant_id"), grant.get("grant_id")):
            v["note"] = "the agent proof names a different grant"
        elif not _same_hex(agent_proof.get("public_key_hex"), grant.get("agent_public_key_hex")):
            v["note"] = "the agent proof is signed by a key the grant does not name"
        elif expected_nonce is not None and not _wire_text_equal(agent_proof.get("service_nonce"), expected_nonce):
            v["note"] = "the agent proof does not name this service's nonce (a replay)"
        elif requested_action is not None and not _wire_text_equal(agent_proof.get("action"), requested_action):
            v["note"] = "the agent proof is for a different action than the one requested"
        elif (grant.get("agent_algorithm") is not None
                and agent_proof.get("algorithm") != grant.get("agent_algorithm")):
            # 2026-09-17. `agent_algorithm` is inside the statement the HOLDER signed, and the
            # verifier read the algorithm off the PROOF instead, which is the agent's own
            # unsigned word about itself. Found by sweeping the canonicalisers for fields the
            # verifier signs over and never reads, the same way `valid_until` was found that
            # morning. The wire specification's own sentence about grants is that a scope
            # editable in transit "would be the unbounded credential hand-over that grants
            # exist to replace"; an algorithm the agent chooses is exactly that, one field
            # over. A mismatch is refused rather than quietly verified under the grant's
            # algorithm, because a proof that names a different algorithm from the one it was
            # authorized under is an attempt, not a formatting difference.
            v["note"] = ("the agent proof declares algorithm %r, which is not the one the "
                         "holder authorized in the grant (%r)"
                         % (agent_proof.get("algorithm"), grant.get("agent_algorithm")))
        else:
            aok, aran, anote = _signed_by(agent_proof, _canonical_or_none(_agent_proof_canonical, agent_proof),
                                          agent_proof.get("public_key_hex"),
                                          grant.get("agent_algorithm") or agent_proof.get("algorithm"))
            if aok is None:
                v["note"] = anote
            elif not aok:
                v["note"] = anote or "the agent proof signature is invalid"
            else:
                # The proof's issued_at is signed and was never read (2026-10-15): a proof made
                # before the grant existed, after it lapsed, or dated ahead of this clock
                # proved the agent all the same. It must fall inside the grant's window and
                # not more than the usual 60 seconds ahead of `now`.
                from datetime import timedelta
                try:
                    made = _parse_iso(agent_proof.get("issued_at"))
                    start, end = _parse_iso(grant.get("issued_at")), _parse_iso(grant.get("expires_at"))
                    ref = _instant(now)
                except Exception:
                    made = None
                if made is None:
                    v["note"] = "the agent proof's issued_at, or the grant's window, is not a timestamp"
                elif not start <= made < end:
                    v["note"] = "the agent proof was made outside the grant's window"
                elif made > ref + timedelta(seconds=60):
                    v["note"] = "the agent proof is dated ahead of this verifier's clock"
                else:
                    v["agent_proved"] = True

    # 2026-09-30: every link WIRE-SPEC 3.17 names must have been CHECKED, not merely not have
    # failed. `is not False` read a link nobody supplied as a pass, so a bare grant signed by
    # any key at all, with no binding, credential, proof or service nonce behind it, was
    # usable. A revocation stays optional: a grant nobody revoked has none to show.
    # The limits are inside the statement the holder signed. This verifier keeps no count of
    # uses, so it cannot say that a use stays inside them; it can say whether it understands
    # them, and until 2026-10-01 it never looked. A grant signed with `max_transfers: 3` was
    # usable here, while grant_within_limits below refuses exactly that: "how a bounded grant
    # silently becomes an unbounded one". Read with no uses and no amount, it refuses a limit
    # that is not an object, a key it does not know and a value that is not a finite number.
    limits_ok, limits_note = grant_within_limits(grant)
    # Trusted means the credential's issuer is among the anchors; no anchors is not evaluated.
    trusted = v["issuer_trusted"] is True or (signature_only and v["issuer_trusted"] is None)
    v["usable"] = bool(v["grant_authentic"] and v["fresh"] is not False
                       and v["principal_bound"] is True
                       and v["action_in_scope"] is True
                       and not v["revoked"]
                       and v["agent_proved"] is True
                       and expected_nonce is not None
                       and v["context_matches"] is not False
                       and trusted
                       and limits_ok)
    if not limits_ok and v["note"] is None:
        v["note"] = limits_note
    if not v["usable"] and v["note"] is None:
        missing = [what for what, absent in (
            ("holder binding", binding is None),
            ("requested action", requested_action is None),
            ("agent proof", agent_proof is None),
            ("service nonce", expected_nonce is None)) if absent]
        if missing:
            v["note"] = "not usable: the chain is incomplete (no %s)" % ", no ".join(missing)
    if not v["usable"] and v["note"] is None and not trusted and v["issuer_trusted"] is None:
        v["note"] = _NO_ISSUER_ANCHOR
    return v


def grant_within_limits(grant, uses_so_far=0, amount=None):
    """Are the grant's stated limits still satisfied? Returns (ok, note).

    A limit the service does not enforce is decoration, so this is a real function rather
    than a field a caller is trusted to read. Unknown limit keys are refused rather than
    ignored: a grant that says `max_transfers: 3` to a service that has never heard of
    `max_transfers` must not be treated as unlimited.
    """
    # 2026-09-30: a `limits` present but not an object was read as no limits, so a signed
    # bounded grant answered as unlimited. Absent means unlimited; anything else is refused.
    if not isinstance(grant, dict):
        return False, "the grant is not an object"
    limits = grant.get("limits")
    if limits is None:
        limits = {}
    elif not isinstance(limits, dict):
        return False, "the grant's limits are not an object; refusing rather than ignoring them"
    known = {"max_uses", "max_amount"}
    unknown = sorted(set(limits) - known)
    if unknown:
        return False, ("the grant carries limits this verifier does not understand (%s); refusing "
                       "rather than ignoring them" % ", ".join(unknown))
    # 2026-09-17. Both limits were defeated by a non-finite number, and `limits` is inside
    # the SIGNED statement, so a grant signed with `"max_amount": NaN` was a signed unlimited
    # grant wearing a limit field. `float(1000000) > float('nan')` is False, so the refusal
    # never fired. A service passing an attacker-supplied `amount` of NaN cleared any limit
    # the same way. `json.loads` accepts the bare literal NaN and `1e400` becomes inf, so
    # both arrive straight off the wire.
    #
    # `int(float('inf'))` raises OverflowError, which `(TypeError, ValueError)` does not
    # catch, so the infinity case crashed rather than being refused. The docstring above
    # promises a limit this verifier cannot evaluate is REFUSED, not ignored, and neither
    # branch delivered that.
    # Each argument that is present is a finite number, whether or not the limit it is compared
    # with exists, as the Python SDK reads them: a NaN amount with no limit passed here (2026-10-01).
    if not _finite(uses_so_far):
        return False, "the use count is not a finite number (%r)" % (uses_so_far,)
    if amount is not None and not _finite(amount):
        return False, "the requested amount is not a finite number (%r)" % (amount,)
    max_uses = limits.get("max_uses")
    if max_uses is not None:
        if not _finite(max_uses) or not _finite(uses_so_far):
            return False, ("max_uses or the use count is not a finite number (%r, %r); "
                           "refusing rather than ignoring the limit" % (max_uses, uses_so_far))
        # Whole numbers, as the TypeScript SDK requires: `int()` read 2.5 uses as 2, so the same
        # signed grant was within its limit here and refused there (2026-10-01).
        if float(max_uses) != int(max_uses) or float(uses_so_far) != int(uses_so_far):
            return False, "max_uses and the use count must be whole numbers (%r, %r)" % (max_uses, uses_so_far)
        try:
            if int(uses_so_far) >= int(max_uses):
                return False, "the grant's use limit (%s) is exhausted" % max_uses
        except (TypeError, ValueError, OverflowError):
            return False, "max_uses is not a number"
    max_amount = limits.get("max_amount")
    # A limit that is not a finite number is refused whether or not this use names an amount,
    # as the Python SDK does: read only beside an amount, a signed `max_amount: NaN` left a grant
    # usable here that the SDK refused (2026-10-01).
    if max_amount is not None and not _finite(max_amount):
        return False, ("max_amount is not a finite number (%r); refusing rather than ignoring "
                       "the limit" % (max_amount,))
    if max_amount is not None and amount is not None:
        # Both are finite numbers by here: each was refused above, alone, if it was not. The
        # pair check that stood here could no longer refuse anything (the SDK mutation drill,
        # 2026-10-01).
        try:
            if float(amount) > float(max_amount):
                return False, "the requested amount exceeds the grant's limit (%s)" % max_amount
        except (TypeError, ValueError, OverflowError):
            return False, "max_amount or the requested amount is not a number"
    return True, None


#: Every container a presentation may carry, and whether stable cross-verifier material can
#: ride in it. A presentation is a shallow envelope of named sub-objects, and this names all
#: of them, so that adding one without deciding this question fails a test rather than
#: quietly widening what `bounded` covers. `zk_proof` is the one that carries nothing: its
#: nullifier is scoped, which is the whole mechanism, and its epoch root is shared by every
#: member of the epoch, which makes it the anonymity set rather than a handle.
_PRESENTATION_CONTAINERS = ("credential", "holder_binding", "holder_proof", "status_assertion",
                            "zk_proof")

#: Fields a presentation may carry that are THE SAME VALUE at every verifier. Any one of
#: them lets two verifiers who kept the raw transcript match their records, whatever handle
#: they were told to key on. The holder key is here too: it is stable across verifiers by
#: construction, which is exactly what makes the pairwise handle derived FROM it useful and
#: the key itself dangerous to show.
#
#: 2026-09-16. This listed four paths and covered two containers. `holder_proof`,
#: `status_assertion` and the rest of `holder_binding` were not looked at, and every one of
#: them carries the token value. Measured: a transcript of `{format, context_id, zk_proof,
#: holder_proof}` reported `correlation: bounded` while showing the verifier the stable token
#: value AND the holder's public key, which two verifiers link on in one string comparison.
#: That is Finding 1 exactly, one field path over: the fix then enumerated the containers
#: somebody had thought of rather than the ones the format defines. Hence
#: `_PRESENTATION_CONTAINERS` above and the completeness test beside it.
#
#: What belongs here is CREDENTIAL-BOUND material: a value that belongs to this credential,
#: this holder or this issuer and travels unchanged to whoever is shown it. The issuer's key
#: qualifies even though every holder of that issuer shares it, because narrowing a
#: population to one issuer is a real narrowing (lab/linkability, Finding 2). The epoch root
#: does not, and the distinction is not a matter of degree: the root is not credential-bound
#: material at all, it is the public commitment the proof is made AGAINST, and it is
#: deliberately identical for the whole epoch. Listing it would make `bounded` unreachable
#: and would misdescribe the anonymity set as a handle.
_STABLE_CROSS_VERIFIER_FIELDS = (
    ("credential", "token_value", "a stable token value"),
    ("credential", "token_id", "the credential's stable token id"),
    ("credential", "public_key_hex", "the issuer's public key"),
    ("credential", "signature_hex", "the issuer's signature over this credential"),
    ("holder_binding", "holder_public_key_hex", "the holder's public key"),
    ("holder_binding", "token_value", "the token value named by the holder binding"),
    ("holder_binding", "public_key_hex", "the issuer's public key, from the holder binding"),
    ("holder_binding", "signature_hex", "the issuer's signature over this holder binding"),
    ("holder_proof", "token_value", "the token value named by the holder proof"),
    ("holder_proof", "public_key_hex", "the holder's public key, from the holder proof"),
    ("status_assertion", "token_value", "the token value named by the stapled status assertion"),
    ("status_assertion", "public_key_hex", "the issuer's public key, from the status assertion"),
    ("status_assertion", "signature_hex", "the issuer's signature over this status assertion"),
    # 2026-09-17, lab/linkability measuring the status-artifact bullet. The three entries
    # above catch a WELL-FORMED assertion, which always names its credential. They did not
    # catch a TRIMMED one: drop `token_value` and the keys, keep the timestamps, and the
    # verdict reported `bounded` while the holder handed over an instant to the second that
    # is byte-identical at every verifier the same assertion is stapled to. Assertions are
    # short-lived and a person doing two things in a row staples one artifact to both.
    #
    # These qualify under this list's own rule. `issued_at` belongs to an artifact that
    # belongs to this credential, and it travels unchanged to whoever is shown it. It is also
    # far sharper than the issuer key already listed here: that narrows a population to one
    # issuer, this narrows it to one second. `status` is deliberately NOT listed, because
    # "ACTIVE" is shared by almost everyone and narrows nothing, which is the epoch-root
    # distinction one artifact over.
    ("status_assertion", "issued_at", "the instant the stapled status assertion was issued"),
    ("status_assertion", "expires_at", "the instant the stapled status assertion expires"),
    # The same shape on the binding, which is fetched once and stapled for its lifetime, so
    # its instant is stable across every verifier that sees it. The holder PROOF's instant is
    # not here and must not be: it is minted per presentation against the verifier's own
    # nonce, so it differs at each one by construction.
    ("holder_binding", "bound_at", "the instant the holder binding was made"),
)

#: Top-level scalars that are the same value at every verifier. `presented_code` is the
#: holder's own opaque code, reused wherever they present, so two verifiers who kept it
#: match on a string comparison. It is deliberately not interpreted anywhere else in this
#: file, and it does not need to be interpreted to be a handle.
_STABLE_CROSS_VERIFIER_SCALARS = (
    ("presented_code", "the opaque code this holder presents, unchanged at every verifier"),
)

#: Signatures whose signed payload includes something the VERIFIER chose, so the value
#: differs between two verifiers and cannot be matched on. Recorded rather than merely
#: omitted, because "not on the list" and "checked and found not to be stable" are different
#: facts and only one of them survives the next person reading this.
#: `holder_proof.signature_hex` signs over `verifier_nonce` (`_holder_proof_canonical`).
_PER_VERIFIER_SIGNATURES = (("holder_proof", "signature_hex", "signs the verifier's own nonce"),)


def _stable_cross_verifier_material(presentation, cred):
    """Name the first thing in this transcript that is identical at every verifier, or None.

    Used to decide whether a scoped nullifier actually bounded anything. A verifier that
    was shown a stable value can correlate on it regardless of what it keys its records by.
    """
    if not isinstance(presentation, dict):
        return None
    sources = {}
    for name in _PRESENTATION_CONTAINERS:
        val = cred if name == "credential" else presentation.get(name)
        sources[name] = val if isinstance(val, dict) else {}
    for where, field, human in _STABLE_CROSS_VERIFIER_FIELDS:
        val = sources.get(where, {}).get(field)
        # An integer token id is as linkable as a string one, so the check is on a present,
        # non-blank value rather than on a type.
        if isinstance(val, bool) or val is None:
            continue
        if isinstance(val, str) and not val.strip():
            continue
        if isinstance(val, (str, int, float)):
            return human
    for field, human in _STABLE_CROSS_VERIFIER_SCALARS:
        val = presentation.get(field)
        if isinstance(val, bool) or val is None:
            continue
        if isinstance(val, str) and not val.strip():
            continue
        if isinstance(val, (str, int, float)):
            return human
    return None


#: Why verify_presentation withholds usable_offline when the caller left out a nonce rather than
#: when the presentation failed a check. The command line abstains on it and says what to pass.
_NO_HOLDER_NONCE = "no expected_nonce was given, so the holder proof was not checked against a nonce this verifier issued"

#: What verify_presentation says of the handle when a zero-knowledge proof, which it does not check,
#: stands beside a credential, and when the proof's nullifier is all the presentation gives.
_HANDLE_BESIDE_A_PROOF = ("the handle comes from the credential, or the holder key its issuer bound to it, and not from "
                          "the zero-knowledge proof beside it, which is not checked here (verify_zk_against_root decides it)")
_HANDLE_OF_A_PROOF_ALONE = ("the handle is the nullifier the zero-knowledge proof states, and the proof is not checked "
                            "here (verify_zk_against_root decides it)")


def wrapper_refusal(presentation):
    """Why a presentation (a dict) is refused whatever its credential says, or None (WIRE-SPEC 3.18):
    it states a format other than this one, or a token_value other than its credential's, and beside
    no credential a token_value is another too. A wrapper that states no format is the caller's
    question: verify_presentation refuses it, the relying-party script reads it."""
    if "format" in presentation and presentation["format"] != _PRESENTATION_FORMAT:
        return "not a %s" % _PRESENTATION_FORMAT
    cred = presentation.get("credential")
    own = cred.get("token_value") if isinstance(cred, dict) else None
    if "token_value" in presentation and not (isinstance(own, str) and presentation["token_value"] == own):
        return "the presentation names another token_value than its credential"
    return None


def verify_presentation(presentation, anchor_keys=None, now=None, max_window_seconds=None, expected_context=None,
                        expected_nonce=None, require_holder_proof=False, verifier_scope=None, signature_only=False):
    """Decide a presentation OFFLINE (P8.6): the credential's authenticity and issuer trust;
    the stapled status assertion's authenticity, freshness, ACTIVE status and BINDING to this
    credential (same token, same issuer key); that a token_value the presentation states is its
    credential's; the context, if the verifier expected one; a
    holder proof, when present, held to the nonce this verifier issued (`expected_nonce`: with
    none, it is not proved). usable_offline is the conjunction. With no `anchor_keys` issuer
    trust is not evaluated and nothing is usable, unless the caller asks for a genuine signature
    alone (`signature_only=True`). With `verifier_scope`, `pairwise_handle` is derived from the holder
    key when the holder proof is proved, so when the issuer's binding of that key is authentic and
    about this credential, else from the credential's token_value; a presentation with no credential
    has its proof's nullifier there, unchecked. Use the handle, like every other name in a verdict,
    only when `usable_offline` is true. The presentation code is reported present or absent and
    never interpreted: a duress presentation is indistinguishable here by design. A ZK proof is
    reported present; deciding it needs the epoch root and the polaris-zk binary
    (verify_zk_against_root). Total on hostile input."""
    v = {"credential_authentic": False, "issuer_trusted": None, "token_value": None,
         "status": {"present": False, "authentic": None, "fresh": None, "active": None, "bound": None},
         # P9.1: the holder key chain, issuer anchor -> binding -> holder key -> proof.
         "holder": {"present": False, "binding_authentic": None, "bound_to_credential": None,
                    "binding_fresh": None, "proof_authentic": None, "key_matches_binding": None,
                    "nonce_matches": None, "proved": None},
         "zk_present": False, "presented_code_present": False, "context_matches": None,
         # P9.4: what this verifier should key its records by, and what correlation the
         # presentation actually permits. Both None when no scope was supplied.
         "pairwise_handle": None, "correlation": None,
         "usable_offline": False, "note": None}
    if not isinstance(presentation, dict) or presentation.get("format") != _PRESENTATION_FORMAT:
        v["note"] = "not a %s" % _PRESENTATION_FORMAT
        return v
    cred = presentation.get("credential") if isinstance(presentation.get("credential"), dict) else {}
    pv = verify_pack(cred, anchor_keys=anchor_keys)
    v["credential_authentic"] = bool(pv.get("signature_valid"))
    v["issuer_trusted"] = pv.get("issuer_trusted")
    v["token_value"] = cred.get("token_value")
    names_another = wrapper_refusal(presentation)   # its format is settled, so this is its token_value
    v["presented_code_present"] = presentation.get("presented_code") is not None   # opaque; never interpreted
    v["zk_present"] = isinstance(presentation.get("zk_proof"), dict)
    if expected_context is not None:
        v["context_matches"] = _same_id(presentation.get("context_id"), expected_context)
    H_proved_key = None
    H_no_nonce = False
    nullifier_alone = False
    sa = presentation.get("status_assertion")
    S = v["status"]
    if isinstance(sa, dict):
        S["present"] = True
        sv = verify_status_assertion(sa, now=now, max_window_seconds=max_window_seconds, anchor_keys=anchor_keys)
        S["authentic"] = bool(sv.get("status_authentic"))
        S["fresh"] = sv.get("fresh")
        S["active"] = (sv.get("status") == "ACTIVE")
        S["bound"] = (_wire_text_equal(sa.get("token_value"), cred.get("token_value"))
                      and _same_hex(sa.get("public_key_hex"), cred.get("public_key_hex")))
    # P9.1: a holder proof, when present, must chain to a binding the issuer signed. When the
    # verifier requires one (require_holder_proof), a presentation without it is not usable:
    # possession of a file stops being sufficient and possession of a KEY is required.
    H = v["holder"]
    binding, proof = presentation.get("holder_binding"), presentation.get("holder_proof")
    if isinstance(binding, dict) or isinstance(proof, dict):
        H["present"] = True
        bv = verify_holder_binding(binding, credential=cred, now=now,
                                   max_window_seconds=max_window_seconds, anchor_keys=anchor_keys)
        H["binding_authentic"] = bv["binding_authentic"]
        H["bound_to_credential"] = bv["bound_to_credential"]
        H["binding_fresh"] = bv["fresh"]
        pv2 = verify_holder_proof(proof, binding=binding if bv["binding_authentic"] else None,
                                  expected_nonce=expected_nonce, expected_context=expected_context, now=now)
        H["proof_authentic"] = pv2["proof_authentic"]
        H["key_matches_binding"] = pv2["key_matches_binding"]
        H["nonce_matches"] = pv2["nonce_matches"]
        # A proof checked against no nonce is not proved: one made for another verifier replays here
        # (WIRE-SPEC: a verifier MUST require `verifier_nonce` to equal the one it issued). `is not
        # False` read the unchecked None as a pass before this change, as neither SDK does.
        chained = bool(bv["binding_authentic"] and bv["fresh"] and bv["bound_to_credential"] is not False
                       and pv2["proof_authentic"] and pv2["fresh"]
                       and pv2["key_matches_binding"] and pv2["context_matches"] is not False)
        H["proved"] = chained and pv2["nonce_matches"] is True
        if H["proved"]:   # so the binding is authentic and about this credential
            H_proved_key = bv["holder_public_key_hex"]
        H_no_nonce = chained and pv2["nonce_matches"] is None
    # P9.4: the handle this verifier should key its records by, and an honest word for the
    # correlation the presentation actually permits.
    if verifier_scope is not None:
        zk_pi = presentation["zk_proof"].get("public_inputs") if v["zk_present"] else None
        zk_nullifier = str((zk_pi.get("nullifier_hex") if isinstance(zk_pi, dict) else None) or "").lower() or None
        # "bounded" is a claim ABOUT THIS TRANSCRIPT, not about the mechanism that produced
        # it. Until now it was set whenever a nullifier was present, and never checked the
        # premise its own comment stated. Measured: a presentation carrying a nullifier AND
        # the full credential pack reported "bounded" while handing the verifier a stable
        # token value, issuer key and signature. Two colluding verifiers link on any of the
        # three in one comparison, and both of their verifiers had told them the correlation
        # was bounded. Mechanism existence is not the property.
        exposed_by = _stable_cross_verifier_material(presentation, cred) or names_another
        # The strong form, and now it is earned: the verifier holds a value derived under its own
        # scope from a secret it never sees, and the presentation showed it no stable credential.
        v["correlation"] = "bounded" if zk_nullifier and not exposed_by else "exposed"
        nullifier_alone = bool(zk_nullifier) and not isinstance(presentation.get("credential"), dict)
        if nullifier_alone:
            # All there is to key by. The proof is not checked here, and the note says so.
            v["pairwise_handle"] = zk_nullifier
        else:
            # From what was checked here, never from a proof that was not. Keying records on this
            # handle stops two verifiers matching people by comparing STORED records, which is the
            # realistic threat. It does not stop two verifiers who keep the raw presentation from
            # correlating on the token value, the issuer signature or the holder key, each of which
            # this presentation showed them.
            v["pairwise_handle"] = pairwise_handle(H_proved_key or v["token_value"], verifier_scope)
            if v["zk_present"]:
                v["note"] = _HANDLE_BESIDE_A_PROOF
    # Trusted means the issuer's key is among the anchors. `is not False` read "no anchors given" as
    # trusted before this change, so a credential and status assertion a stranger signed were usable;
    # a caller who wants a genuine signature alone now says so.
    trusted = v["issuer_trusted"] is True or (signature_only and v["issuer_trusted"] is None)
    v["usable_offline"] = bool(v["credential_authentic"] and trusted and not names_another
                               and S["present"] and S["authentic"] and S["fresh"] and S["active"] and S["bound"]
                               and v["context_matches"] is not False
                               and (H["proved"] if H["present"] else True)
                               and (H["proved"] if require_holder_proof else True))
    if not v["usable_offline"]:
        why = []
        if not v["credential_authentic"]:
            why.append("credential not authentic")
        if names_another:
            why.append(names_another)
        if v["issuer_trusted"] is False:
            why.append("issuer not trusted")
        elif not trusted and anchor_keys is None:
            why.append(_NO_ISSUER_ANCHOR)
        if not S["present"]:
            why.append("no status assertion stapled (authorization not decidable offline)")
        else:
            why += [k for k in ("authentic", "fresh", "active", "bound") if not S[k]]
        if v["context_matches"] is False:
            why.append("context mismatch")
        if H["present"] and not H["proved"]:
            why.append(_NO_HOLDER_NONCE if H_no_nonce else "the holder proof does not chain to an issuer-signed binding")
        elif require_holder_proof and not H["present"]:
            why.append("no holder proof (this verifier requires possession of the holder key, not only the file)")
        if nullifier_alone:
            why.append(_HANDLE_OF_A_PROOF_ALONE)
        v["note"] = "; ".join(why)
    return v



#: The crypto mode a run declares. Section 5 of the product contract: polaris-verify
#: refuses production startup unless one of these is EXPLICIT. There is no default and no
#: environment variable that selects one, because the failure this prevents is a verifier
#: that silently stopped doing real cryptography and kept answering.
CRYPTO_DEV_PLACEHOLDER = "DEV-PLACEHOLDER"

#: Real ML-DSA backends, in the order `auto` prefers them. Both are genuine
#: implementations: liboqs is the reference one, and cryptography>=48 carries ML-DSA
#: through OpenSSL. `oqs` alone would be a provider a clean `pip install` cannot get.
REAL_PROVIDERS = ("oqs", "cryptography")


def _provider_available(name):
    """True iff this real backend can actually verify on this machine, right now."""
    if name == "oqs":
        try:
            _import_oqs()
        except Exception:
            return False
        return True
    if name == "cryptography":
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa
        except Exception:
            return False
        # Present but too old to carry ML-DSA is the case worth catching: the import
        # succeeds and every verification would report "no verifier available".
        return hasattr(mldsa, "MLDSA65PublicKey")
    return False


def resolve_crypto_mode(provider, dev_placeholder):
    """Decide the declared crypto mode, or say why startup must be refused.

    Returns `(mode, error)`. Exactly one is None. `mode` is the string stamped onto every
    verdict and log line: a real provider's name, or DEV-PLACEHOLDER.

    Three refusals, and each is a real way a verifier ends up not verifying:

    1. Neither flag given. The caller has not said what they are running, so a machine
       with no ML-DSA library would answer every question with "cannot authenticate" and
       look like a working verifier that keeps finding nothing wrong.
    2. Both given. A run cannot be production and development at once.
    3. A real provider named but absent. Refusing beats starting and reporting a
       verification failure for every credential, which reads as the credentials being
       bad rather than the verifier being unable.
    """
    if provider and dev_placeholder:
        return None, ("--pqc-provider and --dev-placeholder are mutually exclusive: a run is "
                      "either doing real cryptography or explicitly not doing it")
    if not provider and not dev_placeholder:
        return None, ("refusing to start: say what cryptography this run uses.\n"
                      "  --pqc-provider oqs           real ML-DSA via liboqs\n"
                      "  --pqc-provider cryptography  real ML-DSA via cryptography>=48\n"
                      "  --pqc-provider auto          whichever real backend is installed\n"
                      "  --dev-placeholder            NO real cryptography; development only\n"
                      "There is no default and no environment variable for this. A verifier "
                      "that quietly stopped verifying still answers every question.")
    if dev_placeholder:
        return CRYPTO_DEV_PLACEHOLDER, None
    if provider == "auto":
        for name in REAL_PROVIDERS:
            if _provider_available(name):
                return name, None
        return None, ("refusing to start: --pqc-provider auto found no real ML-DSA backend. "
                      "Install one (liboqs-python with the liboqs shared library, or `pip "
                      "install 'cryptography>=50'`), or run with --dev-placeholder and accept "
                      "that nothing is authenticated." + _oqs_note())
    if not _provider_available(provider):
        return None, ("refusing to start: --pqc-provider %s, but that backend is not usable "
                      "here. Install it, choose another, or run with --dev-placeholder and "
                      "accept that nothing is authenticated." % provider
                      + (_oqs_note() if provider == "oqs" else ""))
    return provider, None


def stamp_crypto(verdict, mode):
    """Put the declared crypto mode on a verdict, so a response can never be read without it.

    The contract asks for this on every relevant log line and verification response. A
    verdict that says `authentic: false` means something different when the reason is a bad
    signature than when the reason is that this process has no cryptography, and the two
    were indistinguishable to a caller reading JSON.
    """
    if isinstance(verdict, dict):
        verdict["crypto"] = mode
    return verdict


def _anchor_keys(args):
    """The relying party's trust root from the command line: the keys of --issuer-anchor and the
    one key of --trusted-anchor together, or None when neither was given. Until 2026-09-30
    --trusted-anchor reached only --zk-proof, and every other path ignored it, so a caller who
    named a trust root with it got a verdict with none (README: both are trust roots)."""
    keys = list(_load_anchor(args.issuer_anchor)) if args.issuer_anchor else []
    if args.trusted_anchor:
        keys.append(str(args.trusted_anchor))
    return keys or None


def _echo(value):
    """A value from the input as printable text. C0 controls (ESC among them), DEL, C1 controls and
    lone surrogates are backslash-escaped, so an echoed field cannot move the terminal's cursor,
    rewrite an earlier line, or stop the output with an encoding error."""
    text = value if isinstance(value, str) else str(value)
    return "".join(ch if " " <= ch < "\x7f" or ("\x9f" < ch and not "\ud800" <= ch <= "\udfff")
                   else ("\\x%02x" % ord(ch) if ord(ch) < 0x100 else "\\u%04x" % ord(ch)) for ch in text)


def _tri(value):
    """A verdict link as the CLI prints it: the literal True, False or None."""
    return "True" if value is True else "False" if value is False else "None"


class _Parser(argparse.ArgumentParser):
    """Arguments this tool does not understand are a refusal to start (exit 4), as the README's
    exit-code table reads. argparse's own exit 2 is this tool's "not accepted", so a mistyped flag
    read, to a script, as a credential that did not verify (2026-10-01)."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(4, "%s: error: %s\n" % (self.prog, message))


#: The flag that checks another artifact from the command line, and for a link of a chain the mode
#: flag it is read beside (_MODE_FLAGS). --verify-dir skips such an artifact and names this, so a
#: stranger who points it at the wrong directory learns where the file is checked.
_FLAG_FOR_FORMAT = {
    _AGENT_GRANT_FORMAT: "--agent-grant",
    _AGENT_PROOF_FORMAT: "--agent-proof beside --agent-grant",
    _HOLDER_BINDING_FORMAT: "--holder-binding beside --agent-grant",
    _GRANT_REVOCATION_FORMAT: "--grant-revocation beside --agent-grant",
    _EPOCH_CHECKPOINT_FORMAT: "--epoch-checkpoint beside --zk-proof",
    _MANIFEST_FORMAT: "--trusted-manifest beside --zk-proof",
    _TRUST_LIST_FORMAT: "--trust-list beside --zk-proof",
    _STATUS_ASSERTION_FORMAT: "--status-assertion beside --pack",
    _PRESENTATION_FORMAT: "--presentation",
}
#: Every other artifact this verifier implements. A file stating one of these formats is no pack,
#: and the row or message says where it is checked. Any other `format` (another major of the pack's,
#: an empty text, a name nothing here has) is a pack this verifier refuses, with verify_pack's note.
_OTHER_ARTIFACT_FORMATS = frozenset(_FLAG_FOR_FORMAT) | {
    _ATTESTATION_FORMAT, _REVOCATION_FEED_FORMAT, _STATUS_BUNDLE_FORMAT, _EXCHANGE_RECEIPT_FORMAT,
    _EXCHANGE_MINT_FORMAT, _EXCHANGE_REQUEST_FORMAT, _TIMESTAMP_FORMAT, _REGISTRY_FORMAT,
    _SIGNED_DOCUMENT_FORMAT, _ID_TOKEN_FORMAT, _STH_FORMAT, _COSIGNATURE_FORMAT, _PUBLICATION_FORMAT,
    _CHAIN_CHECKPOINT_FORMAT, _CHAIN_ANCHOR_FORMAT, _QR_FORMAT, _EPOCH_LEAVES_FORMAT, _HOLDER_PROOF_FORMAT,
}


#: The flags each mode reads, beyond the crypto mode. A flag the chosen mode would ignore is
#: refused before any file is read: --presentation took --status-assertion and did not read it, so
#: a revoked assertion named there left exit 0 standing; --zk-proof took --issuer-anchor, and a
#: pack --max-window, and read neither (2026-10-01).
_MODE_FLAGS = {
    "--selftest": {"selftest"},
    "--verify-dir": {"verify_dir"},
    "--agent-grant": {"agent_grant", "holder_binding", "credential", "grant_revocation", "agent_proof",
                      "action", "service_nonce", "verifier_scope", "issuer_anchor", "trusted_anchor",
                      "context", "signature_only", "json"},
    "--qr-frames": {"qr_frames", "issuer_anchor", "trusted_anchor", "max_window", "context", "nonce",
                    "verifier_scope", "signature_only", "json"},
    "--presentation": {"presentation", "issuer_anchor", "trusted_anchor", "max_window", "context",
                       "nonce", "verifier_scope", "signature_only", "json"},
    "--zk-proof": {"zk_proof", "epoch_checkpoint", "trusted_manifest", "trusted_anchor", "issuer_anchor",
                   "context", "nonce", "max_window", "min_anonymity_set", "require_signed_attestation",
                   "trust_list", "signature_only", "json"},
    "--pack with --status-assertion": {"pack", "status_assertion", "max_window", "issuer_anchor",
                                       "trusted_anchor", "signature_only", "json"},
    "--pack without --status-assertion": {"pack", "issuer_anchor", "trusted_anchor", "signature_only",
                                          "json"},
}
_ALWAYS = {"pqc_provider", "dev_placeholder"}


def _mode_of(args):
    """The mode a run takes, in the order main dispatches."""
    if args.selftest:
        return "--selftest"
    if args.verify_dir:
        return "--verify-dir"
    if args.agent_grant:
        return "--agent-grant"
    if args.qr_frames:
        return "--qr-frames"
    if args.presentation:
        return "--presentation"
    if args.zk_proof:
        return "--zk-proof"
    if args.status_assertion:
        return "--pack with --status-assertion"
    return "--pack without --status-assertion"


class _Counted(argparse.Namespace):
    """A namespace that counts how often each flag was set, which is once per time it was given
    when no defaults are applied."""

    def __setattr__(self, name, value):
        counts = self.__dict__.setdefault("_counts", {})
        counts[name] = counts.get(name, 0) + 1
        super().__setattr__(name, value)


def _given(ap, argv):
    """(given, repeated): the flags the command line names, whatever their values, since a flag
    given its default value is still one the caller expects read; and those given more than once
    whose second value replaced the first. `--issuer-anchor A --issuer-anchor B` trusted B alone,
    and `--pack X --pack Y` decided Y (2026-10-01). Parses again with no defaults, so call it last."""
    for a in ap._actions:
        a.default = argparse.SUPPRESS
    ns = ap.parse_args(argv, namespace=_Counted())
    counts = ns.__dict__.pop("_counts", {})
    replacing = {a.dest for a in ap._actions if isinstance(a, argparse._StoreAction)}
    return set(vars(ns)), {d for d, n in counts.items() if n > 1 and d in replacing}


def main(argv=None):
    # A character the output stream cannot encode is written as a backslash escape: a lone
    # surrogate in an echoed field raised UnicodeEncodeError out of print, a traceback and exit 1,
    # which the README gives to --qr-frames alone. A test's StringIO has no reconfigure.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    ap = _Parser(description="Detached authenticity verifier for a Polaris credential.")
    ap.add_argument("--pack", help="authenticity pack JSON file (default: stdin)")
    ap.add_argument("--presentation", help="a polaris-presentation/1 JSON file (P8.6): the credential with a stapled status "
                                           "assertion, decided offline")
    ap.add_argument("--qr-frames", help="a file of polaris-qr/1 frames, one per line, as scanned from a wallet (P8.6)")
    ap.add_argument("--status-assertion",
                    help="a signed status assertion JSON file (P3.6): with --pack, decide "
                         "ACCEPT/REJECT fully OFFLINE (authenticity + fresh, bound, ACTIVE status)")
    ap.add_argument("--max-window", type=int, default=None,
                    help="reject a status assertion whose validity window exceeds this many seconds")
    ap.add_argument("--issuer-anchor", help="JSON file of the issuer's published verification key(s)")
    # 2026-09-17, from the design-intent review. Without a trust root this tool can say a
    # signature is genuine and nothing about whose key made it, and it used to say that with
    # exit 0 -- indistinguishable, to anything branching on exit status, from a verification
    # against a trust root that matched. A genuine signature is not a trusted issuer. The
    # default now abstains (exit 2) when no trust root was given; this flag is how a caller
    # says that answering authenticity alone is what they actually wanted. Same reasoning as
    # --pqc-provider one field over: the mode a run uses is something the caller states.
    ap.add_argument("--signature-only", action="store_true",
                    help="answer cryptographic validity alone, with issuer trust NOT "
                         "evaluated; without this a run with no --issuer-anchor abstains")
    ap.add_argument("--json", action="store_true", help="machine-readable verdict")
    # Section 5 of the product contract. No default, and deliberately no environment
    # variable: the mode a run uses is something the caller states, not something the
    # machine's installed packages decide for them.
    ap.add_argument("--pqc-provider", choices=("oqs", "cryptography", "auto"),
                    help="the REAL ML-DSA backend this run must use; startup is refused if "
                         "it is not usable here")
    ap.add_argument("--dev-placeholder", action="store_true",
                    help="run with NO real cryptography: development only. Every verdict and "
                         "log line is stamped crypto=DEV-PLACEHOLDER")
    ap.add_argument("--verify-dir", help="re-verify every published vector in a directory")
    ap.add_argument("--selftest", action="store_true",
                    help="prove the path end-to-end with a live ML-DSA-65 round-trip (needs liboqs)")
    ap.add_argument("--zk-proof", help="a holder's ZK inclusion proof bundle JSON (P3.2d): with "
                    "--epoch-checkpoint and --trusted-manifest, decide a cross-authority proof OFFLINE")
    ap.add_argument("--epoch-checkpoint", help="a foreign authority's signed epoch checkpoint JSON")
    ap.add_argument("--trust-list", help="a signed trust list JSON from an authority you trust, read "
                    "beside --zk-proof: a proof is refused when the list says that the key of its issuer, "
                    "or of the authority that vouches for the issuer, is compromised. With --signature-only "
                    "and no trust anchor, the list's publisher is not judged")
    ap.add_argument("--min-anonymity-set", type=int, default=DEFAULT_MIN_ANONYMITY_SET,
                    help="refuse a proof against a foreign epoch with fewer members than this "
                         "(default %(default)s, the issuing authority's own default)")
    ap.add_argument("--trusted-manifest", action="append",
                    help="a federation manifest the relying party trusts (repeatable)")
    ap.add_argument("--require-signed-attestation", action="store_true",
                    help="with --zk-proof, count only an attestation edge signed by the attesting "
                         "agency; without it a version 1 unsigned edge is accepted")
    ap.add_argument("--trusted-anchor", help="an anchor public key hex the relying party trusts")
    ap.add_argument("--context", type=int, help="the presented context id (for --zk-proof); with "
                                                "--agent-grant, this service's context")
    ap.add_argument("--nonce", default=None,
                    help="the challenge nonce the proof must carry: a holder proof's verifier nonce "
                         "with --presentation, an integer with --zk-proof")
    ap.add_argument("--agent-grant", help="a polaris-agent-grant/1 JSON file (P9.8): decide an agent's "
                                          "delegated authority OFFLINE")
    ap.add_argument("--holder-binding", help="the issuer-signed holder-key binding the grant chains to")
    ap.add_argument("--credential", help="the credential that binding is about")
    ap.add_argument("--grant-revocation", help="a polaris-grant-revocation/1 the holder published")
    ap.add_argument("--agent-proof", help="a polaris-agent-proof/1: the agent's signature over this action")
    ap.add_argument("--action", help="the action the agent is asking to perform")
    ap.add_argument("--service-nonce", help="the nonce THIS service issued for this request")
    ap.add_argument("--verifier-scope", help="this verifier's own scope (P9.4): reports the pairwise "
                                             "handle to key records by instead of the token value")
    args = ap.parse_args(argv)

    mode = _mode_of(args)
    given, repeated = _given(ap, argv)
    if repeated:
        print("polaris-verify: %s given more than once; refusing to start rather than read only the "
              "last" % ", ".join(sorted("--" + d.replace("_", "-") for d in repeated)), file=sys.stderr)
        return 4
    ignored = sorted("--" + d.replace("_", "-") for d in given - _ALWAYS - _MODE_FLAGS[mode])
    if ignored:
        print("polaris-verify: %s does not read %s; refusing to start rather than ignore %s"
              % (mode, ", ".join(ignored), "them" if len(ignored) > 1 else "it"), file=sys.stderr)
        return 4

    # Refuse to start before doing anything else, including reading the caller's files.
    _mode, _err = resolve_crypto_mode(args.pqc_provider, args.dev_placeholder)
    if _err:
        print("polaris-verify: %s" % _err, file=sys.stderr)
        return 4
    if _mode == CRYPTO_DEV_PLACEHOLDER:
        set_dev_placeholder_mode(True)
        print("polaris-verify: crypto=%s -- NOTHING VERIFIED HERE IS AUTHENTICATED. "
              "Development use only." % CRYPTO_DEV_PLACEHOLDER, file=sys.stderr)
    else:
        print("polaris-verify: crypto=%s" % _mode, file=sys.stderr)

    if args.selftest:
        return selftest()
    if args.verify_dir:
        return verify_dir(args.verify_dir)

    if args.agent_grant:
        # P9.8: a service decides an agent's authority with no network. Every link is
        # reported, because "this grant was revoked" and "this agent does not hold the key it
        # names" call for different responses at the service.
        try:
            grant = _json_loads(open(args.agent_grant).read())
            binding = _json_loads(open(args.holder_binding).read()) if args.holder_binding else None
            credential = _json_loads(open(args.credential).read()) if args.credential else None
            revocation = _json_loads(open(args.grant_revocation).read()) if args.grant_revocation else None
            agent_proof = _json_loads(open(args.agent_proof).read()) if args.agent_proof else None
            anchor = _anchor_keys(args)
        except (OSError, ValueError) as e:
            print("could not read the grant / binding / credential / revocation / proof: %s" % _echo(e),
                  file=sys.stderr)
            return 3
        verdict = verify_agent_grant(grant, binding=binding, credential=credential,
                                     requested_action=args.action, revocation=revocation,
                                     agent_proof=agent_proof, expected_nonce=args.service_nonce,
                                     anchor_keys=anchor, verifier_scope=args.verifier_scope,
                                     expected_context=args.context, signature_only=args.signature_only)
        # The same rule as a pack (_pack_exit): a chain can be whole and still signed by an
        # issuer nobody here trusts, so without a trust root the run abstains. Before this change the
        # --json verdict said usable true beside that exit 2; it now says what the exit code says.
        held = None
        if (verdict["usable"] or verdict["note"] == _NO_ISSUER_ANCHOR) \
                and verdict["issuer_trusted"] is None and not args.signature_only:
            held = ("abstain: no --issuer-anchor, so nothing here establishes that the credential "
                    "behind this grant was issued by anyone you trust. Pass --issuer-anchor to "
                    "decide it, or --signature-only to say that cryptographic validity alone is "
                    "the question.")
            verdict = dict(verdict, usable=False, note=held)
        if args.json:
            print(json.dumps(stamp_crypto(verdict, _mode), indent=2))
        else:
            # Each link is True, False or None, printed as that literal. Code scanning reads any
            # value named for a credential as a secret and flagged "credential valid"; it is a
            # boolean, and printing the literal says so without changing a byte of the output.
            for label, key in (("usable", "usable"), ("grant authentic", "grant_authentic"),
                               ("fresh", "fresh"), ("credential valid", "credential_authentic"),
                               ("issuer trusted", "issuer_trusted"), ("principal bound", "principal_bound"),
                               ("action in scope", "action_in_scope"), ("revoked", "revoked"),
                               ("agent proved", "agent_proved"), ("context matches", "context_matches")):
                print("%-18s%s" % (label + ":", _tri(verdict.get(key))))
            if verdict["pairwise_handle"]:
                print("handle:           %s (correlation: %s)"
                      % (_echo(verdict["pairwise_handle"]), _echo(verdict["correlation"])))
            if verdict["note"]:
                print("note:             %s" % _echo(verdict["note"]))
        if held:
            print(held, file=sys.stderr)
        return 0 if verdict["usable"] else 2
    if args.presentation or args.qr_frames:
        try:
            if args.qr_frames:
                with open(args.qr_frames) as fh:
                    frames = [ln for ln in fh.read().splitlines() if ln.strip()]
                presentation, reason = decode_presentation_frames(frames)
                if presentation is None:
                    print("could not decode the QR frames: %s" % reason, file=sys.stderr)
                    return 1
            else:
                with open(args.presentation) as fh:
                    presentation = _json_loads(fh.read())
            anchor = _anchor_keys(args)
        except (OSError, ValueError) as e:
            print("could not read the presentation / anchor: %s" % _echo(e), file=sys.stderr)
            return 3
        # 2026-09-30: --nonce and --verifier-scope reached only other paths, so a holder proof
        # was never held to this service's nonce here: a captured proof replayed.
        verdict = verify_presentation(presentation, anchor_keys=anchor, max_window_seconds=args.max_window,
                                      expected_context=args.context, expected_nonce=args.nonce,
                                      verifier_scope=args.verifier_scope, signature_only=args.signature_only)
        # 2 is "not accepted" in the README's exit-code table; 1 is only for frames that do not
        # decode (above). Until 2026-09-28 an unusable presentation exited 1.
        # 2026-09-30: and until then a presentation with no --issuer-anchor exited 0, the one
        # path where a credential and status assertion signed by anybody's key were accepted
        # without the abstention the pack and stapled paths make.
        # 2026-10-21: the two abstentions printed usable_offline true and exited 2. The library now
        # withholds usable_offline for each and names it in the note; a verdict usable anyway is
        # held here before it is printed, as on the stapled and zero-knowledge paths.
        withheld = set() if verdict["usable_offline"] else set((verdict.get("note") or "").split("; "))
        only_missing = verdict["usable_offline"] or withheld <= {_NO_HOLDER_NONCE, _NO_ISSUER_ANCHOR}
        held = None
        if only_missing and (verdict.get("holder") or {}).get("present") and args.nonce is None:
            held = ("abstain: the presentation carries a holder proof and no --nonce was given, so "
                    "nothing here shows the proof was made for this service rather than replayed. "
                    "Pass the nonce this service issued with --nonce.")
        elif only_missing and verdict["issuer_trusted"] is None and not args.signature_only:
            held = ("abstain: no --issuer-anchor, so issuer trust was NOT evaluated for this "
                    "presentation. A genuine signature is not a trusted issuer. Pass "
                    "--issuer-anchor to decide it, or --signature-only to say that cryptographic "
                    "validity alone is the question.")
        if held and verdict["usable_offline"]:
            verdict = dict(verdict, usable_offline=False, note=held)
        if args.json:
            print(json.dumps(stamp_crypto(verdict, _mode), indent=2))
        else:
            print("usable offline: %s%s" % (verdict["usable_offline"], (" (%s)" % _echo(verdict["note"])) if verdict.get("note") else ""))
        if held:
            print(held, file=sys.stderr)
        return 0 if verdict["usable_offline"] else 2
    if args.zk_proof:
        # A value of the wrong type is an argument this run does not take: 4 before any file is
        # read, as argparse's own type errors are. It exited 3 after reading them (2026-10-01).
        try:
            zk_nonce = None if args.nonce is None else int(args.nonce)
        except ValueError:
            print("--nonce must be an integer for --zk-proof: the proof's public input is one",
                  file=sys.stderr)
            return 4
        try:
            proof = _json_loads(open(args.zk_proof).read())
            checkpoint = _json_loads(open(args.epoch_checkpoint).read()) if args.epoch_checkpoint else {}
            manifests = [_json_loads(open(m).read()) for m in (args.trusted_manifest or [])]
            trust_list = None
            if args.trust_list is not None:
                # Named is given: an empty name is a file that cannot be read, and a file holding
                # `null` a list that is not usable. Neither is a run with no list.
                trust_list = _json_loads(open(args.trust_list).read())
                trust_list = {} if trust_list is None else trust_list
            anchor = _anchor_keys(args)
        except Exception as e:
            print("could not read the ZK proof / checkpoint / manifest / trust list / anchor: %s" % _echo(e),
                  file=sys.stderr)
            return 3
        verdict = verify_cross_authority_zk(
            proof, checkpoint, args.context, manifests, max_window_seconds=args.max_window,
            trusted_anchors=anchor, expected_nonce=zk_nonce, min_anonymity_set=args.min_anonymity_set,
            require_signed_attestation=args.require_signed_attestation, signature_only=args.signature_only,
            trust_list=trust_list)
        # The rules of every other path. --trusted-anchor alone reached this path, and with no
        # trust root every manifest named was trusted: a manifest is its authority's word about
        # itself (WIRE-SPEC 3.1). And a proof checked against no challenge is replayable, as a
        # holder proof is on the presentation path (2026-10-01). The library refuses a run with no
        # trust root itself since this change; here that refusal is the abstention it always was.
        held = None
        no_root = anchor is None and not args.signature_only
        if no_root and (verdict["decision"] == "accept" or verdict.get("reasons") == [_NO_TRUST_ANCHORS]):
            held = ("abstain: no --trusted-anchor or --issuer-anchor, so nothing here establishes that "
                    "the authority attesting the checkpoint's issuer is one you trust. Pass a trust "
                    "root, or --signature-only to say that the proof and its binding are the question.")
        elif verdict["decision"] == "accept" and zk_nonce is None:
            held = ("abstain: no --nonce, so nothing here shows the proof was made for this service "
                    "rather than replayed. Pass the nonce this service issued with --nonce.")
        if held:
            # The printed verdict says what the exit code says; an accept that exits 2 read as one.
            verdict = dict(verdict, decision="abstain", reasons=list(verdict.get("reasons") or []) + [held])
        if args.json:
            print(json.dumps(stamp_crypto(verdict, _mode), indent=2))
        else:
            print("decision: %s" % verdict["decision"])
            for r in verdict.get("reasons", []):
                print("  - %s" % _echo(r))
            # WIRE-SPEC section 4, rule 4: a verdict made with a list says what it knew of both keys.
            if verdict.get("key_status") is not None:
                print("  - trust list: the issuer's key is %s, the key of the authority that vouches for it is %s%s"
                      % (verdict["key_status"], verdict.get("voucher_key_status") or "not known: no authority vouches",
                         "; no trust anchor was given, so the list's publisher was not judged" if anchor is None else ""))
            # WIRE-SPEC 3.14: a verifier that accepts an unsigned edge MUST report that it did.
            if verdict.get("attestation_signed") is False:
                print("  - the trust edge is unsigned (version 1): the manifest's signature carries "
                      "it, not the attesting agency's; --require-signed-attestation refuses it")
        if held:
            print(held, file=sys.stderr)
            return 2
        # The verifier's own abstain is the one decision a missing polaris-zk binary makes: the
        # check could not run (3), not a proof that failed (2), which it exited until 2026-10-01.
        if verdict["decision"] == "abstain":
            print("abstain: %s" % "; ".join(_echo(r) for r in verdict.get("reasons") or ["the proof could not be checked"]),
                  file=sys.stderr)
            return 3
        return 0 if verdict["decision"] == "accept" else 2

    try:
        raw = open(args.pack).read() if args.pack else sys.stdin.read()
        pack = _json_loads(raw)
    except Exception as e:
        print("could not read the authenticity pack: %s" % _echo(e), file=sys.stderr)
        return 3
    # Another signed artifact handed to --pack was reported as a signature that did not verify. It
    # is not a pack, which the README's exit 2 names; the library verifies it (2026-10-01). The
    # --json verdict carries the refusal in the keys a pack verdict and a stapled one are read by.
    # A format no artifact here has goes on to verify_pack, which refuses it as the library does.
    fmt = pack.get("format") if isinstance(pack, dict) else None
    if isinstance(fmt, str) and fmt in _OTHER_ARTIFACT_FORMATS:
        note = ("not an authenticity pack: this is a %s. From the command line polaris-verify decides "
                "packs, presentations and QR frames, agent grants and zero-knowledge proofs; the "
                "library verifies every artifact (see the README)." % fmt)
        if args.json:
            print(json.dumps(stamp_crypto({"decision": "reject", "signature_valid": False,
                                           "issuer_trusted": None, "reasons": [note], "note": note},
                                          _mode), indent=2))
        print(note, file=sys.stderr)
        return 2
    try:
        anchor = _anchor_keys(args)
    except Exception as e:
        print("could not read the issuer anchor: %s" % _echo(e), file=sys.stderr)
        return 3

    # P3.6: with a stapled status assertion, decide the whole thing OFFLINE.
    if args.status_assertion:
        try:
            assertion = _json_loads(open(args.status_assertion).read())
        except Exception as e:
            print("could not read the status assertion: %s" % _echo(e), file=sys.stderr)
            return 3
        verdict = verify_stapled(pack, assertion, max_window_seconds=args.max_window, anchor_keys=anchor,
                                 signature_only=args.signature_only)
        # The library abstains on this itself since this change; an accept without evaluated trust is
        # still held here, whichever verdict function produced it.
        held = verdict["decision"] == "accept" and not args.signature_only and not (
            verdict.get("credential", {}).get("trust_evaluated")
            and verdict.get("status_assertion", {}).get("trust_evaluated"))
        if held:
            # The printed verdict says what the exit code says: it read "accept" with exit 2
            # whenever the trust abstention below decided the run (2026-10-01).
            verdict = dict(verdict, decision="abstain", reasons=list(verdict.get("reasons") or []) + [
                "no --issuer-anchor: issuer trust was not evaluated"])
        if args.json:
            print(json.dumps(stamp_crypto(verdict, _mode), indent=2))
        else:
            print("decision:         %s" % verdict["decision"].upper())
            print("authentic:        %s" % verdict["authentic"])
            print("status:           %s" % _echo(verdict["status"]))
            print("fresh:            %s" % verdict["fresh"])
            print("bound:            %s" % verdict["bound"])
            for r in verdict["reasons"]:
                print("  - %s" % _echo(r))
        if verdict["decision"] == "abstain":
            print("abstain: no --issuer-anchor, so issuer trust was NOT evaluated for the "
                  "credential, the status assertion, or both. A genuine signature is not a "
                  "trusted issuer. Pass --issuer-anchor to decide it, or --signature-only to "
                  "say that cryptographic validity alone is the question.", file=sys.stderr)
        return 0 if verdict["decision"] == "accept" else 2

    verdict = verify_pack(pack, anchor)
    if args.json:
        print(json.dumps(stamp_crypto(verdict, _mode), indent=2))
    else:
        print("crypto:           %s" % _mode)
        print("token:            %s" % _echo(verdict["token_value"]))
        print("algorithm:        %s" % _echo(verdict["algorithm"]))
        print("signature_valid:  %s" % verdict["signature_valid"])
        if verdict["witnesses"]:
            print("witnesses:        %s" % ", ".join(verdict["witnesses"]))
        if verdict["issuer_trusted"] is not None:
            print("issuer_trusted:   %s" % verdict["issuer_trusted"])
        else:
            print("issuer_trusted:   null (trust was NOT evaluated: no --issuer-anchor)")
        if verdict["note"]:
            print("note:             %s" % _echo(verdict["note"]))
    return _pack_exit(verdict, args.signature_only)


if __name__ == "__main__":
    sys.exit(main())
