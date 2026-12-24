# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/card/without-a-phone/walk.py: a person with a card and no phone, at a counter with no connection.

This file plays the office, the cards and the people. The reader is reader.py, in a process of its own that
is started without a network.

    python3 lab/card/without-a-phone/walk.py

exit 0 when every answer is the expected one, 3 when one is not, 1 when a step failed, 2 when something this
needs is missing.
"""
import datetime
import hashlib
import http.server
import json
import os
import pathlib
import secrets
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True      # the walk leaves nothing behind, no compiled files either

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa, utils
    import reader
except ImportError as missing:
    print("this needs the Python package cryptography, 50 or later: %s" % missing, file=sys.stderr)
    sys.exit(2)
from reader import cp, em, verifier  # noqa: E402

PIN, WRONG = "2580", "1379"
HEAD = ("", "answer    what is put on the reader, and the reason", "--------  " + "-" * 60)
YEAR = 365 * reader.DAY


def point(key):
    """A P-256 public key as the card profile writes it."""
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def blank_card(pin):
    """An emulated card with a PIN and no ID. It makes its own key when the office asks, and gives out only the
    public half."""
    keys = {}

    def generate(slot):
        keys[slot] = ec.generate_private_key(ec.SECP256R1())
        return point(keys[slot])

    def sign(slot, body):
        r, s = utils.decode_dss_signature(keys[slot].sign(body, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    return em.SoftwareToken(card_object=None, normal_pin=pin, puk=secrets.token_hex(8),
                            slot_secret_normal=os.urandom(32), sign_with_slot=sign, generate_keypair=generate)


def write(card, make):
    """Have a blank card make its key, and put on it what `make` returns for the public half."""
    card.transmit(em.select())
    key = em.parse_generated_keys(card.transmit(em.generate_keypair()))[0]
    if not em.is_ok(card.transmit(em.put_card_object(make(key)))):
        sys.exit("the card did not take the ID")
    card.reset()
    return card


def copy_of(card, pin):
    """Everything a card gives out, on another card. The other card has a key of its own."""
    card.transmit(em.select())
    card.transmit(em.verify_pin(pin))
    taken = em.payload(card.transmit(em.get_card_object()))
    card.reset()
    return write(blank_card(pin), lambda key: taken)


class Office:
    """An office that issues IDs: two signing keys made here, and the numbers of the IDs it ended."""

    def __init__(self, agency_id, name):
        self.agency_id, self.name, self.ended = agency_id, name, []
        self.p256, self.ml_dsa = ec.generate_private_key(ec.SECP256R1()), mldsa.MLDSA65PrivateKey.generate()
        self.ml_dsa_hex = self.ml_dsa.public_key().public_bytes_raw().hex()

    def issue(self, pin):
        """(the card, the number of the ID on it)."""
        number, now = "TKN-TEST-%s" % secrets.token_hex(6).upper(), int(time.time())
        return write(blank_card(pin), lambda key: cp.build_card(
            token_value=number, issuing_authority=self.agency_id, activation_sequence=1, issued_at=now,
            expires_at=now + 10 * YEAR, card_key_classical=key, sign_pq=self.ml_dsa.sign,
            sign_classical=lambda digest: self.p256.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))))), number

    def keys(self):
        return {"agency_id": self.agency_id, "name": self.name, "p256_hex": point(self.p256).hex(),
                "ml_dsa_65_hex": self.ml_dsa_hex}

    def list_of_ended(self, days=1):
        """The signed list as Polaris publishes it: good for one day."""
        now = datetime.datetime.now(datetime.timezone.utc)
        made, until = (t.strftime("%Y-%m-%dT%H:%M:%SZ") for t in (now, now + datetime.timedelta(days=days)))
        leaves = sorted(verifier.revocation_leaf(number) for number in self.ended)
        listed = {"format": "polaris-revocation-feed/1", "authority": {"agency_id": self.agency_id, "name": self.name},
                  "epoch_number": 1, "as_of": made, "revoked_root_hex": verifier.revoked_root(leaves),
                  "revoked_count": len(leaves), "revoked_leaves": leaves, "issued_at": made, "expires_at": until,
                  "algorithm": "ML-DSA-65"}
        digest = hashlib.sha3_256(json.dumps(listed, sort_keys=True, separators=(",", ":")).encode()).digest()
        return dict(listed, public_key_hex=self.ml_dsa_hex, signature_hex=self.ml_dsa.sign(digest).hex())


def publish(office):
    """Serve what the office publishes on this computer's own address. Returns the server."""
    class Desk(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            made = {"/keys": office.keys, reader.list_path(office.agency_id): office.list_of_ended}.get(self.path)
            if made is None:
                self.send_error(404)
                return
            body = json.dumps(made()).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *said):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Desk)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def cut():
    """The start of a command that runs a program without a network on this computer, or None."""
    for command in (["sandbox-exec", "-p", "(version 1)(allow default)(deny network*)"],     # macOS
                    ["unshare", "--map-root-user", "--net"]):                                # Linux
        if shutil.which(command[0]) and not subprocess.run([*command, "true"], capture_output=True).returncode:
            return command
    return None


def update(address, folder):
    """The reader fetches what it keeps, in a process that has a connection."""
    if subprocess.run([sys.executable, "-B", str(HERE / "reader.py"), "update", address, folder]).returncode:
        sys.exit("the reader could not be updated")


class Counter:
    """The reader in a process without a network. A card is put on it by passing its bytes through a pipe."""

    def __init__(self, folder):
        self.process = subprocess.Popen([*cut(), sys.executable, "-B", str(HERE / "reader.py"), "counter", folder],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.no_answer = self.hear()["no_answer"]

    def hear(self):
        line = self.process.stdout.readline()
        if not line:
            sys.exit("the reader stopped")
        return json.loads(line)

    def tell(self, line):
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()

    def put(self, card, pin, number, days_ahead=0):
        self.tell(json.dumps({"pin": pin, "number": number, "days_ahead": days_ahead}))
        while True:
            heard = self.hear()
            if "answer" in heard:
                card.reset()
                return heard["answer"]
            self.tell(card.transmit(bytes.fromhex(heard["card"])).hex())

    def close(self):
        self.process.stdin.close()
        self.process.wait()
        self.process.stdout.close()


def step(number, title, *lines):
    print("\n%d. %s" % (number, title))
    for line in lines:
        print(("   " + line).rstrip())


def row(title, expected, answer):
    """Print one row of the table. Returns whether the answer is the expected one."""
    label, words = answer
    print("   %-9s %s" % ("ACCEPTED" if label == reader.ACCEPTED else "REFUSED", title))
    print(textwrap.fill("%s." % (words if label == reader.ACCEPTED else "%s: %s" % (label, words)), 100,
                        initial_indent=" " * 13, subsequent_indent=" " * 13))
    if label != expected:
        print("             NOT EXPECTED: the answer here should be: %s." % (
            expected if expected == reader.ACCEPTED else "refused, " + expected))
    return label == expected


def main():
    if cut() is None:
        print("this computer has no way to start a program without a network: macOS has sandbox-exec, and Linux has "
              "unshare, which some systems keep from ordinary users", file=sys.stderr)
        return 2
    office, stranger, homemade = Office(1, "Harbor Identity Office"), Office(2, "Summit Identity Office"), Office(1, "")
    print("A card, no phone, no connection")

    card, number = office.issue(PIN)
    ended, ended_number = office.issue(PIN)
    later, later_number = office.issue(PIN)
    office.ended.append(ended_number)
    step(1, "%s issues three test IDs" % office.name,
         "Each ID is on a card of its own, signed with ML-DSA-65 and with P-256, and opens with a PIN.",
         "The cards are emulated: each is a program that answers as the card profile says.",
         "Each person also gets the number of the ID on a slip of paper, such as %s." % number,
         "Nobody has a phone. One of the three IDs is ended before the reader is updated.")

    server = publish(office)
    address = "http://127.0.0.1:%d" % server.server_port
    with tempfile.TemporaryDirectory(prefix="card-without-a-phone-") as folder:
        update(address, folder)
        listed = json.loads((pathlib.Path(folder) / "ended.json").read_text(encoding="utf-8"))
        step(2, "The reader at the counter is updated while it has a connection",
             "It keeps the office's public keys and the office's signed list of ended IDs.",
             "The list is from %s, good until %s, and has %d entry." % (
                 reader.said(listed["as_of"]), reader.said(listed["expires_at"]), listed["revoked_count"]))

        counter = Counter(folder)
        if reader.no_answer_from(address + reader.list_path(office.agency_id)):
            sys.exit("the office does not answer, so this shows nothing about the reader's connection")
        step(3, "The connection is cut",
             "The reader now runs in a process without a network.",
             "It asked the office for a newer list: %s." % counter.no_answer,
             "The office was there: the same question from outside that process got an answer.")

        step(4, "At the counter: a card on the reader, a PIN typed in, the number from the slip", *HEAD)
        good = [
            row("the card, with its PIN and its number", reader.ACCEPTED, counter.put(card, PIN, number)),
            row("the same card, with a wrong PIN", reader.WRONG_PIN, counter.put(card, WRONG, number)),
            row("a copy of the card, made without its key", reader.COPIED,
                counter.put(copy_of(card, PIN), PIN, number)),
            row("a card of an office this reader does not know", reader.UNKNOWN_OFFICE,
                counter.put(*with_pin(stranger.issue(PIN)))),
            row("a homemade card that names the office", reader.FORGED, counter.put(*with_pin(homemade.issue(PIN)))),
            row("a card whose ID was ended before the reader's last update", reader.ENDED,
                counter.put(ended, PIN, ended_number)),
            row("the same card, with the number of an ID that still stands", reader.OTHER_NUMBER,
                counter.put(ended, PIN, number))]
        office.ended.append(later_number)
        good.append(row("a card whose ID was ended after the reader's last update", reader.ACCEPTED,
                        counter.put(later, PIN, later_number)))
        counter.close()

        update(address, folder)
        counter = Counter(folder)
        step(5, "The next update, and the connection is cut again", *HEAD)
        good += [
            row("the card whose ID was ended in between", reader.ENDED, counter.put(later, PIN, later_number)),
            row("the first card, on a reader not updated for two days (its clock is set ahead)", reader.TOO_OLD,
                counter.put(card, PIN, number, days_ahead=2))]
        counter.close()
    server.shutdown()
    server.server_close()
    print("\n%d of %d answers are the expected ones." % (sum(good), len(good)))
    return 0 if all(good) else 3


def with_pin(issued):
    card, number = issued
    return card, PIN, number


if __name__ == "__main__":
    sys.exit(main())
