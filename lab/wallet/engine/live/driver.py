# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The driver of a live run: the engine as run.sh built it, on a network where it can reach front.py alone.

usage: driver.py rig [ROW ...]        the rows that show the run itself can be trusted (rows.py)
       driver.py rehearsal [ROW ...]  the rows a verifier has to refuse, with polaris-oid4vp as the verifier
       driver.py walt.id | eudi [ROW ...]  the second table with that verifier (verifiers.py), after the first if no row is named
       driver.py suite W1|W2 [MODULE ...]  the OpenID Foundation's conformance suite and its plan for a wallet (suite.py)
       driver.py suite W3|W4 [GROUP/MODULE ...]  the same for a request a page makes (suite_page.py)

The network is made for one run. It is internal and isolated: Docker gives it no way out, and gives
the machine it runs on no address there. Its addresses are in 3000::/64, which IANA has reserved and
given to nobody, so the engine's rule on public addresses admits them as it stands. The engine gets
no option of its own for this. The JVM's trust store holds the root made for the run, and nothing else.

Before the first request the driver asks the front for a value it made for this run, and before each
engine it compares the hash of the engine's files with the hash of what was built. Either one
different ends the run. The holder's yes is given only for a view that shows exactly the claims
and values the caller expects.

What a run prints is made of row names, codes, counts and a verifier's reason without its long words
and numbers. The requests themselves, with their nonces, keys and addresses, stay in memory; Docker is
told to keep no log of any container.

Needs ENGINE_INSTALL and ENGINE_IMAGE as run.sh sets them, cryptography 45 or later, and Docker 28
or later; all but the first need ENGINE_COPIES too, the directory copies.py made from that engine.
"""

import base64
import contextlib
import hashlib
import json
import os
import pathlib
import queue
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "witness"))
import copies  # noqa: E402
import engine_process  # noqa: E402
import test_round_trip as round_trip  # noqa: E402
import verifiers  # noqa: E402

PYTHON = "python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
PREFIX = "wallet-live"
NETWORK, PRIVATE, FRONT, ENGINE, BEHIND, BESIDE = (f"{PREFIX}-{part}" for part in ("net", "private", "front", "engine", "verifier", "beside"))
SUBNET = "3000::/64"
# The machine Docker runs on would take the subnet's first address. The two containers have theirs from here, so it stays free.
MACHINE, FRONT_AT, ENGINE_AT = "3000::1", "3000::f", "3000::e"
ISOLATED = "com.docker.network.bridge.gateway_mode_%s=isolated"
VERIFIER, OTHER_NAME = "verifier.example", "other.example"
LIMITS = ["--user", "%d:%d" % (os.getuid(), os.getgid()), "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
          "--log-driver", "none"]


class Stopped(Exception):
    """The run is void: something is not what the driver made or built."""


def docker(*args, check=True, **options):
    try:
        done = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=90, check=False, **options)
    except subprocess.TimeoutExpired:
        # Its text is the whole command, which for a verifier's container can hold a password made for the run.
        raise Stopped("docker %s: no answer in 90 seconds" % args[0]) from None
    if check and done.returncode:
        raise Stopped("docker %s: %s" % (" ".join(args[:2]), done.stderr.strip()))
    return done


def digest(directory):
    """The SHA-256 over the name and content of every file under `directory`."""
    total = hashlib.sha256()
    for file in sorted(path for path in pathlib.Path(directory).rglob("*") if path.is_file()):
        total.update(("%s\0%s\n" % (file.relative_to(directory), hashlib.sha256(file.read_bytes()).hexdigest())).encode())
    return total.hexdigest()


def roots(directory):
    """The run's TLS root and the front's certificate under it, a trust store for each of the root and another one."""
    key, front, other = (round_trip.new_key() for _ in range(3))
    root = round_trip.certificate("Live Root", key, "Live Root", key)
    leaf = round_trip.certificate(VERIFIER, front, "Live Root", key, (x509.SubjectAlternativeName([x509.DNSName(VERIFIER)]), False))
    stranger = round_trip.certificate("Other Root", other, "Other Root", other)
    (directory / "front/front.pem").write_bytes(round_trip.pem(front) + round_trip.pem(leaf))
    (directory / "engine/root.pem").write_bytes(round_trip.pem(root))
    (directory / "engine/anchors.pem").write_bytes(round_trip.pem(round_trip.REQUEST_ANCHOR))
    for name, one in (("root", root), ("other", stranger)):
        (directory / f"engine/{name}.p12").write_bytes(pkcs12.serialize_java_truststore(
            [pkcs12.PKCS12Certificate(one, b"root")], serialization.BestAvailableEncryption(b"wallet-live")))


class Rig:
    """The network, the front and the engines of one run, and `verifier` behind the front, a class of
    verifiers.py or suite.py. Without one, `answer(method, path, body)` is the verifier and gives
    (status, headers, body). It also answers under the names in a verifier's ANSWERS. A verifier's BESIDE
    is a container it needs next to it: the name it looks up, the image and what Docker is told."""

    def __init__(self, verifier=None, front_mark=None):
        self.answer, self.verifier = None, verifier
        self.hosts = {VERIFIER: verifier and "http://%s:%d" % (BEHIND, verifier.PORT), OTHER_NAME: None}
        self.hosts |= dict.fromkeys(getattr(verifier, "ANSWERS", ()))
        self.mark = secrets.token_hex(16)
        self.front_mark = front_mark or self.mark
        self.install = os.environ["ENGINE_INSTALL"]
        self.built = digest(self.install)
        self.copies = {}
        if directory := os.environ.get("ENGINE_COPIES"):
            made = json.loads((pathlib.Path(directory) / "built.json").read_text())
            if made["measured"] != self.built:
                raise Stopped("the copies were made from another engine")
            self.copies = {name: (str(pathlib.Path(directory) / name / copies.INSTALL), built) for name, built in made["copies"].items()}
        self.started, self.events, self.flushes = 0, queue.Queue(), 0

    def __enter__(self):
        there = docker("ps", "-a", "--format", "{{.Names}}").stdout.split() + docker("network", "ls", "--format", "{{.Name}}").stdout.split()
        if taken := {NETWORK, PRIVATE, FRONT, ENGINE, BEHIND, BESIDE} & set(there):
            raise Stopped("already there: %s" % ", ".join(sorted(taken)))
        self.directory = tempfile.TemporaryDirectory(prefix="wallet-live-")
        self.front = None
        try:
            self.set_up(pathlib.Path(self.directory.name))
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        docker("rm", "-f", ENGINE, FRONT, BEHIND, BESIDE, check=False)
        if self.front:
            self.front.wait(30)
        docker("network", "rm", NETWORK, PRIVATE, check=False)
        self.directory.cleanup()

    def set_up(self, directory):
        for part in ("front", "engine", "verifier"):
            (directory / part).mkdir()
        roots(directory)
        self.material = str(directory / "engine")
        (directory / "front/config.json").write_text(json.dumps({"certificate": "/f/front.pem", "mark": self.front_mark, "hosts": self.hosts}))
        (directory / "front/front.py").write_bytes((HERE / "front.py").read_bytes())
        docker("network", "create", "--internal", "-o", ISOLATED % "ipv6", "--ipv6", "--ipv4=false", "--subnet", SUBNET, NETWORK)
        docker("network", "create", "--internal", "-o", ISOLATED % "ipv4", PRIVATE)
        for name in (NETWORK, PRIVATE):
            if json.loads(docker("network", "inspect", name).stdout)[0]["Internal"] is not True:
                raise Stopped("the network %s is not internal" % name)
        names = [option for name in self.hosts for option in ("--network-alias", name)]
        self.front = subprocess.Popen(
            ["docker", "run", "--rm", "-i", "--name", FRONT, "--network", NETWORK, "--ip6", FRONT_AT, *names, *LIMITS, "-v", f"{directory}/front:/f:ro",
             PYTHON, "python", "-B", "/f/front.py", "/f/config.json"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        threading.Thread(target=self.listen, daemon=True).start()
        if self.events.get(timeout=60)["event"] != "ready":
            raise Stopped("the front did not start")
        docker("network", "connect", *(option for name in self.hosts for option in ("--alias", name)), PRIVATE, FRONT)
        self.check_front()
        if self.verifier:
            self.start_verifier(directory / "verifier")

    def start_verifier(self, directory):
        """The verifier's own image on the private network, which has no way out, until it answers."""
        closed = ["-d", "--rm", "--network", PRIVATE, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                  "--read-only", "--tmpfs", "/tmp", "--log-driver", "none", "--pull", "never"]
        if beside := getattr(self.verifier, "BESIDE", None):
            name, image, options = beside
            docker("run", "--name", BESIDE, "--network-alias", name, *closed, *options, image)
        docker("run", "--name", BEHIND, *closed, *self.verifier.options(directory), self.verifier.IMAGE)
        until = time.monotonic() + self.verifier.SECONDS
        while self.call("GET", self.verifier.UP, refused=range(200, 500), or_none=True) is None:
            if time.monotonic() > until:
                raise Stopped("the verifier did not answer in %d seconds" % self.verifier.SECONDS)
            time.sleep(2)

    def call(self, method, path, body=None, refused=(), or_none=False):
        """The verifier's own interface, asked from beside the front: the JSON it gives back. A status other than
        200 ends the run unless `refused` holds it; with `or_none` a verifier that is not there gives None."""
        said = self.http(method, path, body and json.dumps(body).encode(), or_none=or_none)
        if said is None:
            return None
        status, text = said
        if status not in (200, 201) and status not in ([refused] if isinstance(refused, int) else refused):
            raise Stopped("the verifier answered %d to %s %s" % (status, method, self.verifier.place(path)))
        try:
            return json.loads(text)
        except ValueError:
            return {}

    def http(self, method, path, body=None, kind="application/json", or_none=False):
        """One request to the verifier from beside the front, and the status and bytes that come back."""
        ask = ("import base64, http.client, json, sys; q = json.load(sys.stdin); c = http.client.HTTPConnection(q['host'], q['port'], timeout=60); "
               "c.request(q['method'], q['path'], q['body'] and base64.b64decode(q['body']), q['headers']); "
               "r = c.getresponse(); print(json.dumps([r.status, base64.b64encode(r.read()).decode()]))")
        headers = {"Content-Type": kind, "Accept": "application/json", **getattr(self.verifier, "HEADERS", {})}
        said = docker("exec", "-i", FRONT, "python", "-c", ask, check=not or_none, input=json.dumps({
            "host": BEHIND, "port": self.verifier.PORT, "method": method, "path": path, "body": body and base64.b64encode(body).decode(), "headers": headers}))
        if said.returncode:
            return None
        status, came = json.loads(said.stdout)
        return status, base64.b64decode(came)

    # ------------------------------------------------------------------- the front

    def tell(self, **members):
        self.front.stdin.write(json.dumps(members) + "\n")
        self.front.stdin.flush()

    def listen(self):
        for line in self.front.stdout:
            event = json.loads(line)
            if event["event"] != "ask":
                self.events.put(event)
                continue
            status, headers, body = self.answer(event["method"], event["path"], base64.b64decode(event["body"]))
            self.tell(ask=event["ask"], status=status, headers=headers, body=base64.b64encode(body).decode())
        self.events.put({"event": "gone"})

    def heard(self):
        """What reached the front since the last call: "connection", "broken", or a request as "GET /path"."""
        self.flushes += 1
        self.tell(flush=self.flushes)
        seen = []
        while (event := self.events.get(timeout=90))["event"] != "flushed":
            if event["event"] == "gone":
                raise Stopped("the front ended")
            if event["event"] == "request":
                path = event["path"].split("?")[0]
                event["event"] = "%s %s" % (event["method"], self.verifier.place(path) if self.verifier else path)
            seen.append(event["event"])
        return seen

    def check_front(self):
        """The front under the verifier's name gives back the value made for this run, or the run ends."""
        ask = ("import ssl, urllib.request as r; print(r.urlopen('https://%s/mark', timeout=20, "
               "context=ssl.create_default_context(cafile='/a/root.pem')).read().decode())" % VERIFIER)
        said = docker("run", "--rm", "--name", ENGINE, *self.place(NETWORK), *LIMITS, "-v", f"{self.material}:/a:ro", PYTHON, "python", "-c", ask, check=False)
        if said.returncode:
            raise Stopped("nothing answers as %s: %s" % (VERIFIER, said.stderr.strip().splitlines()[-1:]))
        if said.stdout.strip() != self.mark:
            raise Stopped("another front answers as %s" % VERIFIER)
        self.heard()

    # ------------------------------------------------------------------- the engine

    @staticmethod
    def place(network):
        return ["--network", network, *(["--ip6", ENGINE_AT] if network == NETWORK else [])]

    def connects(self, host, port, network=NETWORK):
        """What becomes of a plain connection from the engine's image, in the engine's place. "refused" is an answer too:
        something is there."""
        done = docker("run", "--rm", "--name", ENGINE, *self.place(network), *LIMITS, "-e", "LC_ALL=C", os.environ["ENGINE_IMAGE"],
                      "timeout", "10", "bash", "-c", "exec 3<>/dev/tcp/$0/$1 && echo connected", host, str(port), check=False)
        return "connected" if done.stdout.strip() == "connected" else "refused" if "Connection refused" in done.stderr else "not reached"

    @contextlib.contextmanager
    def engine(self, network=NETWORK, trust="root", install=None, copy=None):
        """An engine session on `network`: op(name, **members) writes an op, event() reads the next event, or None at the end.
        `copy` names one of the changed copies."""
        there, built = self.copies[copy] if copy else (self.install, self.built)
        install = install or there
        if digest(install) != built:
            raise Stopped("the engine offered is not the one that was built")
        line = engine_process.command(
            ["session", "--request-anchors=/a/anchors.pem"], [(self.material, "/a")], network=network,
            java=f"-Djavax.net.ssl.trustStore=/a/{trust}.p12 -Djavax.net.ssl.trustStorePassword=wallet-live",
            extra=["--name", ENGINE, "--log-driver", "none", *self.place(network)[2:]], install=install)
        self.started += 1
        process = subprocess.Popen(line, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        watchdog = threading.Timer(120, process.kill)
        watchdog.start()

        def op(name, **members):
            process.stdin.write(json.dumps(dict(members, op=name)) + "\n")
            process.stdin.flush()

        def event():
            said = process.stdout.readline()
            return json.loads(said) if said else None

        try:
            yield op, event
            with contextlib.suppress(BrokenPipeError):
                process.stdin.close()
            process.wait(60)
        finally:
            watchdog.cancel()
            process.kill()
            process.wait()
            process.stdout.close()


# What a view may name without its value: what every credential of the format says about itself.
TECHNICAL = {"dc+sd-jwt": {"iss", "vct", "iat", "exp", "cnf", "alg", "typ", "x5c"},
             "mso_mdoc": {"version", "digestAlgorithm", "valueDigests", "deviceKeyInfo", "docType", "validityInfo", "alg", "x5chain"}}


def agreed(view, values, expected):
    """Whether `values`, the claims read from the view of one credential, are those in `expected`, each with the same JSON
    there (1 is not true), and whether the view names nothing without its value but what TECHNICAL has."""
    credential, = view["credentials"]
    texts = [{json.dumps([list(path), value], sort_keys=True) for path, value in claims.items()} for claims in (values, expected)]
    return texts[0] == texts[1] and set(credential["technical"]) <= TECHNICAL[credential["format"]]


def answer_view(op, view, expected):
    """The holder's yes, only where the one credential's view shows the claims in `expected`, each with its value there,
    and no other. Says whether it was given."""
    values, _ = round_trip.shown(view["view"])
    if not agreed(view["view"], values, expected):
        return False
    op("grant", digest=view["digest"])
    return True


def launch(parameters, **changes):
    return "haip-vp://authorize?" + urllib.parse.urlencode(dict(parameters, **changes))


def main(args):
    import rows
    if args[:1] == ["rig"] or args[:1] == ["rehearsal"]:
        return rows.run(getattr(rows, args[0].upper()), args[1:])
    if args[:1] == ["suite"]:
        import suite
        import suite_page
        return (suite_page if args[1:2] and args[1] in suite_page.FORMATS else suite).run(args[1:])
    if args and args[0] in verifiers.OUTSIDE:
        return (0 if args[1:] else rows.run(rows.RIG)) or rows.run(rows.live(verifiers.OUTSIDE[args[0]]), args[1:], verifiers.OUTSIDE[args[0]])
    print(__doc__.split("\n\n")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
