#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""polaris.sh and Polaris.command, driven with a stand-in docker.

    python3 -m unittest test_polaris_start      (from scripts/)

Each case runs the script from a copy of the few files it reads, with a PATH that holds the
plain tools it calls and stand-ins for docker, open, curl, lsof, uname and sleep, so it
runs the same on a machine with Docker and on one without. `MUTATIONS` takes the script's lines
out one at a time and requires the case that reads them to fail.
"""
import contextlib
import os
import pathlib
import pty
import re
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "polaris.sh").read_text()
COMMAND = (ROOT / "Polaris.command").read_text()
BASH = "/bin/bash"

#: The programs the script and the stand-ins call, linked into the case's own PATH.
TOOLS = ("bash", "cat", "chmod", "date", "dirname", "env", "grep", "mkdir", "od", "rm", "sed", "sh", "tail", "touch",
         "tr")

#: The stand-in docker keeps its state as files in $FAKE: running, built, up (the published port).
DOCKER = r"""#!/bin/bash
echo "$*" >> "$FAKE/calls"
if [ "$1" = compose ] && [ "$2" = -f ]; then
    [ "$3" = "$TREE/polaris_web/docker-compose.yml" ] || { echo "another compose file: $3"; exit 9; }
    shift 3; set -- compose "$@"
fi
case "$1 ${2:-}" in
    "compose version") [ ! -e "$FAKE/no-compose" ] ;;
    info*)
        [ ! -e "$FAKE/denied" ] || { echo "permission denied while trying to connect to the Docker API" >&2; exit 1; }
        [ -e "$FAKE/running" ] || { echo "Cannot connect to the Docker daemon" >&2; exit 1; } ;;
    "compose config") echo "name: stand-in" ;;
    "compose port") [ -e "$FAKE/up" ] && cat "$FAKE/up" ;;
    "image inspect") [ "$3" = stand-in-app ] && [ -e "$FAKE/built" ] ;;
    "ps -aq") [ "$*" = 'ps -aq --filter name=^polaris-postgres$' ] || exit 9
        [ ! -e "$FAKE/server" ] || echo feedface ;;
    "compose up")
        echo "docker's own words"
        [ ! -e "$FAKE/hang" ] || { echo $$ > "$FAKE/hanging"; while :; do /bin/sleep 0.2; done; }
        [ ! -e "$FAKE/build-fails" ] || { echo "no space left on device" >&2; exit 1; }
        echo "$POLARIS_SECRET_KEY" >> "$FAKE/keys"
        echo "$POLARIS_BIND_ADDRESS:$POLARIS_HOST_PORT" > "$FAKE/up"
        touch "$FAKE/built" ;;
    "compose ps") [ ! -e "$FAKE/up" ] || echo c0ffee ;;
    "compose down") [ ! -e "$FAKE/down-fails" ] && rm -f "$FAKE/up" ;;
    "compose logs") echo "the stack's own words" ;;
    *) echo "unexpected docker call: $*" >&2; exit 9 ;;
esac
"""

STAND_INS = {
    "docker": DOCKER,
    "open": '#!/bin/bash\necho "$*" >> "$FAKE/opened"\n'
            '[ "$1" != -a ] || [ ! -e "$FAKE/opens" ] || touch "$FAKE/running"\n[ "$1" != -a ] || [ -e "$FAKE/app" ]\n',
    "curl": '#!/bin/bash\necho "$*" >> "$FAKE/curled"\n[ -e "$FAKE/up" ] && [ ! -e "$FAKE/page-down" ]\n',
    "lsof": "#!/bin/bash\nprintf 'p1\\ncstand-in-server\\n'\n",
    "uname": "#!/bin/bash\necho Darwin\n",
    "sleep": '#!/bin/bash\necho "$1" >> "$FAKE/slept"\n',
}
MIGRATE = '#!/bin/bash\necho "$*" >> "$FAKE/migrated"\n[ ! -e "$FAKE/migrate-fails" ]\n'


def works(pid, proc=pathlib.Path("/proc")):
    """Whether the process still runs. In a container whose first process collects no children, one
    that was ended stays listed as a zombie. One that ends between the two looks has ended."""
    try:
        os.kill(pid, 0)
        state = (proc / str(pid) / "stat").read_text()
    except ProcessLookupError:
        return False
    except FileNotFoundError:
        return not (proc / "self").exists()     # macOS has no /proc: there the first look decides
    return state.rsplit(")", 1)[1].split()[0] != "Z"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


#: An ordinary account's file mode. Another suite of the same process may have left a stricter one,
#: and a script that forgets its own would then pass.
UMASK = 0o022


class Computer:
    """A computer to start Polaris on: `has` names what is true of it (the stand-ins' files)."""

    def __init__(self, script=SCRIPT, has=("running",), without=()):
        self.dir = tempfile.mkdtemp(prefix="polaris-start-")
        base = pathlib.Path(self.dir).resolve()
        self.tree, self.fake, self.home = base / "tree", base / "fake", base / "home"
        tools = base / "tools"
        for d in (self.tree / "polaris_web", self.tree / "scripts", self.fake, self.home, tools):
            d.mkdir(parents=True)
        # The one path outside the tree that the script looks at, moved into this computer.
        app = '"/Applications/Docker.app"'
        assert script.count(app) == 1, "polaris.sh looks for Docker Desktop in one place"
        self.write(self.tree / "polaris.sh", script.replace(app, '"%s"' % (self.fake / "app")))
        self.write(self.tree / "Polaris.command", COMMAND)
        self.write(self.tree / "scripts" / "polaris-migrate.sh", MIGRATE)
        (self.tree / "polaris_web" / "docker-compose.yml").write_text("services: {}\n")
        for tool in TOOLS:
            (tools / tool).symlink_to(shutil.which(tool))
        for name, text in STAND_INS.items():
            if name not in without:
                self.write(tools / name, text)
        for name in has:
            self.set(name)
        self.port = free_port()
        self.env = {"PATH": str(tools), "HOME": str(self.home), "FAKE": str(self.fake), "TREE": str(self.tree),
                    "TERM": "xterm-256color", "POLARIS_HOST_PORT": str(self.port)}

    @staticmethod
    def write(path, text):
        path.write_text(text)
        path.chmod(0o755)

    def set(self, name):
        path = self.fake / name
        if name == "app":
            path.mkdir()
        else:
            path.touch()

    def read(self, name):
        path = self.fake / name
        return path.read_text() if path.exists() else ""

    def calls(self, starting):
        return [c for c in self.read("calls").splitlines() if re.sub(r"^compose -f \S+", "compose", c).startswith(starting)]

    @property
    def log(self):
        path = self.tree / "polaris-state" / "polaris.log"
        return path.read_text() if path.exists() else ""

    def run(self, *words, stdin="", script="polaris.sh", **env):
        try:
            p = subprocess.run([BASH, str(self.tree / script), *words], input=stdin, env={**self.env, **env}, text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, start_new_session=True, umask=UMASK)
        except subprocess.TimeoutExpired:
            raise AssertionError("%s %s did not end" % (script, " ".join(words)))
        return p.returncode, p.stdout

    def on_a_terminal(self, *words, **env):
        """What the script writes to a terminal, as it is written."""
        ours, theirs = pty.openpty()
        p = subprocess.Popen([BASH, str(self.tree / "polaris.sh"), *words], env={**self.env, **env}, stdout=theirs,
                             stderr=theirs, stdin=subprocess.DEVNULL, start_new_session=True, umask=UMASK)
        os.close(theirs)
        out = b""
        while True:
            try:
                piece = os.read(ours, 4096)
            except OSError:         # Linux ends a closed terminal with an error, macOS with no bytes
                break
            if not piece:
                break
            out += piece
        os.close(ours)
        return p.wait(timeout=60), out.decode()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        shutil.rmtree(self.dir)


def same(got, want, what):
    if got != want:
        raise AssertionError("%s: %r, not %r" % (what, got, want))


def holds(text, *parts):
    for part in parts:
        if part not in text:
            raise AssertionError("%r is not in:\n%s" % (part, text))


def lacks(text, *parts):
    for part in parts:
        if part in text:
            raise AssertionError("%r is in:\n%s" % (part, text))


# ---- the cases. Each takes the script's text, so that MUTATIONS can run it on a changed one. ----

def first_start(script=SCRIPT):
    with Computer(script) as c:
        code, out = c.run("start")
        same(code, 0, "a first start ends well")
        holds(out, "POLARIS ID\n  Identity token system\n", "Docker     ready\n", "Polaris    ready\n",
              "Database   ready\n", "Page       ready\n", "It takes several minutes.", "http://localhost:%d\n" % c.port,
              "admin      Admin@123!", "operator   Operator@123!", "auditor    Auditor@123!", "./polaris.sh stop")
        lacks(out, "docker's own words", "\033", "\r", "!!", "working")
        holds(c.log, "docker's own words")
        same(c.read("up"), "127.0.0.1:%d\n" % c.port, "the address and port handed to the stack")
        same(c.read("migrated"), "--target=dev-stack --up\n--target=dev-stack --sync-objects\n", "the database's steps")
        same(c.read("opened"), "http://localhost:%d\n" % c.port, "the browser opens the page")
        holds(c.read("curled"), "--noproxy *", "http://localhost:%d/login" % c.port)
        same([p.name for p in c.home.iterdir()], [], "what a start leaves in the home folder")
        same(sorted(p.name for p in (c.tree / "polaris-state").iterdir()), ["polaris.log", "secret_key"], "its own folder")


def second_start_while_it_runs(script=SCRIPT):
    """A second start keeps the key, reports the page again, and does not promise a long build."""
    with Computer(script) as c:
        same(c.run()[0], 0, "a start without a word")
        # Polaris itself now holds the port.
        with socket.socket() as s:
            s.bind(("127.0.0.1", c.port))
            s.listen()
            code, out = c.run()
        same(code, 0, "a second start ends well")
        holds(out, "Page       ready", "http://localhost:%d\n" % c.port)
        lacks(out, "several minutes")
        keys = c.read("keys").split()
        same(len(keys), 2, "the starts that brought the stack up")
        same(keys[0], keys[1], "the key of the second start")
        same(bool(re.fullmatch("[0-9a-f]{64}", keys[0])), True, "a 32-byte key in hex")


def key_is_the_owners(script=SCRIPT):
    with Computer(script) as c:
        c.run()
        key = c.tree / "polaris-state" / "secret_key"
        same(stat.S_IMODE(key.stat().st_mode), 0o600, "the key file's mode")
        same(stat.S_IMODE(key.parent.stat().st_mode), 0o700, "its folder's mode")
        key.chmod(0o644)
        c.run()
        same(stat.S_IMODE(key.stat().st_mode), 0o600, "the mode of a key file that was opened up")
        c.run(POLARIS_SECRET_KEY="named-by-the-person")
        same(c.read("keys").split()[-1], "named-by-the-person", "a key already set wins")


def key_that_is_a_link(script=SCRIPT):
    with Computer(script) as c:
        state = c.tree / "polaris-state"
        state.mkdir()
        (c.fake / "elsewhere").write_text("planted")
        (state / "secret_key").symlink_to(c.fake / "elsewhere")
        code, out = c.run()
        same(code, 1, "a start with a link for a key")
        holds(out, "secret_key is not a file this account made.", "Remove it")
        same(c.calls("compose up"), [], "the stack is not brought up")


def key_that_comes_out_empty(script=SCRIPT):
    """An empty key would leave the stack with the compose file's development value."""
    with Computer(script) as c:
        od = pathlib.Path(c.env["PATH"]) / "od"
        od.unlink()                 # a link to the real program
        c.write(od, "#!/bin/bash\nexit 1\n")
        code, out = c.run()
        same(code, 1, "a start whose key comes out empty")
        holds(out, "The session key could not be written to ")
        same(c.calls("compose up"), [], "the stack is not brought up")


def docker_missing(script=SCRIPT):
    with Computer(script, has=(), without=("docker",)) as c:
        code, out = c.run()
        same(code, 1, "a start without Docker")
        holds(out, "Docker is not installed.", "https://docs.docker.com/get-started/get-docker/", "Log: ")
        lacks(out, "ready", "has not been opened")


def docker_never_opened(script=SCRIPT):
    with Computer(script, has=("app",), without=("docker",)) as c:
        code, out = c.run()
        same(code, 1, "a start with Docker Desktop never opened")
        holds(out, "Docker Desktop is installed, but it has not been opened yet.", "Open it once, accept its terms")
        lacks(out, "Docker is not installed")


def docker_in_the_home_folder(script=SCRIPT):
    """Docker Desktop installed for one person: every command finds the program it keeps in the home folder."""
    with Computer(script, without=("docker",)) as c:
        folder = c.home / ".docker" / "bin"
        folder.mkdir(parents=True)
        c.write(folder / "docker", DOCKER)
        same(c.run()[0], 0, "a start")
        same(c.run("logs"), (0, "the stack's own words\n"), "logs")
        holds(c.run("stop")[1], "Polaris is stopped.")
        same(c.read("up"), "", "the stack after a stop")


def a_server(word, script=SCRIPT):
    """A computer that holds the server's stack: nothing of it is started, stopped or removed."""
    with Computer(script, has=("running", "server", "up")) as c:
        code, out = c.run(word, stdin="yes\n")
        same(code, 1, "%s on a server" % word)
        holds(out, "This computer holds the Polaris server", "docs/operator/DEPLOYMENT.md")
        same(c.calls("compose up") + c.calls("compose down"), [], "what %s does on a server" % word)


def server_is_not_started(script=SCRIPT):
    a_server("start", script)


def server_is_not_stopped(script=SCRIPT):
    a_server("stop", script)


def server_is_not_reset(script=SCRIPT):
    a_server("reset", script)


def compose_missing(script=SCRIPT):
    with Computer(script, has=("running", "no-compose")) as c:
        code, out = c.run()
        same(code, 1, "a start without Docker Compose")
        holds(out, "Docker is installed without Docker Compose.")


def docker_not_running(script=SCRIPT):
    """Without Docker Desktop there is nothing to open: one plain sentence."""
    with Computer(script, has=()) as c:
        code, out = c.run()
        same(code, 1, "a start with Docker not running")
        holds(out, "Docker is installed, but it is not running.", "Start it, and run ./polaris.sh again.", "Log: ")
        same(c.calls("compose up"), [], "the stack is not brought up")


def docker_not_allowed(script=SCRIPT):
    with Computer(script, has=("running", "denied")) as c:
        code, out = c.run()
        same(code, 1, "a start by an account that may not use Docker")
        holds(out, "this account may not use it.", "linux-postinstall")


def docker_desktop_starts(script=SCRIPT):
    with Computer(script, has=("app", "opens")) as c:
        code, out = c.run()
        same(code, 0, "a start that opens Docker Desktop")
        holds(out, "Docker Desktop is starting.", "Docker     ready", "Page       ready")
        holds(c.read("opened"), "-a Docker\n")


def docker_desktop_does_not_come_up(script=SCRIPT):
    with Computer(script, has=("app",)) as c:
        code, out = c.run()
        same(code, 1, "a start whose Docker Desktop does not come up")
        holds(out, "Docker Desktop was not ready after 90 seconds.", "wait until it says it is running")
        same(sum(int(n) for n in c.read("slept").split()), 90, "the seconds it waited")


def curl_missing(script=SCRIPT):
    with Computer(script, without=("curl",)) as c:
        code, out = c.run()
        same(code, 1, "a start without curl")
        holds(out, "The program curl is missing.")
        same(c.calls("compose up"), [], "the stack is not brought up")


def port_taken(script=SCRIPT):
    with Computer(script) as c, socket.socket() as s:
        s.bind(("127.0.0.1", c.port))
        s.listen()
        code, out = c.run()
        same(code, 1, "a start on a taken port")
        holds(out, "Port %d is in use by stand-in-server." % c.port, "POLARIS_HOST_PORT=5050 ./polaris.sh")
        same(c.calls("compose up"), [], "the stack is not brought up")


def port_not_a_number(script=SCRIPT):
    with Computer(script) as c:
        code, out = c.run(POLARIS_HOST_PORT="http")
        same(code, 1, "a start on a port that is no number")
        holds(out, "POLARIS_HOST_PORT is 'http', which is not a port number.")


def named_address(script=SCRIPT):
    with Computer(script) as c:
        code, out = c.run(POLARIS_BIND_ADDRESS="127.0.0.2")
        same(code, 0, "a start on a named address")
        same(c.read("up"), "127.0.0.2:%d\n" % c.port, "the address handed to the stack")
        holds(out, "http://127.0.0.2:%d\n" % c.port)
    with Computer(script) as c, socket.socket() as s:
        s.bind(("127.0.0.1", c.port))
        s.listen()
        same(c.run(POLARIS_BIND_ADDRESS="127.0.0.2")[0], 0, "a start beside a program on 127.0.0.1 alone")


def build_fails(script=SCRIPT):
    with Computer(script, has=("running", "build-fails")) as c:
        code, out = c.run()
        same(code, 1, "a start whose build fails")
        holds(out, "Docker could not build or start Polaris.", "Check that this computer is online",
              "Log: %s" % (c.tree / "polaris-state" / "polaris.log"))
        lacks(out, "Polaris    ready", "no space left", "Test accounts")
        holds(c.log, "no space left on device", "the stack's own words")
        same(c.read("migrated"), "", "the database is not touched")


def database_step_fails(script=SCRIPT):
    with Computer(script, has=("running", "migrate-fails")) as c:
        code, out = c.run()
        same(code, 1, "a start whose migration fails")
        holds(out, "The database could not be brought up to date.")
        lacks(out, "Database   ready", "Test accounts")
        same(c.read("migrated"), "--target=dev-stack --up\n", "the functions wait for the migrations")


def page_does_not_answer(script=SCRIPT):
    with Computer(script, has=("running", "page-down")) as c:
        code, out = c.run()
        same(code, 1, "a start whose page does not answer")
        holds(out, "Polaris started, but http://localhost:%d does not answer." % c.port)
        lacks(out, "Page       ready", "Test accounts")
        same(c.read("opened"), "", "no browser is opened")
        holds(c.log, "the stack's own words")


def interrupted(script=SCRIPT):
    """An interrupted start ends the work it began."""
    with Computer(script, has=("running", "hang")) as c:
        p = subprocess.Popen([BASH, str(c.tree / "polaris.sh")], env=c.env, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, start_new_session=True, umask=UMASK)
        pid = None
        try:
            for _ in range(200):
                if c.read("hanging").strip():
                    pid = int(c.read("hanging"))
                    break
                time.sleep(0.05)
            same(pid is not None, True, "the build began")
            p.send_signal(signal.SIGTERM)
            try:
                out = p.communicate(timeout=20)[0]
            except subprocess.TimeoutExpired:
                raise AssertionError("an interrupted start did not end")
            same(p.returncode, 130, "an interrupted start")
            holds(out, "Interrupted.")
            for _ in range(100):
                if not works(pid):
                    pid = None
                    break
                time.sleep(0.05)
            same(pid, None, "the build after the interruption")
        finally:
            if pid:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, signal.SIGKILL)
            p.kill()
            p.communicate()


def stops(script=SCRIPT):
    with Computer(script) as c:
        holds(c.run("stop")[1], "Polaris is not running.")
        same(c.calls("compose down"), [], "nothing to stop")
        c.run()
        code, out = c.run("stop")
        same(code, 0, "stop")
        holds(out, "Polaris is stopped. The data stays")
        same([d.split(" down")[1] for d in c.calls("compose down")], [""], "one plain down, which keeps the data")
        (c.fake / "up").touch()
        c.set("down-fails")
        code, out = c.run("stop")
        same(code, 1, "a stop Docker refuses")
        holds(out, "Docker could not stop Polaris.")


def reset_with(answer, script=SCRIPT):
    with Computer(script) as c:
        c.run()
        code, out = c.run("reset", stdin=answer)
        same(code, 0, "reset answered %r" % answer)
        holds(out, 'the Docker Compose project "stand-in"', "its database with everything entered in it",
              "Type yes to remove them: ")
        return out, c.calls("compose down"), c.read("calls")


def reset_no(script=SCRIPT):
    for answer in ("no\n", "\n", "", "y\n", "YES\n", "yes please\n"):
        out, downs, _ = reset_with(answer, script)
        same(downs, [], "what a reset answered %r removes" % answer)
        holds(out, "Nothing was removed.")


def reset_yes(script=SCRIPT):
    out, downs, calls = reset_with("yes\n", script)
    same([d.split(" down")[1] for d in downs], [" --volumes --rmi local"], "what a reset removes")
    holds(out, "Removed.")
    for call in calls.splitlines():
        if not re.match(r"compose |info$|image inspect |ps -aq ", call):
            raise AssertionError("a reset speaks to Docker outside its own project: %s" % call)


def shows_logs(script=SCRIPT):
    with Computer(script) as c:
        same(c.run("logs"), (0, "  Polaris is not running.\n"), "logs before a start")
        c.run()
        code, out = c.run("logs")
        same((code, out), (0, "the stack's own words\n"), "logs")


def helps(script=SCRIPT):
    for word in ("help", "-h", "--help"):
        with Computer(script) as c:
            code, out = c.run(word)
            same(code, 0, word)
            body = [ln.strip() for ln in out.splitlines() if ln.strip()]
            same(body[:3], ["POLARIS ID", "Identity token system",
                            "./polaris.sh          start Polaris and open it in the browser"], "the first lines of help")
            holds(out, "./polaris.sh stop", "./polaris.sh reset", "./polaris.sh logs", "POLARIS_HOST_PORT=5050",
                  "POLARIS_BIND_ADDRESS=")
            lacks(out, "SPDX", "set -u", "#")
            same((c.tree / "polaris-state").exists(), False, "help writes nothing")
    with Computer(script) as c:
        code, out = c.run("doctor")
        same(code, 2, "a word that is no command")
        holds(out, "There is no command 'doctor'.")
        same(c.read("calls"), "", "Docker is not asked")


def colors(script=SCRIPT):
    with Computer(script) as c:
        code, out = c.on_a_terminal(COLORTERM="truecolor")
        same(code, 0, "a start on a terminal")
        holds(out, "\033[38;2;221;202;155mPOLARIS ID\033[0m", "working, 0:0")
    with Computer(script) as c:
        holds(c.on_a_terminal()[1], "\033[38;5;186mPOLARIS ID\033[0m")
    with Computer(script) as c:
        code, out = c.on_a_terminal(NO_COLOR="1", COLORTERM="truecolor")
        same(code, 0, "a start on a terminal without color")
        holds(out, "POLARIS ID")
        lacks(out, "\033[38", "\033[0m")


def double_click():
    """Return stops Polaris; a window that closes (the end of its input) leaves it running."""
    said = "Polaris is running. Press Return to stop it, or close this window to leave it running."
    with Computer() as c:
        code, out = c.run(script="Polaris.command", stdin="")
        holds(out, "Page       ready", said)
        same(c.calls("compose down"), [], "a closed window")
        same(bool(c.read("up")), True, "Polaris after a closed window")
        code, out = c.run(script="Polaris.command", stdin="\n")
        holds(out, said, "Polaris is stopped.")
        same(c.read("up"), "", "Polaris after Return")
    with Computer(has=("running", "build-fails")) as c:
        code, out = c.run(script="Polaris.command", stdin="\n")
        holds(out, "Docker could not build or start Polaris.", "Press Return to close this window.")
        lacks(out, said)


SCENARIOS = (first_start, second_start_while_it_runs, key_is_the_owners, key_that_is_a_link,
             key_that_comes_out_empty, docker_missing, docker_never_opened, docker_in_the_home_folder,
             server_is_not_started, server_is_not_stopped, server_is_not_reset, compose_missing, docker_not_running,
             docker_not_allowed, docker_desktop_starts,
             docker_desktop_does_not_come_up, curl_missing, port_taken, port_not_a_number, named_address, build_fails,
             database_step_fails, page_does_not_answer, interrupted, stops, reset_no, reset_yes, shows_logs, helps, colors)

#: (the case, a line of polaris.sh, what it becomes): the case must fail on the changed script.
MUTATIONS = (
    (first_start, '    step Database sync_database || fail', '    : || fail'),
    (first_start, '    step Page page_answers || fail', '    : || fail'),
    (first_start, '    open_browser\n}', '}'),
    (first_start, '        || say "The first start downloads', '        || : "The first start downloads'),
    (first_start, '"$@" >> "$LOG" 2>&1 < /dev/null &', '"$@" < /dev/null &'),
    (first_start, 'ADDRESS="${POLARIS_BIND_ADDRESS:-127.0.0.1}"', 'ADDRESS="${POLARIS_BIND_ADDRESS:-0.0.0.0}"'),
    (first_start, '    say "Test accounts"\n    say "admin ', '    say "Test accounts"\n    : "admin '),
    (second_start_while_it_runs, 'case "$(compose port app 5000 2>/dev/null)" in *":$PORT") return 0 ;; esac', ':'),
    (second_start_while_it_runs, 'if [ ! -s "$secret_file" ]; then', 'if true; then'),
    (second_start_while_it_runs, '    session_secret\n', '    POLARIS_SECRET_KEY=x; export POLARIS_SECRET_KEY\n'),
    (key_is_the_owners, '        chmod 600 "$secret_file"\n', ''),
    (key_is_the_owners, '    if [ -z "${POLARIS_SECRET_KEY:-}" ]; then', '    if true; then'),
    (key_is_the_owners, '( umask 077; mkdir -p "$STATE"', '( mkdir -p "$STATE"'),
    (key_that_is_a_link, 'if [ -L "$secret_file" ] ||', 'if'),
    (key_that_comes_out_empty, ' && [ -s "$secret_file" ]', ''),
    (first_start, " --noproxy '*'", ''),
    (docker_missing, '    if ! command -v docker > /dev/null 2>&1; then', '    if false; then'),
    (docker_never_opened, '        [ -z "$app" ] || fail "Docker Desktop is installed', '        [ -n "$app" ] || fail "Docker'),
    (docker_in_the_home_folder, 'PATH="$PATH:${HOME:-}/.docker/bin"\n',
     '[ "${1:-start}" != start ] || PATH="$PATH:${HOME:-}/.docker/bin"\n'),
    (server_is_not_started, '    title\n    need_docker\n    need_no_server\n', '    title\n    need_docker\n'),
    (server_is_not_stopped, 'stop() {\n    need_no_server\n', 'stop() {\n'),
    (server_is_not_reset, 'answer=""\n    need_docker\n    need_no_server\n', 'answer=""\n    need_docker\n'),
    (compose_missing, '    docker compose version >> "$LOG" 2>&1 || fail', '    : || fail'),
    (docker_not_running, '            fail "Docker is installed, but it is not running."', '            : "not running"'),
    (docker_not_allowed, "| grep -i 'permission denied'", "| grep -i 'another word'"),
    (docker_desktop_starts, '! open -a Docker >> "$LOG" 2>&1', 'false'),
    (docker_desktop_starts, '        say "Docker Desktop is starting."\n', ''),
    (docker_desktop_does_not_come_up, '[ "$tries" -le 30 ] || fail', '[ "$tries" -le 60 ] || fail'),
    (curl_missing, '    command -v curl > /dev/null 2>&1 || fail', '    : || fail'),
    (port_taken, '    need_port\n', ''),
    (port_taken, "        holder=\"$(lsof ", "        holder=\"$(: "),
    (port_not_a_number, "''|*[!0-9]*) fail", "'') fail"),
    (first_start, ' POLARIS_BIND_ADDRESS="$ADDRESS"\n', '\n'),
    (named_address, '    case "$ADDRESS" in 127.0.0.1|0.0.0.0) ;; *) return 0 ;; esac\n', ''),
    (named_address, 'URL="http://$ADDRESS:$PORT"', 'URL="http://localhost:$PORT"'),
    (build_fails, '    step Polaris bring_up || fail', '    step Polaris bring_up || say'),
    (build_fails, 'bring_up() { compose up -d --build || { compose logs --tail 60; return 1; }; }',
     'bring_up() { compose up -d --build; }'),
    (build_fails, 'Log: %s', 'Log%.0s'),
    (database_step_fails, '    step Database sync_database || fail', '    step Database sync_database || say'),
    (page_does_not_answer, '[ "$tries" -lt 45 ] || { compose logs --tail 60; return 1; }', '[ "$tries" -lt 45 ] || return 0'),
    (interrupted, '    trap interrupted INT TERM HUP\n', ''),
    (interrupted, '    [ -z "$JOB" ] || kill -- "-$JOB" 2>/dev/null\n', ''),
    (stops, '    compose down >> "$LOG" 2>&1 || fail "Docker could not stop', '    : || fail "Docker could not stop'),
    (stops, '    compose down >> "$LOG" 2>&1 || fail "Docker could not stop',
     '    compose down --volumes >> "$LOG" 2>&1 || fail "Docker could not stop'),
    (stops, 'stop() {\n    need_no_server\n    started || { say "Polaris is not running."; return 0; }\n',
     'stop() {\n    need_no_server\n'),
    (shows_logs, 'logs() {\n    started || { say "Polaris is not running."; return 0; }\n', 'logs() {\n'),
    (reset_no, '    [ "$answer" = yes ] ||', '    true ||'),
    (reset_no, '    [ "$answer" = yes ] ||', '    [ "${answer#y}" != "$answer" ] ||'),
    (reset_yes, 'compose down --volumes --rmi local', 'compose down'),
    (reset_yes, 'compose down --volumes --rmi local', 'docker volume prune -f; compose down --volumes --rmi local'),
    (shows_logs, 'else compose logs --tail 100; fi', 'else :; fi'),
    (helps, "sed -n '7,15s/", "sed -n '2,15s/"),
    (helps, "sed -n '7,15s/", "sed -n '8,15s/"),
    (helps, """is no command '$COMMAND'." >&2; exit 2""", """is no command '$COMMAND'." >&2; exit 0"""),
    (colors, '[ -z "${NO_COLOR:-}" ]', 'true'),
    (colors, "if [ -t 1 ] &&", "if false &&"),
)


class PolarisStartTests(unittest.TestCase):

    def test_each_line_is_held_by_its_case(self):
        """A case that passes with its line taken out protects nothing."""
        for case, line, instead in MUTATIONS:
            with self.subTest(case=case.__name__, line=line.strip()[:70]):
                self.assertEqual(SCRIPT.count(line), 1,
                                 "the line this case holds is not in polaris.sh once: %r" % line)
                with self.assertRaises(AssertionError):
                    case(SCRIPT.replace(line, instead))

    def test_every_case_has_a_line_it_holds(self):
        self.assertEqual({c.__name__ for c in SCENARIOS} - {m[0].__name__ for m in MUTATIONS}, set())

    def test_a_process_that_ends_between_the_two_looks_has_ended(self):
        """This process answers the first look; the second reads what a made /proc says of it."""
        with tempfile.TemporaryDirectory() as d:
            proc, pid = pathlib.Path(d), os.getpid()
            self.assertTrue(works(pid, proc), "a system without /proc")
            (proc / "self").mkdir()
            self.assertFalse(works(pid, proc), "its entry is gone")
            (proc / str(pid)).mkdir()
            for state, runs in (("S", True), ("Z", False)):
                (proc / str(pid) / "stat").write_text("%d (a (Z) name) %s 1 1\n" % (pid, state))
                self.assertEqual(works(pid, proc), runs, state)

    def test_the_double_click_file(self):
        double_click()

    def test_the_laptop_database_archives_nothing(self):
        """Its image has no pgBackRest: with archiving on, PostgreSQL keeps every log segment for good."""
        compose = (ROOT / "polaris_web" / "docker-compose.yml").read_text()
        db = re.search(r"(?ms)^  db:\n(.*?)^  app:\n", compose).group(1)
        code = [ln.strip() for ln in db.splitlines() if not ln.strip().startswith("#")]
        self.assertTrue([ln for ln in code if ln.startswith("image: postgres:")], "the stock image")
        self.assertIn('command: ["postgres", "-c", "archive_mode=off"]', code)
        self.assertIn('POLARIS_PGBACKREST_ENABLED: "0"', code)

    def test_both_files_are_executable_and_parse(self):
        for name in ("polaris.sh", "Polaris.command"):
            self.assertTrue(os.access(ROOT / name, os.X_OK), "%s is not executable" % name)
            self.assertEqual(subprocess.run([BASH, "-n", str(ROOT / name)]).returncode, 0, name)


def _add(case):
    def test(self):
        case()
    test.__doc__ = case.__doc__
    setattr(PolarisStartTests, "test_" + case.__name__, test)


for _case in SCENARIOS:
    _add(_case)


if __name__ == "__main__":
    unittest.main()
