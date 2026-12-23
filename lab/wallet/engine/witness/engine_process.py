# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Run the engine run.sh built, in the JDK image, as its own process.

ENGINE_INSTALL is the engine's installDist directory and ENGINE_IMAGE the JDK image; run.sh sets
both, and a missing one is a KeyError (red), never a skip. The engine runs with no network, a
read-only root and no capabilities.
"""

import contextlib
import json
import os
import subprocess
import threading


def command(args, mounts, network="none", java="", extra=(), install=None):
    """The docker command for `args`, with each (host, guest) directory in `mounts` mounted read-only.
    A live run (live/driver.py) names its own network, options for the JVM and for docker, and the engine's directory.
    The engine runs as the calling user, so it reads what that user's tests wrote (pytest's
    temporary directories are mode 0700) and nothing more."""
    install, image = install or os.environ["ENGINE_INSTALL"], os.environ["ENGINE_IMAGE"]
    line = ["docker", "run", "--rm", "-i", "--network", network, "--read-only", "--tmpfs", "/tmp",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", "%d:%d" % (os.getuid(), os.getgid()),
            "-e", ("JAVA_OPTS=-XX:-UsePerfData " + java).strip(), "-v", "%s:/e:ro" % install, *extra]
    for host, guest in mounts:
        line += ["-v", "%s:%s:ro" % (host, guest)]
    return line + [image, "/e/bin/polaris-wallet-engine"] + list(args)


def engine(args, stdin=b"", mounts=()):
    """The engine's CompletedProcess for `args`, with `stdin` piped in."""
    return subprocess.run(command(args, mounts), input=stdin, capture_output=True, timeout=300, check=False)


@contextlib.contextmanager
def session(anchors):
    """One `engine session` over stdio, trusting the request anchors in the directory `anchors`
    (anchors.pem). Yields op(name, **members), which writes one op, and event(name), which reads the
    next event and requires that name. After the last op the engine must say `done`, nothing more,
    and exit 0."""
    process = subprocess.Popen(
        command(["session", "--transport=stdio", "--request-anchors=/a/anchors.pem"], [(anchors, "/a")]),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    # Ends a session that stops answering, so a read below cannot wait forever.
    watchdog = threading.Timer(120, process.kill)
    watchdog.start()

    def op(name, **members):
        process.stdin.write(json.dumps(dict(members, op=name)) + "\n")
        process.stdin.flush()

    def event(name):
        line = process.stdout.readline()
        got = json.loads(line) if line else None
        assert (got and got["event"]) == name, "%r, not %s: %s" % (line, name, "" if got else process.stderr.read())
        return got

    try:
        yield op, event
        process.stdin.close()
        event("done")
        event(None)
        assert process.wait(60) == 0, process.stderr.read()
    finally:
        watchdog.cancel()
        process.kill()
        process.wait()
        for stream in (process.stdin, process.stdout, process.stderr):
            with contextlib.suppress(OSError):
                stream.close()
