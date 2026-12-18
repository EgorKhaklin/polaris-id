# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Run the engine run.sh built, in the JDK image, as its own process.

ENGINE_INSTALL is the engine's installDist directory and ENGINE_IMAGE the JDK image; run.sh sets
both, and a missing one is a KeyError (red), never a skip. The engine runs with no network, a
read-only root and no capabilities.
"""

import os
import subprocess


def engine(args, stdin=b"", mounts=()):
    """The engine's CompletedProcess for `args`, with `stdin` piped in and each (host, guest)
    directory in `mounts` mounted read-only. The engine runs as the calling user, so it reads what
    that user's tests wrote (pytest's temporary directories are mode 0700) and nothing more."""
    install, image = os.environ["ENGINE_INSTALL"], os.environ["ENGINE_IMAGE"]
    command = ["docker", "run", "--rm", "-i", "--network", "none", "--read-only", "--tmpfs", "/tmp",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "--user", "%d:%d" % (os.getuid(), os.getgid()),
               "-e", "JAVA_OPTS=-XX:-UsePerfData", "-v", "%s:/e:ro" % install]
    for host, guest in mounts:
        command += ["-v", "%s:%s:ro" % (host, guest)]
    command += [image, "/e/bin/polaris-wallet-engine"] + list(args)
    return subprocess.run(command, input=stdin, capture_output=True, timeout=300, check=False)
