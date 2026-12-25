# A live run

The engine answers a verifier over a network, with its own transport: name lookup, address rule, TLS and HTTP. The
engine is the one `run.sh` built. It gets no option of its own for this and is not changed; the run is built
around it. This is run by hand and never in CI.

| File | What |
|---|---|
| `driver.py` | Makes the networks, the TLS root and the containers for one run, speaks to the engine as the holder, and removes everything at the end |
| `front.py` | The one address the engine can reach: TLS under the verifier's names, passing requests on and writing down every connection and request |
| `rows.py` | The rows: what is changed, what the engine has to do, and what the front has to see |
| `copies.py` | Changed copies of the engine, each sending one thing a verifier has to refuse |
| `suite.py` | The OpenID Foundation's conformance suite as the verifier, with a row for every module of its HAIP plan for a wallet |
| `suite_page.py` | The same plan with the request made by the suite's own page, and the driver in the place of the browser |
| `verifiers.py` | Two verifiers written by others, as their own published images: how each is started, asked for a request and read afterwards |

**The network** is internal to Docker, which gives it no way out, and isolated, so the machine Docker runs on has no
address there. Its addresses are in `3000::/64`, a part of the IPv6 address space that IANA has reserved and given to
nobody. The engine's rule on public addresses admits them as it stands, and no real host has one. The JVM's trust store
holds the root made for the run and nothing else.

**The front's record is complete**, because the engine can reach nothing else: the rows `lr-outside-*` and `lr-machine`
try. "Nothing was sent" is read there and not taken from the engine. A verifier's own container is on a second network
that the engine is not on.

**The copies** exist because the engine's inspector stops what they send. Each leaves out that one call and, except for
`lv-copy`, changes one line for each format. `lv-copy` has to be accepted, so the one line is what refuses the others.
The copies are made in a directory outside the tree, and beside each the difference is kept as text. Use them only with
a verifier you run yourself.

## Run it

Docker 28 or later, Python 3.12 with what `run.sh` needs and `cryptography` 45 or later. Build the engine first, in a
directory you keep:

    export OQS_INSTALL_PATH=/abs/path/to/liboqs PYTHON=/path/to/python WORK=/abs/path/to/work
    lab/wallet/engine/run.sh

Then the rows that show the run itself can be trusted, with the image `run.sh` printed:

    export ENGINE_INSTALL=$WORK/engine/build/install/polaris-wallet-engine ENGINE_IMAGE=gradle:8.14.3-jdk21@sha256:...
    $PYTHON lab/wallet/engine/live/driver.py rig

And the rows a verifier has to refuse, with `polaris-oid4vp` from this tree as the verifier:

    export ENGINE_COPIES=/abs/path/to/a/new/directory
    $PYTHON lab/wallet/engine/live/copies.py $ENGINE_COPIES
    $PYTHON lab/wallet/engine/live/driver.py rehearsal

And the same rows with a verifier written by others, after the first table. For walt.id's version another answer is
listed after the holder's no; `verifiers.py` says why. The image has to be there already; the driver pulls nothing
(`docker pull` with the name and digest in `verifiers.py`):

    $PYTHON lab/wallet/engine/live/driver.py walt.id
    $PYTHON lab/wallet/engine/live/driver.py eudi

Such a run ends at the first answer that is accepted and had to be refused.

And the OpenID Foundation's conformance suite with its HAIP plan for a wallet. `W1` is a PID as dc+sd-jwt, `W2` a mobile
driving license as mso_mdoc. The first table runs before it. Then come two of the changed copies: the suite has to pass
`lv-copy` and to fail `lv-nonce`. Both images it needs are named in `suite.py` and have to be there already. `RESULTS` is
a directory outside the tree for the suite's own result files. They hold the requests, the answers and the run's keys,
so they stay private:

    export RESULTS=/abs/path/to/a/directory
    $PYTHON lab/wallet/engine/live/driver.py suite W1
    $PYTHON lab/wallet/engine/live/driver.py suite W2

`W3` and `W4` are the same two credentials for a web page that asks through the Digital Credentials API: unsigned, signed,
and signed twice. The driver stands in for the suite's page and its browser. It gives the engine the request and the page's
origin, and posts back what the page's script would. Before the plan the engine, unchanged, is given another origin and
then another nonce, and the suite has to fail both answers:

    $PYTHON lab/wallet/engine/live/driver.py suite W3
    $PYTHON lab/wallet/engine/live/driver.py suite W4

A command exits 0 only if every row came out as listed. Name rows to run only those: `driver.py rig lr-good lr-view`.
What is printed is row names, codes, counts, one hash and a verifier's reason, without its long words and numbers.
Apart from the suite's result files, the requests and answers stay in memory.
