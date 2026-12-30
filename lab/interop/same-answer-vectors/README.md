# Same-answer vectors for OpenID4VP 1.0

**Reader:** anyone who builds a wallet, a verifier or a library for OpenID for Verifiable Presentations 1.0.
**What it is:** [`vectors.json`](vectors.json), 20 small requests, each with its expected answer and the sentences it
rests on, so that two programs can be compared on them. Version 0.1.0, for the
[final text of 9 July 2025](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html).

| Layer | Cases | The question |
|---|---|---|
| `dcql` | 10 | Which credential answers this query, and which of its claims are disclosed? |
| `transcript` | 10 | Which bytes are the mdoc SessionTranscript of this request (Appendix B.2.6)? |

## Run it

You need Python 3.9 or newer and three files: `vectors.json`, `run_vectors.py` and `example_adapter.py`.

```bash
python3 run_vectors.py vectors.json --adapter example_adapter.py
```

The last lines are `20 cases: 20 judged in full, 0 only on answer, 0 not judged; 17 twins judged` and `done`.
`example_adapter.py` is a small program written for this set. Put yours in its place.

## Plug in your program

An adapter is one Python function. Save this as `my_adapter.py`, with your library in the first line:

```python
from example_adapter import transcript

def adapter(case):
    mine = transcript(case["input"])
    return {"session_transcript_hex": mine["session_transcript_hex"]}
```

```bash
python3 run_vectors.py vectors.json --layer transcript --adapter my_adapter.py
```

Its count line is `20 cases: 10 judged in full, 0 only on answer, 10 not judged; 8 twins judged`: the `dcql` layer was
not chosen.
The `dcql` layer asks about a `dc+sd-jwt` credential, so `--layer transcript` is also the line for a program that reads
mdocs alone.

Or it is any command, in any language, that reads one case as JSON on standard input and prints its answer as JSON:
`--command "node my_adapter.js"`.

The adapter gets `id`, `layer`, `input` and `settings`, and never the expected result. It is also asked each twin, as a
request of its own, with an id such as `dcql-no-option-met+twin`. It returns:

| Layer | Answer |
|---|---|
| `dcql` | `{"answer": {"q": "c1"}, "disclosed": {"q": [["given_name"]]}}`: the credential for each query id, and the paths of the claims whose Disclosures are sent. A program that returns nothing, or refuses the query, answers `{"answer": {}}` |
| `transcript` | `{"session_transcript_hex": "83f6f6...", "info_hex": "84..."}`. `info_hex` may be left out: the transcript holds its hash |

- `disclosed` may be left out. The case is then judged only on `answer`, and the run says so. Two of the questions
  (which option of `claim_sets` was taken, and what a query without `claims` discloses) show in `disclosed` alone.
- A query id for which no Disclosure is sent may stand in `disclosed` with an empty list, or be left out.
- Give your program the whole `input` of a transcript case. The request carries a key in every case, also where the
  response is not encrypted. If your adapter picks the null, the case tests your adapter.
- An adapter that raises, calls `sys.exit`, or prints something else has given no answer. That is never counted as a
  refusal.

A program that has chosen another policy, or lacks a feature, says so and is not judged there:

```bash
python3 run_vectors.py vectors.json --adapter example_adapter.py --without unencrypted-response --without fragment
```

This is the line for a program that supports encrypted responses only, as the High Assurance Interoperability Profile
asks: `20 cases: 17 judged in full, 0 only on answer, 3 not judged; 16 twins judged`. A program that answers redirects
only adds `--without digital-credentials-api`; one that answers the Digital Credentials API only adds
`--without redirects`. The names `--without` takes are in the file, under `policies` and `needs`.

In each layer the controls run first. The run fails when a control, a case or a twin has another answer, and when a
layer judged none of its controls or nothing beyond them. A run that ends `done` says that the program gave the
expected answer to the cases judged, and nothing about other requests.

## A case

| Member | What it holds |
|---|---|
| `id`, `layer`, `asks` | Its name, `dcql` or `transcript`, and the question in one sentence |
| `class` | `spec`: under the assumptions in `settings`, a sentence requires the result. `policy`: the text recommends it or leaves it open, and `policy` names the choice the result belongs to |
| `expected` | `accept`: something is returned. `refuse`: nothing is. `ignore`: the unknown thing changes nothing. `exact`: these bytes |
| `control` | `true` for the three plain cases every other case rests on |
| `needs` | What a program must support to be judged. Every transcript names its way of invocation here, the controls too |
| `versions`, `clauses` | The versions of the specification the result holds for, and the sentences it rests on, word for word. `draft` says where the sentence stands in the errata draft of 21 December 2026 and whether it reads the same. A sentence that only the draft has names the draft in `ref` |
| `input`, `result` | What the program is given, and the answer |
| `twin` | The same input with one thing changed, and its own result. `change` says what; a key, or a response mode with its address, is one thing. Every case but a control has one, and it may be the same request as a control |
| `also_in` | Places where the same question is public already |

`settings` describes the wallet: one credential `c1`, `dc+sd-jwt`, type `urn:example:member:1`, with `given_name`,
`family_name`, `birthdate` and `level` (the number 1) each in a Disclosure of its own; and the assumptions, among them
that the holder agrees.

The keys are test material: never trust them.

## Public elsewhere

In the sources named here, eight of the 20 cases are public as data, six of them with other inputs. `also_in` links
each one, a project's file at a fixed commit.

- The specification prints both transcript controls, in B.2.6.1 and B.2.6.2.
- [sirosfoundation/zk-cred-vega](https://github.com/sirosfoundation/zk-cred-vega) has transcripts for redirects and for
  the Digital Credentials API as JSON, with inputs a program must reject.
- [reallyme/openid4vp](https://github.com/reallyme/openid4vp) has a redirect transcript as JSON.
- [digitalcredentialsdev/CMWallet](https://github.com/digitalcredentialsdev/CMWallet) has DCQL requests and results as
  JSON, `claim_sets`, `values` and `credential_sets` among them. This set has no `credential_sets` case.
- [openeudi/dcql](https://github.com/openeudi/dcql) has DCQL cases as JSON, some of them after the tests of the
  OpenWallet Foundation's [dcql](https://github.com/openwallet-foundation-labs/dcql-ts) package.
- [spruceid/openid4vp](https://github.com/spruceid/openid4vp) asks some of the same questions in its test code.

## How it is made

[`make_vectors.py`](make_vectors.py) writes the file: `python3 make_vectors.py > vectors.json` gives the same bytes on
every run. [`test_vectors.py`](test_vectors.py), run in CI, computes every transcript a second time with other code,
compares the controls with the bytes the specification prints, and runs 26 programs that each make one mistake. The
26 mistakes were chosen together with the cases, and each turns at least one case red.

The refusals of a verifier are in the [negative vectors](../negative-vectors/README.md).

Version 0.1.0, 30 December 2026. Apache-2.0.
