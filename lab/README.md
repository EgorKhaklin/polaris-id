# lab/: research that tries to falsify Polaris's own claims

**Reader:** anyone deciding whether a differentiating claim of the product holds up. **Job:**
the arm of the [operating contract](../docs/OPERATING-CONTRACT.md) that attacks the claims
rather than expanding the architecture, and the scoreboard that records what the outside
world has done with Polaris.

| Entry | What it holds |
|---|---|
| [EXTERNAL-NOUNS.md](EXTERNAL-NOUNS.md) | The scoreboard: every named outside party that has exercised Polaris, on a date, with a result; zero and blank are valid; invented evidence is prohibited. |
| [linkability/](linkability/README.md) | The colluding-verifier question: given two presentation transcripts, what advantage at "same holder?"; two adversaries (`adversary.py` on equal values, `transcript_size.py` on byte count alone), the measured bounds, and the blind spots of each. |
| [duress/](duress/README.md) | The duress mechanism against the casual coercer it was built for, the vocabulary the result allows (duress-aware), and `enrolment_timing.py`, which found the front of house could time out who had enrolled. |
| [crypto-migration/](crypto-migration/README.md) | The algorithm-migration path under measurement: what a break would and would not cost, and `algorithm_status.py`, which found that no signed artifact tells a verifier an algorithm is deprecated and measured what the mixed window costs. |
| [interop/](interop/README.md) | Outside wallets, libraries and test tools run against `polaris-oid4vp`, each with its controls; [INTEROP.md](../docs/reference/INTEROP.md) is the current list. |
| [wallet/](wallet/engine/README.md) | The wallet engine, experimental: it signs and verifies, and answers an OpenID4VP request once the holder agrees. |
| [federation/](federation/two-authorities/README.md) | Two authorities on one machine, each with its own signing key and its own database: a credential from one is accepted by a checker that trusts only the other and has no network, and six variations of it are refused, each with its own reason. |
| [card/](card/without-a-phone/README.md) | A person with an emulated card and no phone, at a counter whose reader has no connection: one command, ten rows, each answer with its own reason. |
| [benchmark/](benchmark/README.md) | Measured performance and the scale factor, kept apart from projection. |
| [evaluation/](evaluation/README.md) | Latency and fault-injection distributions measured by the scripts there, with the machine, the method and the raw samples. |
| [strategy/](strategy/README.md) | The bets: a decision record per capability admitted on a prediction rather than on evidence, each carrying the falsifier that was written before the work started. |

Lab work needs no external reason to exist; product behaviour does. A lab finding becomes
product work only as a CORE-BUG against something already promised, or when a named outside
party trips over it.
