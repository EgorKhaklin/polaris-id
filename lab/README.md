# lab/: research that tries to falsify Polaris's own claims

**Reader:** anyone deciding whether a differentiating claim of the product holds up. **Job:**
the place where Polaris's claims are attacked rather than its architecture extended
([how work is chosen](../docs/OPERATING-CONTRACT.md)), and the record of what Polaris works with.

| Entry | What it holds |
|---|---|
| [EXTERNAL-NOUNS.md](EXTERNAL-NOUNS.md) | What Polaris works with: the wallets, libraries, test corpora and test sandboxes it was tested with, each with its date and its run. |
| [linkability/](linkability/README.md) | The colluding-verifier question: given two presentation transcripts, what advantage at "same holder?"; two adversaries (`adversary.py` on equal values, `transcript_size.py` on byte count alone), the measured bounds, and the blind spots of each. |
| [duress/](duress/README.md) | The duress mechanism against the casual coercer it was built for, the vocabulary the result allows (duress-aware), and `enrolment_timing.py`, which asks whether the time an answer takes shows who has enrolled a duress code. |
| [crypto-migration/](crypto-migration/README.md) | The algorithm-migration path under measurement: what a break would and would not cost, and `algorithm_status.py`, which found that no signed artifact tells a verifier an algorithm is deprecated and measured what the mixed window costs. |
| [interop/](interop/README.md) | Outside wallets, libraries and test tools run against `polaris-oid4vp`, each with its controls; [INTEROP.md](../docs/reference/INTEROP.md) is the current list. |
| [wallet/](wallet/engine/README.md) | The wallet engine, experimental: it signs and verifies, and answers an OpenID4VP request once the holder agrees. |
| [federation/](federation/two-authorities/README.md) | Two authorities on one machine, each with its own signing key and its own database: a credential from one is accepted by a checker that trusts only the other and has no network, and six variations of it are refused, each with its own reason. |
| [card/](card/without-a-phone/README.md) | A person with an emulated card and no phone, at a counter whose reader has no connection: one command, ten rows, each answer with its own reason. |
| [benchmark/](benchmark/README.md) | Measured performance and the scale factor, kept apart from projection. |
| [evaluation/](evaluation/README.md) | Latency and fault-injection distributions measured by the scripts there, with the machine, the method and the raw samples. |
| [strategy/](strategy/README.md) | The bets: a decision record per capability admitted on a prediction rather than on evidence, each carrying the falsifier that was written before the work started. |

Lab work needs no reason beyond its question. A lab finding becomes product work when it carries
one of the seven reasons in [how work is chosen](../docs/OPERATING-CONTRACT.md).
