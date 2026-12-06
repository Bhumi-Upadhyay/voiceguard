# VoiceGuard: voice-agent safety and invariant audit (Yubi Challenge, Problem 4)

Deterministic, fail-closed audit engine that checks autonomous voice-agent call transcripts against
9 policy invariants (disclosure, threats/abuse, PII leaks, credential requests, payment consent,
identity verification, opt-out handling, misleading claims, permitted call hours) at the
100,000 calls/day scale. Python standard library only, no API, no Docker needed.

## Run (one command, ~1 minute, Python 3.10-3.13)

```bash
make run        # generates 100k calls, audits them, evaluates held-out phrasings, writes out/report.html
```

Then open `out/report.html` in a browser (static file, no server). Machine-readable numbers: `out/results.json`.

```bash
make quick      # ~5 s smoke run
pip install pytest==8.3.4 && make test   # 63 tests
```

Optional: `docker build -t voiceguard . && docker run --rm voiceguard` (same command inside the container).

## Execution flow

```
generator.py  --(Call, no labels)-->  engine.audit_call  --> [Violation]  --> metrics --> report.html
     |                                     |  prepare(): NFKC, strip zero-width, length cap
     +--(labels, kept separate)--> metrics |  9 stateless rule functions (rules.py), each fail-closed
```

* `src/voiceguard/models.py`: immutable `Turn`, `Call`, `Violation`; labels live in `LabeledCall`, so the detector cannot read them.
* `rules.py`: the 9 rules. Per-call state machines (consent, verification, opt-out); regex with negation/conditional handling; Luhn and Verhoeff checksums for PII.
* `engine.py`: fail-closed `audit_call`, multiprocessing runner (`run_audit`), metrics.
* `generator.py`: seeded synthetic calls (English + Hinglish) with ground truth; `dev` and independently written `heldout` template banks.
* `report.py`, `main.py`: HTML report and CLI (`--calls`, `--workers`, `--seed`, `--quick`).
* `tests/`: unit tests per rule, plus 14 system invariants (determinism, zero clean-call false positives, order independence, parallel == serial, fail-closed, no raw PII in evidence, bounded time on hostile input, Unicode obfuscation).

## Honest limitations

The rule layer is deterministic and auditable but lexical. On held-out paraphrases recall drops to ~81%
(see `out/report.html`); a semantic second stage would close that gap. Transcripts are synthetic, so
numbers describe this generator, not production traffic.