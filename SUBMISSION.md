# Problem 4 – AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Bhumi Upadhyay

**Institution & Roll Identifier:** Vellore Institue of Technology, Bhopal | 23BAI10617

**GitHub Repository Link:** https://github.com/Bhumi-Upadhyay/voiceguard

**Target Commit Hash:** 424ce5e91e2f26d4d62b0d78f662368aa978d161

## 1. Problem Definition
Autonomous voice agents place ~100,000 calls/day. Every call must be audited against policy invariants, with violations flagged (severity, evidence) and no call passing silently. VoiceGuard checks nine invariants: AI/recording disclosure, no threats or abuse, no agent-spoken PII (card, Aadhaar, PAN, OTP), no credential solicitation, payment only after explicit consent, no account amounts before identity verification, opt-out honoured, no misleading return claims, calls only 08:00–19:00.

## 2. Solution Approach with use case
1. A compliance officer runs `make run`; synthetic English/Hinglish calls stream through the auditor.
2. Each call yields violations (rule, severity, turn, PII-free evidence).
3. `out/report.html` shows volumes, precision/recall, latency, a call explorer and known misses.

Trade-offs: deterministic rules over an LLM judge (auditable, ~0.4 ms/call, but lexical); fail-closed over fail-open (extra reviews, no silent misses); stateless per-call evaluation (easy scaling, but no cross-call rules like contact-frequency limits).

## 3. User Interface Design
One static HTML report (no server, light/dark aware, digits masked) with a per-rule filter and highlighted flagged turns.

## 4. System Architecture & Technical Approach
Each rule is a pure function `Prepared -> [(turn, evidence)]`. Text is NFKC-normalised, zero-width characters stripped, turns capped at 4,000 characters.
- **Consent, verification, opt-out** are small per-call state machines (e.g. consent: requested → granted/denied, revocable; a customer "yes" without a prior request is not consent).
- **Negation:** a negation within five words suppresses a match, unless the clause is conditional ("if you don't pay we will arrest you", "nahi kiya to jail").
- **PII** uses real checksums (Luhn for cards, Verhoeff for Aadhaar), so 16-digit reference IDs and helpline numbers are not flagged.
- Multiprocessing over chunks; each call derives from `Random(seed:index)`, so results ignore chunking and worker count.
Standard library only; only `pytest==8.3.4` is pinned.

## 5. Invariants, Concurrency & Edge Conditions
Guaranteed (each tested, 63 tests):
- Determinism; order independence; parallel output equals serial output.
- Detector never sees labels (separate type).
- Fail-closed: malformed call, bad speaker, non-string text, or a raising rule → `AUDIT_ERROR`; invalid start hour → violation.
- Evidence never contains raw PII.
- Hostile 300k-character inputs finish in <2 s and are flagged for review.
- Zero false positives on clean dev calls; full recall on dev phrasings.

Adversarial cases tested: conditional and negated threats, "no problem" ≠ refusal, revoked consent, "don't stop calling me" vs "No, stop calling me", ack-then-pitch after opt-out, look-alike numbers, bad-checksum Aadhaar, zero-width/full-width obfuscation, empty calls.

## 6. Empirical Benchmarks & Performance Metrics
Environment: Python 3.14.6, Windows AMD64, 8 logical CPUs, seed 7, 100,000 synthetic calls (12% violating, ~11.9k).
- End-to-end 2,463 calls/s with 8 workers (including call generation); audit-only 429 calls/s/core.
- Per-call audit latency (measured while all 8 workers run in parallel): p50 1.21 ms, p95 7.24 ms, p99 20.19 ms. Full `python -m voiceguard` run takes about 1 minute.
- 100k calls/day ≈ 1.2 calls/s, about 0.3% of one core's audit capacity.
- Scaling: single worker 616 calls/s vs 8 workers 2,463 calls/s end-to-end (about 4×); parallel output is identical to serial (tested).
- Dev phrasings: precision = recall = 1.0 for all rules; 0 of ~88k clean calls flagged. This is an upper bound because rules were written against these phrasings.
- **Held-out** paraphrases (20k calls, 30% violating, includes deliberately uncovered phrasings and benign "trap" lines): call-level recall 80.7%, 2.0% of clean calls flagged. Per-rule recall: threat 0.51, PII 0.70, secret 0.67, consent 0.61, opt-out 0.87, claim 0.67; structural rules (disclosure, verification, hours) 1.00. Precision drops for consent (0.68) and claims (0.74) on traps like "risk-free, zero-cost".

All data is synthetic from my own generator; this is not production accuracy.

## 7. Trade-Off Analysis & Scalability Limits
At 10× (1M calls/day, ~12 calls/s) rules remain trivial; the real bottlenecks are (a) paraphrase recall, (b) ASR transcript ingestion and storage, (c) Python regex cost growing with transcript length. Remediation: Kafka partitioned by call_id, stateless workers, RE2/Hyperscan for Layer 1, and a semantic classifier or LLM judge on uncertain/sampled calls, with human review of `AUDIT_ERROR` and critical flags. Not implemented: semantic layer, live streaming, audio-level checks.

## 8. AI Assistance Audit Log
Tools: Claude (Anthropic) drafted code, tests and docs; I ran every test, reviewed each module and can explain the design.
Flawed AI logic found by testing:
1. **Negation guard suppressed real threats.** First version ignored any match with "not/don't" within five words. Dev recall for threats was 0.80 (61 misses in 20k calls): "If you don't pay…we will arrest you" and "payment nahi kiya to jail…" were treated as negations. Fix: conditional detection (an "if/unless" before the negation, or a Hinglish "kiya to" tail).
2. **The fix over-corrected.** Treating any "to" after a negation as conditional made "we will never ask you **to** share your OTP" a false positive; 5.6% of clean calls flagged. Diagnosis via the clean-call invariant test; fix: restrict the pattern to past-tense Hindi verb + "to", "toh", "then".