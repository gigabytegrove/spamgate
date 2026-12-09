# Backlog reconciliation — 2026-12-09

Keep mail disposition #1, durable delivery #2, protocol conformance #3, tenant policy #4, detection #5 and privileged HOLD/Junk #9 separately visible. Operations UI and diagnostics #6/#7 are consolidated release acceptance workstreams, not implemented or verified by this closure.

This is administrative tracking consolidation only. All original implementation and acceptance requirements remain binding. No new application code, tests, production qualification, or release occurred here. Do not represent closure of a duplicate tracking record as issue resolution.

## #9 — P1 — Complete Postfix hold/Junk workflow and privilege mediation
https://github.com/gigabytegrove/spamgate/issues/9

**Status:** Outstanding / not production-qualified as of `v0.6.0-alpha.11`.

Scope: Alpha.11 adds authenticated, correlated `postsuper -H` opt-in but native unprivileged systemd process has no default privileged queue-action path, and Sieve Junk configuration is still manual.

Acceptance: minimum-privilege host helper, no arbitrary command or queue injection, cross-recipient ownership and reused-ID protection, admin audit and concurrency safety, precise Postfix hold/release status, verified Dovecot Sieve installation/rollback and mailbox placement, ISPConfig-safe configuration persistence.

**Completion rule:** Merge complete implementation with tests and independent live evidence before closing. Do not close for documentation, UI labels or mocks alone.

## Engineering progress — 2026-10-31 (not acceptance closure)

Commits [2a193fa](https://github.com/gigabytegrove/spamgate/commit/2a193fada3e4d9c63e9a76eb4be86fe2d6931b2c) and [078a2b2](https://github.com/gigabytegrove/spamgate/commit/078a2b2495c2c3f4581c639064332d9830d71f75) add an optional root-owned, non-setuid native Linux HOLD release helper, strict single-ID/ALL/option/injection validation, fixed postsuper argv, explicit sudoers installer with read-only default, worker privilege routing, regression tests, and disposable-host integration checks.

Local execution: new helper Go tests, vet, Linux build, Bash syntax, read-only preview and unsafe-apply refusal passed. GitHub final-commit engineering [run 41167068852](https://github.com/gigabytegrove/spamgate/actions/runs/41167068852) and Postfix/Dovecot [run 41167068988](https://github.com/gigabytegrove/spamgate/actions/runs/41167068988) were started; final conclusions must be inspected before reporting them passed. No production host was touched.

Still outstanding: independent real-host helper installation/rollback, actual privileged release of a correlated held original, ISPConfig-safe configuration persistence, Sieve Junk installation/rollback, final mailbox disposition, and adversarial queue-ID reuse/ownership validation. Do not close this issue based on isolated CI alone.


### Qualification correction and final follow-up (2026-10-31)

The first new disposable-host helper step failed because the unprivileged CI runner attempted to `stat` a root-only sudoers file. The installer and helper had installed successfully; the test fixture was wrong. Corrected the inspection to `sudo stat` in [5a30f3e](https://github.com/gigabytegrove/spamgate/commit/5a30f3eac1443939668559df4ccf4dee252f504c). Final-commit [Postfix/Dovecot lab run 41167227301](https://github.com/gigabytegrove/spamgate/actions/runs/41167227301) **passed**, including the new opt-in sudoers helper installation and refusal checks, real Postfix mail-path tests and Dovecot mailbox counts. This does not exercise a privileged release of a real correlated held message through the HTTP API or prove production ISPConfig behavior. Final-commit [engineering run 41167227181](https://github.com/gigabytegrove/spamgate/actions/runs/41167227181) was still executing when this note was written.


**Final CI update:** [Exact-commit engineering qualification 41167227181](https://github.com/gigabytegrove/spamgate/actions/runs/41167227181) completed **successfully** (Go tests/race/vet, UI/native migration tests, Linux/Windows compilation and checksummed engineering artifact). Artifact [13030030363](https://github.com/gigabytegrove/spamgate/actions/runs/41167227181/artifacts/13030030363) includes the Linux privilege helper; archive SHA-256 `06912a649ac49c23958a65a6c9c63e7158c589e37f03e4e7267553ae0e7fc411`. Production-host qualification remains open.


### Native Dovecot LDA Sieve integration — 2026-10-31

Three real commits on main: [6c8c2bc](https://github.com/gigabytegrove/spamgate/commit/6c8c2bc768bc72d34dd5aac5a7abeb06762f35d6), [1f2fc86](https://github.com/gigabytegrove/spamgate/commit/1f2fc86c6833de90040b027d3905d9fa71b374b1), and final [003e182](https://github.com/gigabytegrove/spamgate/commit/003e182b09f7e917ba0b32b95c2d6d29da523b0b). Added read-only-default, explicit opt-in Dovecot LDA Sieve installation/removal, checksum/drift refusal, existing-rule and hosting-panel safety checks, compiler/config-validation rollback, hermetic regressions, and disposable-host real Dovecot install, mailbox and rollback tests. No production mail server was changed.

An intermediate isolated integration [run 41183228112](https://github.com/gigabytegrove/spamgate/actions/runs/41183228112) **failed**: Dovecot 2.3 sievec does not accept the assumed -o output option; it interpreted the path as a configuration parameter. Corrected to single-argument compilation and updated both compiler mocks in 003e182. Exact-commit [engineering run 41183464694](https://github.com/gigabytegrove/spamgate/actions/runs/41183464694) and [Postfix/Dovecot lab 41183464802](https://github.com/gigabytegrove/spamgate/actions/runs/41183464802) both **passed**. The lab verified actual Dovecot Sieve installation, Postfix mail disposition, four INBOX messages and one Junk message, removal of the opt-in Sieve configuration, Dovecot restart and mailbox visibility after rollback. The engineering artifact [13035654277](https://github.com/gigabytegrove/spamgate/actions/runs/41183464694/artifacts/13035654277) has GitHub-reported SHA-256 21f448b1d2325e03d88ba4f0641b09dc7c202e7598b3cb1cbb1c9970b7c951c1.

**Still open:** real production-host mail and Sieve deployment/rollback, ISPConfig-safe persistence, LMTP-specific support, cross-recipient and reused queue-ID adversarial qualification, independently measured authentication/classifier gates, failure injection and complete browser acceptance. This is isolated CI evidence, not production-host certification.

## #8 — P0 — Release/upgrade/disaster recovery qualification
https://github.com/gigabytegrove/spamgate/issues/8

**Status:** Outstanding / not production-qualified as of `v0.6.0-alpha.11`.

Scope: Validate alpha.11 integrated supervisor across Docker, native systemd and Windows Service. Current Linux subprocess tests prove healthy restart, rollback, session preservation; live supervisor integrations and signing remain.

Acceptance: actual systemd service, Docker container and Windows SCM update-to-newer/rollback tests; crash loops and data permissions; immutable image migration; signed Windows binaries and Defender check; cold backup/restore on real data; artifact provenance and checksum verification; policy/documentation for one-time alpha.10 supervisor migration.

**Completion rule:** Merge complete implementation with tests and independent live evidence before closing. Do not close for documentation, UI labels or mocks alone.

## #7 — P1 — Comprehensive browser-tested operations UI and workflow completion
https://github.com/gigabytegrove/spamgate/issues/7

**Status:** Outstanding / not production-qualified as of `v0.6.0-alpha.11`.

Scope: Finish responsive task-first UI without Workspaces; dense mail tables, message investigations, secure Postfix actions, filtered history, bulk review, keyboard navigation, accessibility, and complete settings lifecycle.

Acceptance: current Chrome/Firefox/Edge browser regression screenshots and real click paths, keyboard + assistive tech review, tables/modal scroll/focus behavior, escaped HTML, no inert buttons, no configuration-only controls presented as working enforcement.

**Completion rule:** Merge complete implementation with tests and independent live evidence before closing. Do not close for documentation, UI labels or mocks alone.

## #6 — P1 — End-to-end diagnostics, retained metrics, and actionable alerts
https://github.com/gigabytegrove/spamgate/issues/6

**Status:** Outstanding / not production-qualified as of `v0.6.0-alpha.11`.

Scope: Evolve alpha.11 SMTP EHLO/STARTTLS diagnostics and message timeline into an operational root-cause console with persistent metrics, Postfix log rotation/correlation, queue trend histories, authenticated connections, latency distributions and alerting.

Acceptance: measured vs configured state clearly distinguished; startup/DNS/TLS/AUTH/SMTP/queue/PID/trust errors; historical query and severity; actionable read-only diagnostics; privacy/retention limits and fail-safe permissions; alerts verified with real injected faults.

**Completion rule:** Merge complete implementation with tests and independent live evidence before closing. Do not close for documentation, UI labels or mocks alone.

## #5 — P1 — Harden detection depth and evidence-calibrated false positives
https://github.com/gigabytegrove/spamgate/issues/5

**Status:** Outstanding / not production-qualified as of `v0.6.0-alpha.11`.

Scope: Robust MIME and nested archive parsing, phishing URL reputation and redirects, licensed threat feeds with health/error budgets, ClamAV and optional vendor/ICAP, Bayes/fuzzy/neural poisoning and drift safeguards.

Acceptance: reproducible clean/spam corpora with precision/recall and FP regression bounds; corruption/zip-bomb/time-limit fixtures; offline/privacy paths; provider auth/terms/failure modes; clear per-symbol evidence; no silent fail-open/closed changes.

**Completion rule:** Merge complete implementation with tests and independent live evidence before closing. Do not close for documentation, UI labels or mocks alone.

## #4 — P1 — Complete tenant/recipient policy and rule lifecycle
https://github.com/gigabytegrove/spamgate/issues/4

**Status:** Outstanding / not production-qualified as of `v0.6.0-alpha.11`.

Scope: Composite AND/OR/NOT rules, safe domain/tenant and mailbox policies, multi-recipient conflicts, rule preview/simulation, ordering, expiration, audit, staged rollout and rollback. Preserve original immutable message verdict evidence.

Acceptance: real policy evaluation tests for conflicts and priorities, per-recipient safe SMTP handling or explicit transaction splitting/fallback, UI author/test/diff/undo, persistence and migration tests, protection against unsafe broad exception.

**Completion rule:** Merge complete implementation with tests and independent live evidence before closing. Do not close for documentation, UI labels or mocks alone.

## #3 — P0 — Protocol/authentication conformance and safe enforcement
https://github.com/gigabytegrove/spamgate/issues/3

**Status:** Outstanding / not production-qualified as of `v0.6.0-alpha.11`.

Scope: Independently verify RFC 7208 SPF, RFC 6376 DKIM, RFC 7489 DMARC (including PSD policy), RFC 8617 ARC, Milter negotiation/action correctness and Rspamd API compatibility for Postfix-targeted replacement. Alpha subsets and some cryptography exist; passing unit tests do not establish interoperable enforcement.

Acceptance: third-party fixture corpus and comparisons; ARC chain, forgery, replay, forwarding and key-rotation vectors; Milter macro/queue-ID negotiation and reject/hold/tempfail; versioned compatibility matrix; production-safe action gating. Exim/cPanel explicitly OUT OF SCOPE.

**Completion rule:** Merge complete implementation with tests and independent live evidence before closing. Do not close for documentation, UI labels or mocks alone.

## #2 — P0 — Durable mail delivery and failure recovery
https://github.com/gigabytegrove/spamgate/issues/2

**Status:** Outstanding / not production-qualified as of `v0.6.0-alpha.11`.

Scope: Prove no loss of accepted SMTP originals and deterministic retry behavior under crashes, disk-full, interrupted uploads, network failures, duplicate acknowledgements and queue corruption.

Acceptance: persisted spool lifecycle matrix, simulated crash at every state transition, DSN/error handling where supported, deduplication strategy with explicit at-least-once contract, verified retry/dead-letter operations and repair/resume, soak tests and failure injection.

**Completion rule:** Merge complete implementation with tests and independent live evidence before closing. Do not close for documentation, UI labels or mocks alone.

## #1 — P0 — Certify Postfix/Dovecot end-to-end mail disposition
https://github.com/gigabytegrove/spamgate/issues/1

**Status:** Outstanding / not production-qualified as of `v0.6.0-alpha.11`.

Scope: Verify actual Postfix Milter accept/tag/hold/reject/tempfail and Dovecot INBOX/Junk results, with exact scan ID ↔ queue ID ↔ recipient/time/next-hop evidence. Alpha.11 supplies an evidence timeline and controlled hold release but does NOT prove final mailbox placement.

Acceptance: automated reproducible harness against real Postfix+Dovecot; valid/invalid DKIM, SPF, DMARC; forged verdict headers; single/multi-recipient; Sieve Junk; hold/release; no duplicated deliveries; archived fixtures/logs; supported version matrix; rollback demonstration. Never call next-hop `status=sent` final delivery.

**Completion rule:** Merge complete implementation with tests and independent live evidence before closing. Do not close for documentation, UI labels or mocks alone.

### Native Dovecot LDA Sieve integration — 2026-10-31

Three real commits on main: [6c8c2bc](https://github.com/gigabytegrove/spamgate/commit/6c8c2bc768bc72d34dd5aac5a7abeb06762f35d6), [1f2fc86](https://github.com/gigabytegrove/spamgate/commit/1f2fc86c6833de90040b027d3905d9fa71b374b1), and final [003e182](https://github.com/gigabytegrove/spamgate/commit/003e182b09f7e917ba0b32b95c2d6d29da523b0b). Added read-only-default, explicit opt-in Dovecot LDA Sieve installation/removal, checksum/drift refusal, existing-rule and hosting-panel safety checks, compiler/config-validation rollback, hermetic regressions, and disposable-host real Dovecot install, mailbox and rollback tests. No production mail server was changed.

An intermediate isolated integration [run 41183228112](https://github.com/gigabytegrove/spamgate/actions/runs/41183228112) **failed**: Dovecot 2.3 sievec does not accept the assumed -o output option; it interpreted the path as a configuration parameter. Corrected to single-argument compilation and updated both compiler mocks in 003e182. Exact-commit [engineering run 41183464694](https://github.com/gigabytegrove/spamgate/actions/runs/41183464694) and [Postfix/Dovecot lab 41183464802](https://github.com/gigabytegrove/spamgate/actions/runs/41183464802) both **passed**. The lab verified actual Dovecot Sieve installation, Postfix mail disposition, four INBOX messages and one Junk message, removal of the opt-in Sieve configuration, Dovecot restart and mailbox visibility after rollback. The engineering artifact [13035654277](https://github.com/gigabytegrove/spamgate/actions/runs/41183464694/artifacts/13035654277) has GitHub-reported SHA-256 21f448b1d2325e03d88ba4f0641b09dc7c202e7598b3cb1cbb1c9970b7c951c1.

**Still open:** real production-host mail and Sieve deployment/rollback, ISPConfig-safe persistence, LMTP-specific support, cross-recipient and reused queue-ID adversarial qualification, independently measured authentication/classifier gates, failure injection and complete browser acceptance. This is isolated CI evidence, not production-host certification.
