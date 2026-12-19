# RE-004: node #115 signed-quantity division rounding boundary packet

- **Work item:** `RE-004-node115-signed-quantity-division-rounding-boundary`
- **Task:** `RE-004` (Quantities/rounding; depends on RE-001 and RE-002, RE-003 for execution).
- **Target:** Linux x86-64 `hl-node` #115, size **105,896,032** bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Local base:** `ca5e6db9e04b2a9dedc773cb4b87d941d022ccf4` (upstream/main
  checkout with catalogue docs; target artifact present only as an unhydrated
  Git LFS pointer).
- **Status:** Phase 0 and offline packet verification complete; target-static
  Phase 1 and minimal-model/fixture Phase 2 are **not-run**; target artifact
  availability is **blocked** by the unhydrated Git LFS pointer.
- **No production keys:** no keys, signing, chain action or money movement are
  involved; none were used.
- **Bounded question:** after existing RE-004 quantity clamp/scale,
  decimal-string, aggregate-ratio and book-ratio coverage, what exact signed
  fixed-point division rounding contract (integer width, sign handling,
  tie/remainder policy, scale conversion and overflow/zero-divisor precedence)
  does node #115 apply to one bounded signed-quantity division/rounding helper,
  and what independent no-key model plus frozen offline cases distinguish it?

This packet selects one bounded, non-duplicative slice of `docs/TASKS.md` RE-004
("Validate one bounded arithmetic family, widths, rounding and overflow;
independently authored Rust + target-grounded tests"). It does not duplicate
RE-003's protocol/harness/fixtures, RE-005's bincode container, RE-006's
book-transition work, or RE-008's consensus wire/state packet, and it finishes at
the local planning/census/verification boundary because authenticated target
bytes are unavailable here.

## Catalogue census and non-duplication check

`census.json` deterministically extracts local evidence from pinned files:

- `docs/TASKS.md` line 20 (SHA-256
  `4839ff5a26a38f36025197c8f67ea379e92595a2621515b3b584c7bbcb2d9402`) defines
  RE-004's deliverable.
- `docs/COMPONENTS.md` Assets and fixed-point quantities section lines 127–136
  (section SHA-256
  `676556d5a72a8e17c2c66eb8747bf2e909c7c507f5412c58509bee04d793db87`) lists
  **23** implementation paths and **8** observed diagnostic paths, and
  names the first task: start with bounded arithmetic helpers and recover width,
  rounding, scale and overflow branches.
- `docs/PROGRESS.md` (SHA-256
  `f26a6c6a56d51d469483a008ff1ae0e991a57f2e27c5936f3cb1f938dbd207d4`)
  has **680** RE-004 work-item row references across **188** unique RE-004
  work-item IDs. No RE-004 work-item ID mentions `boundary`, `divide`,
  `division`, `fixed`, `i128`, `overflow`, `quotient`, `rounding`, `truncated`
  or `width`; rows mentioning `rounding`, `divide`, `division`, `width`,
  `i128`, `fixed`, `truncated` or `boundary` are 0. The sole gap-token ID/row is
  `RE-004-node115-spot-lot-remainder` (1 row, `remainder`), which covers unsigned
  spot-lot quotient/remainder saturation and not signed fixed-point division.
  Adjacent existing coverage is `round` 1 row/0 IDs, `quotient` 1 row/0 IDs,
  `overflow` 3 rows/0 IDs, `signed` 14 rows/0 IDs, `u64` 28 rows/0 IDs, `i64`
  29 rows/0 IDs, `qty` 70 rows/5 IDs, `scale` 51 rows/5 IDs, `decimal` 13
  rows/1 ID and `error` 48 rows/2 IDs. This supports selecting the missing
  signed fixed-point division rounding/width/overflow/error-precedence slice; it
  does not prove semantic coverage is absent, since a contract could exist inside
  a packet not named for it.

Existing coverage to reuse by reference, not repeat (addresses are cited from
catalogue rows; they were not re-read from target bytes here):

- `RE-004-i3908-qtys-finite-clamp-scale` — rows 106630, 106653, 106657, 106934,
  117717, 117718 (`0x46a6aa0..0x46a6b4a`, `0x2bde660..0x2bde713`,
  `0x54a70a0..0x54a7153`, `0x46dc0b0..0x46dc2c7`, `0x44811d0..0x44812b0`,
  `0x44812b0..0x4481374`).
- `RE-004-node115-qty-aggregate-ratio` — row 125487 (saturating triple aggregate
  ratio, no new division/rounding ABI).
- `RE-004-node115-wire-qty-decimal-string` — row 122728
  (`0x41c57f0..0x41c5b83`; i64 1e-8 quantity to `rust_decimal` string).
- `RE-004-node115-u128-binary64` — row 15352 (`0x63f00d0..0x63f0154`;
  compiler-builtins unsigned u128 to binary64).
- `RE-004-node115-book-ratio-size` — row 126591 (f64 book ratio scaled size; not
  an integer division/remainder contract).
- `RE-004-node115-five-digit-floor` — row 106927 (`0x269d520..0x269d69d`;
  decimal significant-digit floor, not signed integer division).
- `RE-004-quantity-signed-split-115` — `0x3f10c10..0x3f10ecf` (consumed
  signed-quantity sign split and conditional positive accumulation; no
  fixed-point division rounding contract).
- `RE-004-signed-bound-kernel-115` — `0x4483920..0x4483baa` interior signed bound
  arithmetic (uses a 32/64 divide shortcut inside a bound calculation, not a
  bounded signed fixed-point division/tie/remainder helper).
- `RE-004-node115-spot-lot-remainder` — `0x38bdbe0..0x38bddee` unsigned spot-lot
  quotient/remainder saturation (distinct from signed fixed-point division).

The unmodified RE-004 catalogue signature above separates those adjacent
quantity/scale/serde/ratio/floating-point windows from the signed fixed-point
division rounding/width/overflow/error-precedence contract selected here. No
RE-003, RE-005, RE-006 or RE-008 deliverable or fixture is repeated, and no
current upstream RE-004 work-item path or open PR duplicates this packet's
signed-quantity division rounding scope.

## Plan

1. **Phase 0 — scope pin and non-duplication census (complete).** Pin target
   identity, component paths, catalogue coverage and the division/rounding/width/
   overflow gap; freeze this digest-pinned packet and 15 planned cases. No
   executable bytes read.
2. **Phase 0 target availability (blocked).** Authenticate
   `artifacts/node/115/hl-node` and `provenance/artifacts.json`. Current
   `upstream/main` carries only a 134-byte Git LFS pointer for the target
   (`sha256 ee8e8dce60b77e09c651ad07f5498816d2c2c8cfe9bd88e920f62594c2489f0e`,
   declared `oid sha256:a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
   size 105896032); target bytes are not hydrated and no substitute artifact is
   used.
3. **Phase 1 — static division rounding/width/overflow boundary pin (not-run).**
   With the authenticated target and static analysis provider, pin one bounded
   signed fixed-point division helper's FDE/call-site boundary, original
   addresses, operand/result widths, sign canonicalization, quotient/remainder
   formulas, tie and negative-remainder behavior, scale-width product overflow,
   divide-by-zero/overflow error variant and precedence; reject candidates
   already covered by the packets above.
4. **Phase 2 — minimal independent no-key model and frozen offline cases
   (not-run).** After Phase 1 and fresh approval for any captured execution,
   record expected results independent of the executable under test for all 15
   frozen case IDs in `cases.json` (exact positive/negative division, positive
   and negative half ties, half-even parity probe, truncation/floor/ceil negative
   remainders, remainder-sign pair, minimum-width magnitude, minimum divided by
   minus one overflow, scaled product overflow, zero divisor, zero dividend with
   negative divisor, and scale/remainder precedence), author a minimal independent
   no-key arithmetic model with explicit non-goals, and add mutation and
   boundary controls. No expected result is claimed now; no production keys are
   permitted.
5. **Phase 3 — offline packet verification and corruption controls (complete).**
   `verify_packet.py` checks manifests, target/work-item identity, not-run/blocked
   boundaries, frozen no-key cases, absence of NUL/ELF bytes and exact census
   reproduction from pinned local docs. Offline unit tests exercise manifest byte
   mutation, census mutation despite a refreshed manifest, case expected-result
   mutation and ELF payload rejection.

## Explicit not-run / authorization boundaries

- Target byte inspection/read: **not-run** for this packet (`target_bytes_read: false`).
- Captured target execution: **not-run**; requires new explicit approval for exact
  question, target hash, arguments, fixtures, isolation and limits.
- Live network: **not-run**; no sockets or remote fetches used.
- Signing/chain action/money: **not-run**; no production keys imported, no signing
  or chain action, no money movement.
- Publishing: **branch push and one evidence-backed PR only**; no GitHub issues,
  PR comments, reviews, self-approvals, merges or deployments.

## Provider / model / client disclosure

- Provider: `divebar`
- Model: `deepseek-flash`
- Client: `pi coding agent`
