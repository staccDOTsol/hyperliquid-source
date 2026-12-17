# RE-012 / #3921 · Outcome metadata and its rows

Info API Slice C, bx_wcpz3wf6_agent-1. Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5138039666`. The two complete FDEs were absent from the registry.
This packet adds the Rust comparison and two fp-info-api.json entries.
All addresses are ELF VAs. No component gate changes.

## Observations

| Inferred type | FDE (end exclusive) | Bytes | Raw differences | ELF fields | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| OutcomeMeta | 0x2f16a00..0x2f16b7a | 378 | 48 | 12 | 0 |
| Outcome | 0x2f16b80..0x2f16d82 | 514 | 72 | 18 | 0 |

The registered JSON response constructor at 0x2efecb0 calls the outer
serializer at 0x2efed05. The first three keys use vectors at offsets
0, 24 and 48. Their entry functions call the following row serializers
for the first and subsequent elements. The strides come from the loop
increments in the entry functions.

| Key | Entry | Row | Stride |
| --- | --- | --- | ---: |
| outcomes | 0x2ec5b60 | 0x2f16b80 | 160 |
| questions | 0x2ec3740 | 0x2f164a0 | 112 |
| deployers | 0x2ec9150 | 0x2f16170 | 80 |

The outcome row writes outcome, name, description, sideSpecs, quoteToken,
then optional venue and deployerFeeScale. The side entry tail-calls
0x2f01c60, which calls the registered name row at 0x2f16640 twice.
A capacity sentinel at +120 omits venue. The metadata feeScale at +72
and row deployerFeeScale at +152 share an unusual omission test and the
same entry function (0x2ebfd30, tail to 0x2edf980). The latter reads
a double and emits a quoted string. For negative sign bits the test
complements the word, otherwise it sets bit 63. Equality to 1 << 63
omits only positive zero. Negative zero survives the test. The numeric
zero Rust variant changes both extents.

## Reproduce from repository root

```sh
d=research/work-items/RE-012-i3921-info-api-outcome-meta-115
CARGO_TARGET_DIR="$PWD/work/3921/check" cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
python3 "$d/verify.py" --rebuild
python3 tools/byte_window_overlaps.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

See offline.log for the environment and output. Cargo.lock pins the
offline Serde dependency graph. Release uses ThinLTO, opt-level 3 and
16 codegen units. The harness keeps dynamic entry keys and vector
growth for multiple element types visible to rustc. Only compiler
output from unlinked Rust objects enters bodies.bin. records.json
preserves the full object bytes, symbols, ordered bindings and raw
difference offsets. For every zero-filled four-byte field with addend
-4 the verifier checks PC32 literal contents, PLT32 direct destinations
or GOTPCREL syntax-error slot 0x64e0b08 (RELATIVE to 0x5c54800). It
enforces one bijection across both functions. Neither uses a jump table.
No operands are placed. A changed instruction, redirected call and
same-length changed key must each fail for both bodies.

## Limits

These are static, relocation-qualified matches. No captured execution.
Type names are inferred. Rust decimal formatting, nested deployer values
(including the address and sub-deployer layout fixture), question storage
and helper implementations have no equivalence claim here. The other
514-byte body at 0x2f16d90 has no established ownership link in this
packet. The component denominator, unwind equivalence, data and integrated
behavior remain open. Next, resolve the namedOutcomes call through
0x2f19950 in the 408-byte question row. The direct Rust form here
produced 427 bytes and earns no credit for that row.
