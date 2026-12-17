# RE-012 / #3921 · Subaccount response cleanup

Info API Slice C, bx_wcpz3wf6_agent-1. Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6504ffe065 before rebase. Addresses are ELF VAs. Scope covers
this packet, the info-api shard, its evidence pins and generated outputs.

## Slot 19

Which destructors consume the 344-byte row from the
[earlier constructor analysis](../RE-012-i3921-info-api-ownership-subaccount-rows/README.md)?
The dispatcher at 0x2f00c30 calls wrapper 0x2ef6040 at 0x2f013e7.
Its normal and exceptional paths call 0x2f02540 at 0x2f013ef and
0x2f0160c respectively. Following the wrapper through 0x2eb4bb0
reaches 0x2f135d0 for the first and subsequent rows. The four
previously unregistered FDEs below have zero differences outside
the indicated relocations. None is raw equal.

| Start .. exclusive end | Rust ownership model | Bytes | Raw differences | Relocations |
|---|---|---:|---:|---:|
| 0x2f02540..0x2f0259e | Optional vector | 94 | 16 | 4 |
| 0x2eeaa80..0x2eeabc7 | Vector elements | 327 | 20 | 5 |
| 0x2ee82b0..0x2ee8351 | Remaining row during cleanup | 161 | 14 | 4 |
| 0x2ee9c30..0x2ee9dd8 | Embedded spot state | 424 | 53 | 14 |

Negating the capacity and branching on overflow skips the absent
case. The vector loop releases name at +168, then the position
vector at +192, then calls the spot destructor with the row base.
0x2f135d0 passes +192 for clearinghouseState, +304 and +324 for
the two addresses and the base to the flattened spot writer.
0x2f13fb0 uses +0 for assetPositions. Position rows advance 144,
and 0x2f06b30 uses +32 for coin. Unwinding the spot call selects
the pad at +0x116 in the element loop. It skips the current row
and calls 0x2ee82b0 for the remainder. The latter tail-jumps to
the same spot function. The outer pad at +0x3b handles the backing
allocation. records.json retains the checked LSDA call sites.

0x2f0eb30 writes balances from +16 and evmEscrows from +40.
Their rows are 128 and 40 bytes. 0x2f0e8c0 uses +80 and 0x2f0e770
uses +0 for coin. The three optional maps at +64, +96 and +128
are tokenToPortfolioBorrowRatio, tokenToPortfolioSupplyRatio
and tokenToAvailableAfterMaintenance. The destructor distinguishes
0x8000000000000001 (absent), 0x8000000000000000 (tree) and a
deque capacity with 16-byte entries. The first two tree calls
select pads +0x182 and +0x17d. Both cleanup calls bind to the
same optional-map helper 0x2ee7500. Its complete 57 bytes are
checked as a control with no additional credit (foundation window).

The Rust types model ownership and offsets. For example, the
optional ratio at +0 supplies a niche that puts Spot before name
in memory while preserving declaration order for destruction.
A plain two-word prefix instead gave 149 bytes for Single. The
numeric types, opaque words and original source declarations are
unresolved. No serializer or constructor credit here.

## Evidence

Run from the root with pyelftools and Capstone. The verifier reuses
the settlement-drops packet's #115 dispatcher, LSDA decoder, ELF
readers and build arguments. Tests use the host allocator. The
release comparison emits unlinked Rust objects only.

```sh
d=research/work-items/RE-012-i3921-info-api-subaccount-drops-115
CARGO_TARGET_DIR=work/c4/tests cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
python3 "$d/verify.py" --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

See offline.log for commands, versions and controls. Two independent
builds must reproduce the sections in bodies.bin. records.json keeps
symbols, raw bytes, raw difference offsets, FDEs and bindings.
Only four-byte ELF PLT32 direct branches and GOTPCREL references
with addend -4 and zero initial fields qualify. Each destination
is decoded at the original instruction and bound bijectively.
The verifier checks the local definitions, tree drop at 0x2f0d7c0,
sdallocx slot 0x64df4a0, cleanup panic slot 0x64df4c0 and diagnostic,
and _Unwind_Resume PLT import. No placed operands, literal or jump
table references in the compared bodies. Tree implementation,
allocator and complete exception metadata remain outside this claim.

Changing each instruction stream's first byte or redirecting any
single operand must fail. A wider balance, position and clearing
layout must change all four bodies. The verifier also rejects the
424-byte twin at 0x2f03f70. It has equal non-relocation bytes but
both cleanup calls target 0x2f02700. No captured execution or gate
change. Next check slot 20 and its distinct per-DEX row layout.
