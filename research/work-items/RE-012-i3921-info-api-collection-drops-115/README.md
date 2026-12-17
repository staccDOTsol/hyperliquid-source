# RE-012 / #3921 · Response collection cleanup

Info API Slice C, bx_wcpz3wf6_agent-1. Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1066c4915b before rebase. All addresses are ELF VAs. Changes
are confined to this packet, fp-info-api registration and catalogue outputs.

## Account health

Response slot 39 calls 0x2ef5180 at 0x2f013cb. Both the normal
call at 0x2f013d3 and cleanup at 0x2f0161c reach 0x2f02b40.
This 40-byte FDE ends at 0x2f02b68. Negation of the word at +16
distinguishes the high-bit-only sentinel from a capacity. Overflow
tail-calls the registered BTreeMap destructor 0x2f0e190 with +24.
A zero capacity returns. Otherwise +24 is the data pointer and
the free size is capacity times 56.

The wrapper calls 0x2f0fd90. It passes +16 for tokenToState, +48
for health and +0 for healthFactor. The tokenToState entry at
0x2ebf8b0 repeats the sentinel check, computes two spans from
capacity, head and length and scales offsets by 56. Its writer
0x2eae410 walks contiguous rows or tree nodes with the count at
+0x272, also seen in 0x2f0e190. It passes the key to 0x2ee1ee0
and the value to 0x2f0f940. The two optional fields borrow and
supply use +0 and +24. The present payload at +8 contains basis
and value. These observations motivate the VecDeque/BTreeMap
enum and two optional balances. Numeric types model storage only.

The unregistered destructor produced six raw differences and zero
outside PLT32 at +17 and GOTPCREL at +35. The wider balance variant
changes the 56-byte stride to 88 at +30. A 72-byte trial instead
produced a 44-byte body with a shift and LEA.

## Spot deployment rows

Slot 23 calls 0x2ef89b0 at 0x2f0144c. Its normal and unwind paths
call 0x2f02e80 at 0x2f01454 and 0x2f015fc. The earlier
RE-002-node115-tokio-vec-container-probes packet registered this
outer loop using a stand-in element. Here the Rust reply uses a
vector at +56 with 216-byte elements. Each iteration calls 0x2ee8750,
also reached while unwinding. Only this inner FDE is new.

0x2ef89b0 calls 0x2f05e40, whose states entry 0x2ec1280 passes
the first and subsequent rows to 0x2f05f60 with stride 216. Call
order and address calculations in the serializer identify the
following seven releases in 0x2ee8750..0x2ee8812.

| Offset | Serializer field | Allocation bytes per capacity unit |
| ---: | --- | ---: |
| 16 | spec.name | 1 |
| 168 | fullName (optional) | 1 |
| 48 | spots | 8 |
| 72 | totalGenesisBalanceWei | 1 |
| 96 | userGenesisBalances | 32 |
| 120 | existingTokenGenesisBalances | 16 |
| 144 | blacklistUsers | 20 |

The name layout follows the spec entry tail at 0x2ebcdfa to
0x2f05b70. The row frees fullName before spots despite its higher
offset. The Rust declaration preserves this order and lets rustc
choose storage positions. The 194-byte function has 28 raw differences
in seven GOTPCREL fields, zero elsewhere. Doubling the existing
balance stride changes +147. Widening blacklist rows to 28 bytes
gave 197 bytes. Element internals and the auction prefix are layout
models. The outer loop receives no additional credit.

## Evidence

Run from the root with pyelftools and Capstone. The verifier reuses
the sibling settlement-drops packet's #115 dispatcher and LSDA decoder,
ELF helpers and compiler arguments. Two builds must reproduce complete
unlinked rustc sections. records.json retains the raw bytes, difference
offsets, FDEs, function edges and bindings. Every four-byte operand
has addend -4 and an initial value of zero. The verifier enforces a
one-to-one mapping and checks sdallocx slot 0x64df4a0 against its
RELATIVE addend 0x635de30. No placement, literal or jump table in
the compared destructors. Flipping the first instruction or redirecting
each operand independently must fail.

```sh
d=research/work-items/RE-012-i3921-info-api-collection-drops-115
CARGO_TARGET_DIR=work/slicec/tests cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
python3 "$d/verify.py" --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

See offline.log for versions and output. Tests use the host allocator.
No captured execution. No new credit for serializer, allocator, tree
internals or exception data. Whole-component coverage remains unknown
and identity stays false. Next examine the per-DEX cleanup in slot 2.
