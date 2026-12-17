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

## Per-DEX state

In slot 2 the call at 0x2f01047 reaches 0x2ef58e0. Both 0x2f0104f
and 0x2f0176b call 0x2f02990. The wrapper calls 0x2f134b0, which
writes userState at +0 and perpDexStates at +80. The latter entry
0x2ec0ff0 advances 56 bytes per row and calls 0x2f13010. Its first
field totalVaultEquity uses +24. The perpsAtOpenInterestCap entry
uses +32 and tail-calls 0x2eb07a0, which walks tree nodes with
a count at +0x112 and emits strings. The leadingVaults entry uses
+0, advances by 48 and calls 0x2ed8b10 for address at +24 and
name at +0. The order of drops gives evidence for declaring the
tree before the vector, even though rustc stores the vector first.

| New FDE | Bytes | Raw differences | Relocation fields | Other differences |
| --- | ---: | ---: | ---: | ---: |
| 0x2f02990..0x2f02a3d | 173 | 24 | 6 | 0 |
| 0x2ee8150..0x2ee82a9 | 345 | 26 | 7 | 0 |

The first loop calls the second function for each row and again on
the cleanup path. Both relocations bind to the exact Rust definition
compared here. Increasing the user prefix by eight moves the four
vector accesses at +17, +21, +58 and +138. A 28-byte address changes
the row destructor to 341 bytes. The 80-byte prefix models only the
offset of the owned collection.

The row calls the registered tree iterator helper at 0x2f0ac40.
It frees individual strings and then the names and backing store
for the vault vector. The two iterator calls have cleanup pads at
+0x144 and +0x146 converging on the registered vault vector drop at
0x2ee7b40. The verifier checks these LSDA entries and the outer
normal and cleanup row calls for slots 2 and 23. It checks the
_Unwind_Resume PLT jump and dynamic import and the cleanup panic GOT
slot against 0x1680cab and its 36-byte diagnostic. This establishes
specific cleanup edges. The complete unwind tables remain unverified.

Across all 34 paired direct drops, 28 FDEs (4,516 bytes) now have
registry entries including older dependency comparisons. The other
six (2,457 bytes) start at 0x2f02540, 0x2f025a0, 0x2f02b70,
0x2f03390, 0x2f03ca0 and 0x2f03f70. The optional --coverage report repeats this count on the current checkout.
This snapshot counts only
matching start and end pairs from the root registry and listed
shards. The inner rows above are outside that direct-call count.
This mixed set is not a first-party denominator.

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
python3 "$d/verify.py" --rebuild --coverage
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

See offline.log for versions and output. Tests use the host allocator.
No captured execution. No new credit for serializer, allocator, tree
internals or exception data. Whole-component coverage remains unknown
and identity stays false. Next examine the two subaccount response loops at 0x2f02540 and 0x2f025a0.
