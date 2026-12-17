# RE-012 / #3921 · Response cleanup on return and unwind

Info API Slice C, bx_wcpz3wf6_agent-1. Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 02df1807d9. ELF virtual addresses. This packet and two new
fp-info-api rows follow the outcome response serializers into cleanup.

## Static observations

The 55 signed offsets at 0x642598 select blocks in the 3,209-byte
dispatcher at 0x2f00c30. The response index is distinct from the
request tag. From each block, Capstone finds a direct wrapper call
before the first branch or return. There are 53 distinct wrappers.
For 34 slots another direct call follows in that block. Each of the
34 wrapper calls has a cleanup entry in the dispatcher's LSDA
at 0x290d68. Following the landing pad, including the direct jump
for slot 46, yields the very same callee as the normal cleanup.
records.json retains the sites for all 55 slots.

This bounds one subset of the cleanup work to **34 distinct FDEs,
6,973 bytes**. It includes shared library functions. The other 21
slots can have inline, conditional or indirect cleanup. Neither count
is a first-party component denominator. Only the two previously
unregistered FDEs below receive comparison credit.

| Slot | Wrapper call → wrapper → inner | Normal / unwind calls | Drop interval | Bytes | Raw differences |
| --- | --- | --- | --- | ---: | ---: |
| 48 | 0x2f00eaf → 0x2ef4da0 → 0x2f16720 | 0x2f00eb7 / 0x2f017ce | 0x2f02240..0x2f02343 | 259 | 36 |
| 49 | 0x2f00f34 → 0x2ef7df0 → 0x2f16880 | 0x2f00f3c / 0x2f017ab | 0x2f02350..0x2f02391 | 65 | 10 |

The settlement drop skips everything on a 64-bit 3. It releases
buffers at +64, +88, +112, +136, +160, optional +184 and +224.
The low 32 bits equal to 2 suppress releases at +16 and +40.
The question drop checks the string capacity sentinel, releases
two buffers and passes +64 to 0x2f0cfc0. The question serializer
uses that offset for namedOutcomes at 0x2f16962..0x2f1697f.

## Reconstruction and limits

The nested Option layout explains 3 as absent settlement and 2 as
absent linked question. The 64-bit tag model reproduces the outer
check. The inner serializer in the question-status packet reads only
the low 32 bits. The tree-backed set model is consistent with the
BTreeMap destructor already registered at 0x2f0cfc0 and the integer
sequence at 0x2ec5f70. The source type and exact generic parameters
remain inferred. This 88-byte question differs from the 112-byte
metadata vector row. The original source declarations are unknown.

Rustc emits unlinked objects. Eleven GOTPCREL references to sdallocx
all resolve to slot 0x64df4a0, whose unique RELATIVE addend is
0x635de30. The one PLT32 tail jump names the tree destructor.
All fields are four bytes with addend -4. The verifier checks both
directions of the symbol mapping. Neither drop references literals
or jump tables. There are zero differences outside these fields.
No operands are placed. The allocator declarations are for static
object generation only. Tests use the host allocator. No claim for
allocator, tree internals, dispatcher byte identity or exception data
equivalence. No gate change or captured execution.

## Evidence

Run from the root with pyelftools and Capstone. See offline.log for
versions and output. records.json retains objects, raw differences,
relocations, bindings and caller edges. Two clean builds agree.
A u32 tag changes the settlement drop to 260 bytes and a Vec changes
the question drop to 78. Corrupting the first instruction or any of
the twelve operands must fail. Next inspect slot 5 at 0x2f02c50,
which releases two vectors with different strides.

```sh
d=research/work-items/RE-012-i3921-info-api-settlement-drops-115
CARGO_TARGET_DIR=work/c3921/tests cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
python3 "$d/verify.py" --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
