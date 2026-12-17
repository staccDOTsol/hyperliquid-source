"""Static #3921 Slice C response ownership comparisons."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
# Replay the original response table and LSDA analysis on the authenticated input.
helpers = runpy.run_path(str(HERE.parent / "RE-012-i3921-info-api-settlement-drops-115/verify.py"))
read, resolve, require = (helpers[k] for k in ("read", "resolve", "require"))
NODE, SHA, BUILD = (helpers[k] for k in ("NODE", "SHA", "BUILD"))
FREE = 0x64DF4A0
TREE = 0x2F0E190
# (Response slot, direct cleanup, compared function, relocation destinations)
DROPS = {
    "Health": (39, 0x2F02B40, 0x2F02B40, [TREE, FREE]),
    "DeployState": (23, 0x2F02E80, 0x2EE8750, [FREE] * 7),
}
# FDE start, instruction offset, direct callee
EDGES = [
    (0x2EF89B0, 0x51, 0x2F05E40),
    (0x2F05E40, 0x4C, 0x2EC1280),
    (0x2EC1280, 0xDC, 0x2F05F60),
    (0x2EC1280, 0x126, 0x2F05F60),
    (0x2F05F60, 0x7D, 0x2EBCD40),
    (0x2F05F60, 0xAE, 0x2EBB1B0),
    (0x2F05F60, 0xF6, 0x2F07120),
    (0x2F05F60, 0x182, 0x2EBC990),
    (0x2F05F60, 0x199, 0x2F07160),
    (0x2F05F60, 0x1AC, 0x2F07220),
    (0x2F05F60, 0x1C5, 0x2F071A0),
    (0x2F02E80, 0x30, 0x2EE8750),
    (0x2F02E80, 0x90, 0x2EE8750),
    (0x2EF5180, 0x51, 0x2F0FD90),
    (0x2F0FD90, 0x4C, 0x2EBF8B0),
    (0x2EBF8B0, 0x164, 0x2EAE410),
    (0x2EAE410, 0x576, 0x2F0F940),
    (0x2F0F940, 0x4B, 0x2EBEF70),
    (0x2F0F940, 0x74, 0x2EBEF70),
    (0x2EBEF70, 0xB5, 0x2F0FC70),
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(control=False):
    found = {}
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        path = Path(tmp)
        src = (HERE / "src/main.rs").read_text()
        if control:
            src = src.replace("pub value: f64,", "pub value: [f64; 3],")
            src = src.replace("existing: Vec<[u64; 2]>", "existing: Vec<[u64; 4]>")
        (path / "src").mkdir()
        (path / "src/main.rs").write_text(src)
        subprocess.run(BUILD, cwd=path, check=True)
        for obj in (path / "objects").glob("*.o"):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                for name in DROPS:
                    if not sym["st_size"] or f"drop_in_place$LT$probe..{name}$GT$" not in sym.name:
                        continue
                    section = elf.get_section(sym["st_shndx"])
                    require(name not in found and section.name == ".text." + sym.name
                            and sym["st_value"] == 0 and sym["st_size"] == section.data_size,
                            "ambiguous or partial drop")
                    rela = elf.get_section_by_name(".rela" + section.name)
                    require(rela["sh_info"] == sym["st_shndx"], "wrong section")
                    entries = [dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                    addend=r["r_addend"], symbol=table.get_symbol(r["r_info_sym"]).name)
                               for r in rela.iter_relocations()]
                    found[name] = dict(symbol=sym.name, body=section.data().hex(), entries=entries)
    require(found.keys() == DROPS.keys(), "missing drop")
    return found


def compare(name, obj, raw, bindings):
    _, _, start, expected = DROPS[name]
    body = bytes.fromhex(obj["body"])
    require(len(body) == len(raw), "extent")
    mask, relocs = set(), []
    for i, (row, target) in enumerate(zip(obj["entries"], expected, strict=True)):
        off, symbol = row["offset"], row["symbol"]
        field = set(range(off, off+4))
        require(row["addend"] == -4 and row["width"] == 4 and off >= 2
                and not mask & field and body[off:off+4] == bytes(4), "operand")
        mask.update(field)
        if target == FREE:
            op = b"\xff\x25" if i == len(expected) - 1 else b"\xff\x15"
            require(row["kind"] == 9 and symbol == "sdallocx" and body[off-2:off] == op,
                    "deallocator")
        else:
            require(target == TREE and row["kind"] == 4 and "btree..map..BTreeMap" in symbol
                    and "Drop$GT$4drop17h" in symbol and body[off-1] == 0xE9, "tree drop")
        require(resolve(raw, off, start) == target, "redirected call")
        require(bindings.setdefault(symbol, target) == target
                and len(set(bindings.values())) == len(bindings), "non-bijective binding")
        relocs.append({k: row[k] for k in ("offset", "width", "kind", "addend")})
    diffs = [i for i, (a, b) in enumerate(zip(body, raw)) if a != b]
    require(set(diffs) <= mask, "instruction change")
    return dict(name=name, start=start, end=start+len(body), target_sha256=sha(raw),
                source_body_sha256=sha(body), raw_diff_offsets=diffs, non_reloc_diffs=0,
                relocations=relocs)


def verify(objects):
    data = (ROOT / NODE).read_bytes()
    require(sha(data) == SHA, "artifact digest")
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]: f for f in helpers["eh_frame_records"](data)[1]}
    dyn = elf.get_section_by_name(".rela.dyn").data()
    require([(r, a) for p, r, a in struct.iter_unpack("<QQq", dyn) if p == FREE]
            == [(8, 0x635DE30)] and TREE in fdes, "helper binding")
    arms = helpers["dispatch"](elf, fdes)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for base, offset, target in EDGES:
        code = read(elf, ".text", base, fdes[base]["end"] - base)
        ins = {a: (op, arg) for a, _, op, arg in md.disasm_lite(code, base)}
        require(ins[base+offset] == ("call", hex(target)) and target in fdes, "response edge")
    records, bindings, bodies = [], {}, b""
    for name, (index, direct, start, _) in DROPS.items():
        arm = arms[index]
        require(arm["drop"] == direct and arm["wrapper"] == {39: 0x2EF5180, 23: 0x2EF89B0}[index], "arm")
        obj = objects[name]
        raw = read(elf, ".text", start, fdes[start]["end"] - start)
        row = compare(name, obj, raw, bindings)
        row.update(source_offset=len(bodies), fde=fdes[start]["fde"], arm=arm)
        records.append(row)
        bodies += bytes.fromhex(obj["body"])
        for pos in [0] + [e["offset"] for e in obj["entries"]]:
            bad = bytearray(raw)
            bad[pos] ^= 1
            try:
                compare(name, obj, bad, {})
            except ValueError as exc:
                require(str(exc) == ("redirected call" if pos else "instruction change"),
                        "unexpected rejection")
            else:
                raise ValueError("missed corruption")
        print(name, hex(start), len(raw), "bytes,", len(row["raw_diff_offsets"]),
              "raw differences,", len(row["relocations"]), "relocations, 0 other differences",
              "instruction and all operand corruptions rejected")
    return dict(work_item=HERE.name, component="info-api", target=NODE, sha256=SHA,
                build=BUILD, objects=objects, bindings=bindings, edges=list(map(list, EDGES)),
                records=records), bodies


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    saved = json.loads((HERE / "records.json").read_text())
    print(HERE.name, NODE, SHA)
    if args.rebuild:
        print(" ".join(BUILD))
        require(build() == saved["objects"] == build(), "object drift")
        variant = build(control=True)
        for name in DROPS:
            a = bytes.fromhex(saved["objects"][name]["body"])
            b = bytes.fromhex(variant[name]["body"])
            diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
            require(len(a) == len(b) and diffs == {"Health": [30], "DeployState": [147]}[name], "variant drift")
            print(name, "two builds agree, changed layout rejected at offsets", diffs)
    records, bodies = verify(saved["objects"])
    require(saved == records and bodies == (HERE / "bodies.bin").read_bytes(), "packet drift")


if __name__ == "__main__":
    main()
