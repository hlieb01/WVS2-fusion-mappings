#!/usr/bin/env python3
"""Static triage and optional bounded symbolic exploration with angr.

The output contains only mapping metadata and disassembly excerpts, never the
analyzed binary. Function names are hypotheses until manually verified.
"""
import argparse
import csv
from datetime import date
import hashlib
import json
from pathlib import Path

import angr

DEFAULT_KEYWORDS = (b"Peashooter", b"Sun")
OUTPUT_FORMATS = ("jsonl", "json", "csv")


def parse_address(value):
    return int(value, 0)


def xref_code(project, cfg, instruction_addr, mapped_base, context=2):
    """Return a small disassembly window around the instruction producing an XREF."""
    try:
        node = cfg.model.get_any_node(instruction_addr, anyaddr=True)
        if node is None or node.size <= 0:
            return []
        block = project.factory.block(node.addr, size=node.size)
        instructions = block.capstone.insns
        match = next((i for i, ins in enumerate(instructions)
                      if ins.address == instruction_addr), None)
        if match is None:
            return []
        lo = max(0, match - context)
        hi = min(len(instructions), match + context + 1)
        return [{
            "elf_vaddr": hex(int(ins.address) - mapped_base),
            "assembly": "{} {}".format(ins.mnemonic, ins.op_str).strip(),
            "is_xref_instruction": ins.address == instruction_addr,
        } for ins in instructions[lo:hi]]
    except Exception as exc:
        return [{"error": "disassembly unavailable: {}".format(type(exc).__name__)}]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", help="path to a user-supplied ELF file")
    parser.add_argument("--base-addr", type=parse_address, default=None, help="optional load base")
    parser.add_argument("--entry", type=parse_address, help="ELF virtual address for symbolic exploration")
    parser.add_argument("--steps", type=int, default=200, help="maximum symbolic exploration steps")
    parser.add_argument("--keyword", action="append", help="string keyword to find; may be repeated")
    parser.add_argument("--game-version", default="unknown", help="game build label used in output filename")
    parser.add_argument("--arch-tag", default=None, help="filename architecture label, e.g. armeabi-v7a")
    parser.add_argument("--mapping-version", default="v2", help="mapping dataset version")
    parser.add_argument("--date", default=date.today().isoformat(), help="mapping date YYYY-MM-DD")
    parser.add_argument("--format", choices=("all", *OUTPUT_FORMATS), default="all",
                        help="export all three formats by default")
    parser.add_argument("--output", type=Path,
                        help="output filename stem; defaults to mapping-<date>-<game>-<arch>-<version>-angr-xrefs")
    parser.add_argument("--fast", action="store_true", help="scan executable sections only; skip indirect-jump resolution")
    args = parser.parse_args()

    binary = Path(args.binary)
    if not binary.is_file():
        parser.error("binary path does not exist")
    data = binary.read_bytes()
    keywords = [x.encode("utf-8") for x in args.keyword] if args.keyword else list(DEFAULT_KEYWORDS)
    project = angr.Project(str(binary), auto_load_libs=False,
                           main_opts={"base_addr": args.base_addr} if args.base_addr is not None else {})
    obj = project.loader.main_object
    mapped_base = int(obj.mapped_base)
    arch_tag = args.arch_tag or project.arch.name.lower()

    anchors = []
    for keyword in keywords:
        for raw_address in obj.memory.find(keyword):
            anchors.append({
                "keyword": keyword.decode("utf-8", "replace"),
                "elf_vaddr": hex(int(raw_address)),
                "mapped_address": hex(int(raw_address) + mapped_base),
            })
    print("Found {} raw string anchors; starting CFG".format(len(anchors)), flush=True)

    cfg_options = {"normalize": False, "data_references": True,
                   "cross_references": True, "start_at_entry": True}
    if args.fast:
        regions = [(int(s.min_addr), int(s.max_addr)) for s in obj.sections
                   if getattr(s, "is_executable", False)]
        cfg_options.update({"regions": regions, "resolve_indirect_jumps": False,
                            "function_prologues": False, "eh_frame": False,
                            "exceptions": False, "force_complete_scan": False})
    # angr 10.x may raise KeyError while deleting overlapping mixed ARM/Thumb
    # blocks in CFGFast's final cleanup. Preserve the CFG for XREF triage instead.
    if args.fast and project.arch.name.upper().startswith("ARM"):
        from angr.analyses.cfg.cfg_fast import CFGFast
        original_cleanup = CFGFast._remove_redundant_overlapping_blocks
        CFGFast._remove_redundant_overlapping_blocks = lambda self, *a, **kw: None
        try:
            cfg = project.analyses.CFGFast(**cfg_options)
        finally:
            CFGFast._remove_redundant_overlapping_blocks = original_cleanup
    else:
        cfg = project.analyses.CFGFast(**cfg_options)
    print("Recovered {} functions".format(len(cfg.kb.functions)), flush=True)

    records = []
    functions = {}
    for anchor in anchors:
        destination = int(anchor["mapped_address"], 16)
        for xref in cfg.kb.xrefs.get_xrefs_by_dst(destination):
            function = cfg.kb.functions.floor_func(xref.ins_addr)
            function_vaddr = int(function.addr) - mapped_base if function is not None else None
            record = {
                "record_type": "xref",
                "keyword": anchor["keyword"],
                "string_elf_vaddr": anchor["elf_vaddr"],
                "xref_instruction_elf_vaddr": hex(int(xref.ins_addr) - mapped_base),
                "xref_type": str(getattr(xref, "type", "data")),
                "function_elf_vaddr": hex(function_vaddr) if function_vaddr is not None else None,
                "function_name": function.name if function is not None else None,
                "xref_code": xref_code(project, cfg, int(xref.ins_addr), mapped_base),
            }
            records.append(record)
            if function is not None:
                functions[function_vaddr] = function.name
            print("XREF {} -> {} {}".format(anchor["elf_vaddr"],
                  record["xref_instruction_elf_vaddr"], record["function_name"] or ""), flush=True)

    metadata = {
        "record_type": "metadata",
        "target": {"file": binary.name, "size_bytes": len(data),
                   "sha256": hashlib.sha256(data).hexdigest(),
                   "architecture": str(project.arch), "arch_tag": arch_tag,
                   "mapped_base": hex(mapped_base)},
        "analysis": {"tool": "angr", "method": "angr-xrefs", "cfg_fast": True,
                     "fast_mode": args.fast, "data_references": True,
                     "cross_references": True, "xref_code_included": True,
                     "xref_code_field": "xref_code"},
        "game_version": args.game_version,
        "mapping_version": args.mapping_version,
        "date": args.date,
        "string_anchor_count": len(anchors),
        "xref_count": len(records),
        "function_candidate_count": len(functions),
        "xref_code_window_count": sum(bool(record["xref_code"]) for record in records),
    }

    output_stem = args.output or Path("mapping-{}-{}-{}-{}-angr-xrefs".format(
        args.date, args.game_version, arch_tag, args.mapping_version))
    if output_stem.suffix.lower() in (".jsonl", ".json", ".csv"):
        output_stem = output_stem.with_suffix("")
    output_stem.parent.mkdir(parents=True, exist_ok=True)
    formats = OUTPUT_FORMATS if args.format == "all" else (args.format,)

    for output_format in formats:
        path = output_stem.parent / (output_stem.name + "." + output_format)
        file_metadata = {**metadata, "file_name": path.name, "format": output_format}
        if output_format == "jsonl":
            rows = [file_metadata]
            rows.extend({"record_type": "string_anchor", **anchor} for anchor in anchors)
            rows.extend(records)
            path.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
        elif output_format == "json":
            result = {**file_metadata, "string_anchors": anchors, "xrefs": records,
                      "function_candidates": [{"elf_vaddr": hex(address), "name": name}
                                              for address, name in sorted(functions.items())]}
            path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        else:
            fields = ("record_type", "file_name", "game_version", "mapping_version", "date",
                      "xref_code_window_count",
                      "keyword", "string_elf_vaddr", "xref_instruction_elf_vaddr", "xref_type",
                      "function_elf_vaddr", "function_name", "xref_code")
            with path.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
                writer.writeheader()
                writer.writerow(file_metadata)
                for anchor in anchors:
                    writer.writerow({"record_type": "string_anchor", "game_version": args.game_version,
                                     "mapping_version": args.mapping_version, "date": args.date,
                                     "keyword": anchor["keyword"], "string_elf_vaddr": anchor["elf_vaddr"]})
                for record in records:
                    writer.writerow({**record, "game_version": args.game_version,
                                     "mapping_version": args.mapping_version, "date": args.date,
                                     "xref_code": json.dumps(record["xref_code"], ensure_ascii=False)})
        print("Wrote {}".format(path), flush=True)

    if args.entry is not None:
        entry = args.entry + mapped_base
        state = project.factory.blank_state(addr=entry)
        simgr = project.factory.simulation_manager(state)
        simgr.explore(n=args.steps)
        print("symbolic exploration from {:#x}: active={}, deadended={}, errored={}".format(
            args.entry, len(simgr.active), len(simgr.deadended), len(simgr.errored)), flush=True)
        print("Provide a routine-specific input/state and success predicate to interpret behavior.", flush=True)


if __name__ == "__main__":
    main()
