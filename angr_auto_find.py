#!/usr/bin/env python3
"""Angr triage scaffold for a lawfully obtained ARM64 binary.

This performs CFG recovery and keyword cross-reference triage. To symbolically
execute a suspected routine, pass its address and provide a realistic state/input
model; generic whole-program symbolic execution is not practical.
"""
import argparse
import angr

KEYWORDS = (b"Peashooter", b"Sun")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", help="path to a user-supplied binary (not included)")
    parser.add_argument("--base-addr", type=lambda x: int(x, 0), default=None, help="load base address")
    parser.add_argument("--entry", type=lambda x: int(x, 0), help="optional routine address for symbolic exploration")
    parser.add_argument("--steps", type=int, default=200, help="maximum simulation steps")
    args = parser.parse_args()

    project = angr.Project(args.binary, auto_load_libs=False, main_opts={"base_addr": args.base_addr} if args.base_addr is not None else {})
    cfg = project.analyses.CFGFast(normalize=True, data_references=True)
    strings = []
    for keyword in KEYWORDS:
        for address in project.loader.main_object.memory.find(keyword):
            strings.append((address, keyword))
    print("Recovered {} functions".format(len(cfg.kb.functions)))
    for address, string in strings:
        print("keyword at {:#x}: {!r}".format(address, string))
        for xref in cfg.kb.xrefs.get_xrefs_by_dst(address):
            function = cfg.kb.functions.floor_func(xref.ins_addr)
            if function is not None:
                print("  xref from {:#x} in {} at {:#x}".format(xref.ins_addr, function.name, function.addr))

    if args.entry is not None:
        state = project.factory.blank_state(addr=args.entry)
        simgr = project.factory.simulation_manager(state)
        simgr.explore(n= args.steps)
        print("symbolic exploration from {:#x}: active={}, deadended={}, errored={}".format(
            args.entry, len(simgr.active), len(simgr.deadended), len(simgr.errored)))
        print("Supply a routine-specific state, memory constraints, and success/failure predicates for meaningful results.")

if __name__ == "__main__":
    main()
