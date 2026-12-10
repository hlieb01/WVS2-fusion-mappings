# WVS2 Fusion mappings

Open-source reverse-engineering notes and analysis helpers for documenting ARM64 program structure. This repository contains tools and mapping metadata only. Do not commit proprietary binaries, original EA assets, or copyrighted game content. Obtain any binary analyzed with these tools lawfully and keep it outside version control.

## Tools

- `ghidra_auto_map.py` — Ghidra Jython script that searches selected strings and reports references to containing functions. Run it from Ghidra's Script Manager with the target program open.
- `angr_auto_find.py` — angr helper that loads a user-supplied binary and starts a CFG-based analysis, then reports functions with selected keyword strings. Concrete symbolic execution needs a user-supplied entry/target address and input model.
- `mappings_arm64.json` — initially empty mapping document.

Use `python -m pip install angr` in a dedicated environment for the angr helper. Ghidra scripts use Ghidra's bundled Jython and API.

## Formats

Mappings must contain addresses, names, confidence, and provenance where known. Asset pipeline guidance: store audio as `.opus` and images as `.webp`; this repository should contain no extracted assets.
