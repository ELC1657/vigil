# Vigil

An offline Windows attack-log hunter: load `.evtx` files, run detection rules,
map hits to MITRE ATT&CK, group them into incidents and explore them in a
terminal UI.

> Work in progress. Phase 1 (EVTX parsing and `vigil scan`) is done. The full README
> comes in Phase 6.

```bash
uv venv .venv && uv pip install -e ".[dev]"
python scripts/get_samples.py          # public attack samples into samples/ (gitignored)
vigil scan samples/EVTX-ATTACK-SAMPLES
```
