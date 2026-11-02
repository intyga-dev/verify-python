"""Refusal texts name caller-facing API in each language's own spelling.

Vectors are written with the TypeScript names; packages/mcp-schemas/vectors/api-name-hints.json lists
those tokens and this port's spellings. Before comparing, rewrite the expected text: every token,
longest first, becomes a placeholder, then every placeholder becomes the Python spelling (one pass,
so a value is never rescanned).
"""

import json
from pathlib import Path

HINTS = json.loads(
    (Path(__file__).parents[1] / "vectors" / "api-name-hints.json").read_text(encoding="utf-8")
)
PYTHON = HINTS["python"]
assert sorted(PYTHON) == sorted(HINTS["tokens"]), "api-name-hints python map must name every token exactly"
_ORDER = sorted(HINTS["tokens"], key=len, reverse=True)


def localized(text: str) -> str:
    out = text
    for i, token in enumerate(_ORDER):
        out = out.replace(token, f"\0{i}\0")
    for i, token in enumerate(_ORDER):
        out = out.replace(f"\0{i}\0", PYTHON[token])
    return out
