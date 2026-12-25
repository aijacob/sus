#!/usr/bin/env python3
"""Rebuild skills/sus/assets/wordguards.json.

sus flags link names that sit one letter from a brand ("paypai"), that hide a
brand inside a longer word, or that imitate one with letter pairs ("arnazon").
Plenty of ordinary words do the same by accident: "delivery" is one letter from
Delhivery, "revolution" contains Revolut, "finance" is one letter from Binance.
This script finds every such word in an English word list so that sus stays
quiet about them.

Run it after you add or change brands:

    python3 tools/build_wordguards.py /path/to/words.txt

Any word list with one word per line works, for example /usr/share/dict/words.
The bundled file was built from the web2 and gcide lists.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "skills" / "sus" / "scripts"))
import sus  # noqa: E402

# Keys that are also everyday words. They only count as a whole word in an
# address, and only when the message also claims that brand or the address
# carries words such as "login" or "verify".
COMMON_WORD_KEYS = ["outlook"]

# Words too new or too informal for the word lists.
EXTRA_WORDS = """
paypay shopify crypto blog online fintech ebook email webmail login signin app apps wifi podcast
bitcoin blockchain startup hashtag selfie emoji cloud mobile delivery finance interactive
revolution applied tunes trust discard twister minted career carousel shoppe goggle
""".split()

ALPHABET = "abcdefghijklmnopqrstuvwxyz"


def within_one(key):
    out = set()
    for i in range(len(key) + 1):
        for c in ALPHABET:
            out.add(key[:i] + c + key[i:])
        if i < len(key):
            out.add(key[:i] + key[i + 1:])
            for c in ALPHABET:
                out.add(key[:i] + c + key[i + 1:])
        if i < len(key) - 1:
            out.add(key[:i] + key[i + 1] + key[i] + key[i + 2:])
    out.discard(key)
    return out


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    words = {w.strip().lower() for w in Path(sys.argv[1]).read_text(encoding="utf-8", errors="ignore").split()}
    words |= set(EXTRA_WORDS)
    words = {w for w in words if w.isalpha() and w.isascii() and len(w) >= 3}
    keys = sus.key_index()
    near, sub, variant = set(), set(), set()
    loose = [k for k, b in keys.items() if not b.get("strict") and len(k) >= 6 and k not in COMMON_WORD_KEYS]
    for key in keys:
        cands = within_one(key) if key in loose else set()
        for i, ch in enumerate(key):          # one i/l swap, checked for every key
            if ch in "il":
                cands.add(key[:i] + ("l" if ch == "i" else "i") + key[i + 1:])
        near |= (cands & words) - set(keys)
    for key in loose:
        sub |= {w for w in words if key in w and w != key and len(w) <= 22}
    by_len = {}
    for w in words:
        if any(p in w for p in ("rn", "vv", "cl")):
            by_len.setdefault(len(w), []).append(w)
    for w in (w for ws in by_len.values() for w in ws):
        strong, _ = sus.lookalike_variants(w)
        if any(k == v or (k in loose and k in v) for v in strong for k in keys):
            variant.add(w)
    is_word = sorted(k for k in keys if k in words)
    out = {
        "_about": "Ordinary words that would otherwise look like a brand imitation. Built by tools/build_wordguards.py.",
        "common_word_keys": sorted(COMMON_WORD_KEYS),
        "near_ok": sorted(near), "substring_ok": sorted(sub), "variant_ok": sorted(variant),
    }
    dest = ROOT / "skills" / "sus" / "assets" / "wordguards.json"
    dest.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print(f"near_ok {len(near)}, substring_ok {len(sub)}, variant_ok {len(variant)} -> {dest}")
    print("Brand keys that are also dictionary words (make sure the right ones are marked ambiguous):")
    print("  " + ", ".join(is_word))


if __name__ == "__main__":
    main()
