# Contributing to sus

The most useful contributions are small: a scam that got through, a real message that was flagged, a country that is missing. None of them needs Python.

## Report a miss or a false alarm

Open an issue with the "It missed a scam" or "False alarm" form. Remove your name, number and any codes, and break links so they cannot be tapped (`example[.]com`).

Every confirmed report becomes a case in `tests/corpus.json`, so the same mistake cannot come back.

## Run the tests

Python 3.9 or newer, nothing to install.

```bash
python -m unittest discover -s tests -v
python skills/sus/scripts/sus.py selftest
```

Try a message:

```bash
python skills/sus/scripts/sus.py check message.txt
python skills/sus/scripts/sus.py link "https://example.com/a" --claims "Royal Mail"
```

## Add a country to the reporting directory

Edit `skills/sus/assets/report.json`.

- Every channel must come from an official page: a government, police, regulator or national consumer body. Put each page in `sources`.
- `first` is the single most urgent step, almost always the bank.
- Three to five channels. A relative reading the sheet in a panic needs the short list.
- No numbers from memory, forums or news articles. A wrong number here hurts someone on their worst day.
- Update `verified` only when you have rechecked every country, not just the one you added.

The printable sheet and the `report` command pick the entry up with no code changes.

## Add an organisation that gets impersonated

Edit `skills/sus/assets/brands.json`.

```json
{"id": "examplebank", "name": "Example Bank", "kind": "bank",
 "keys": ["examplebank"], "aliases": ["Example Bank"], "domains": ["examplebank.com"]}
```

- `domains`: every address the organisation really uses for customers. The first is shown to people as "the real site".
- `keys`: lowercase, as the name appears inside a web address.
- `aliases`: as the name appears in a message. Capitalised aliases match case-sensitively.
- If the name is also an everyday word or is very short, add `"strict": true` and `"ambiguous": true` so that ordinary sites containing the word are not flagged.

Then run the tests. `test_every_brand_site_passes_its_own_check` and `test_everyday_real_sites_raise_no_alarm` will tell you if the entry causes false alarms.

`skills/sus/assets/wordguards.json` lists everyday words that happen to contain or resemble a brand name. It is generated; rebuild it after adding a brand whose name could hide inside ordinary words:

```bash
python tools/build_wordguards.py /path/to/english-words.txt
```

Any one-word-per-line English list works.

## Add a practice message

Edit `skills/sus/assets/drills.json`. Each drill needs exactly three tells and a one-line lesson, and roughly one in three should be a real message. Invent the scammer's address; never use a live one.

## Add or change a wording sign

Signs live in the `SIGNALS` list in `skills/sus/scripts/sus.py`. Each has a plain-words title and a `why` that is shown to people, so write both for someone who has never heard the word phishing.

A new sign needs at least one scam in `tests/corpus.json` that it catches, and you should check it against the `real` list: the suite fails if any real message rises above its ceiling. If a sign is strong enough to settle the verdict alone, mark it `decisive`, and expect to be asked for evidence that honest organisations never do the thing.

## Translations

The sheet's wording comes from `STRINGS` in `skills/sus/scripts/sheet.py`. Print it with `sus.py sheet --print-strings`, translate the values, and pass the file back with `--strings` to see the result. If you are a fluent speaker and have checked the page, send it as `skills/sus/assets/strings/<language code>.json`; `sus.py sheet --lang <code>` then uses it. Say in the pull request who reviewed it.

## Style

- Plain words. If a sentence would not make sense to your least technical relative, rewrite it.
- No dependencies. The scanner has to run anywhere Python does, including an offline sandbox.
- No network calls, ever. The whole point is that nothing is opened.

## Pull requests

Work on a branch and open a pull request against `main`. Keep each one to a single change and say what you tested.
