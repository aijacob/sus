# Protecting someone else

For people who are less worried about themselves than about a parent, a grandparent or a teenager. Three things do most of the work: a safe word, a sheet by the phone, and a standing invitation to ask first.

## The standing invitation

The most protective sentence in a family is "ring me before you pay anyone, I will never mind". Scams work by cutting a person off from the people who would stop them. Anything that makes it normal to check undoes that.

Help the person say it well:

- Lead with a story, not a warning. "I nearly fell for a parcel text last week" opens a conversation. "You need to be careful" closes one.
- Give them a line to use on the caller: "My daughter handles that, I'll call you back." It lets them hang up without feeling rude, and no honest caller objects.
- Agree that being called back is never an inconvenience. People pay scammers rather than "bother" their children.
- Do not take over their phone or banking unless they ask. People who feel managed stop mentioning the odd call they got.

## A family safe word

A word or phrase that anyone in the family can ask for when a request for money arrives by phone or message. It defeats "Hi Mum, new number" and cloned voices, because the scammer cannot know it.

Setting one up:

1. Choose it together, in person or on a call. Something no stranger could find: not a pet, a birthday, a street or a team. An old family joke or an odd pairing of words works well.
2. Never type it into a chat, an email or a note on a phone. It is not printed on the sheet for the same reason.
3. Agree the rule: any urgent request for money, from any family member, gets "what's the word?" No word, no money, no offence taken.
4. Practise once. Ring them and ask for it. People who have said it aloud remember it.
5. If someone forgets it, they can be asked something only they would know, or called back on their usual number.

When the person asks you to suggest a word, offer a method rather than a word, since a word chosen in a chat has already been written down.

## The sheet by the phone

One printed page with the five things no real organisation ever asks, who to ring first, the bank's real number and the country's reporting numbers.

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/sus.py" sheet --out scam-sheet.pdf --country GB --name "Mum" \
  --contact "Sam: 07700 900123" --contact "Priya: 07700 900456" --bank "Nationwide: number on the card"
```

- `--country` adds that country's real numbers. Without it the sheet gives general steps.
- `--name`, `--contact` (up to three) and `--bank` are optional. Left out, the sheet prints lines to fill in by hand, which some people prefer to typing a relative's number into a chat.
- `--paper letter` for North American paper. US and Canada get it automatically.
- For the bank, suggest writing "the number on the back of my card" and copying it by hand, so it is certainly right.

**Other languages.** The PDF draws Latin-alphabet languages (Spanish, French, German, Portuguese, Tagalog and so on). For any language:

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/sus.py" sheet --print-strings > strings.json
```

Translate every value in that JSON into the language needed, keeping the keys. For a right-to-left language set `"lang"` (for example `"ar"`) and `"dir": "rtl"`. The country's reporting steps are stored in English, so add a `"gone_steps"` list in the language you are writing, taking every number and address from `report --country XX` and changing none of them. Keep `{country}` and `{date}` in `"numbers_for"`; with `--country XX` the sheet still prints that line, so the reader can see when the numbers were checked. Then:

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/sus.py" sheet --strings strings.json --country IN --out scam-sheet.html --name "..."
```

Use `.html` for scripts the PDF cannot draw (Arabic, Hindi, Chinese, Japanese, Korean, Russian and others). The page opens in any browser and prints on one sheet.

Where to put it: by the landline, on the fridge, inside the cover of the chequebook or tablet. Somewhere it is seen during the call, not filed.

## Practice together

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/sus.py" drill --n 5 --country GB
```

Returns realistic messages, some real, with answers and tells. Run it as a game, one message at a time, and let them guess before you reveal anything. Mixed real and fake matters: the aim is judgement, not suspicion of everything.

For a relative who is not at the keyboard, offer to make a short quiz the person can read out or send.

## Sensible settings, without the lecture

Suggest these and let the person look up the exact steps for the phone in question, since menus change with every update:

- Turn on the phone's filter for spam calls and unknown senders.
- Turn on two-step login for email and banking, using an app or the bank's own method.
- Set a transfer limit or a delay on new payees if the bank offers one.
- For someone at real risk, many banks let a trusted person be notified of large payments. Ask the bank.

## If the relative is being scammed right now

The person asking may be watching a parent send money to a "boyfriend", an "investment" or "the police" and cannot get through to them.

- Arguing about whether it is a scam rarely works; the scammer has prepared them for exactly that conversation ("your family will not understand").
- Ask questions that let them find the hole themselves: "Have you been able to take any money out?" "Have you seen them on a live video call?" "What happens if you ask to pay by card?"
- Bring in a neutral voice: the bank's fraud team, the police non-emergency line, a doctor or a friend they respect. Banks deal with this every day and can sometimes pause payments.
- Keep the relationship. They will need someone to come back to when it falls apart, and it will.
