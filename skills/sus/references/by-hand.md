# Reading a link by hand

For when the scanner cannot be run. The same reading, done by eye. Never open the link to check it.

## 1. Find who owns it

Take the part between `://` and the first single `/` (or `?`, or the end). That is the host. Ignore everything after it; paths can say anything.

Read the host **from the right**:

- The ending is one part (`.com`, `.org`, `.ae`) or, in some countries, two (`.co.uk`, `.com.au`, `.gov.ae`, `.co.in`).
- The one word to the left of the ending, plus the ending, is the owner. That is who you are really visiting.
- Everything further left is decoration the owner chose, and can be any brand name they like.

| Link | Owner | Verdict |
|---|---|---|
| `https://www.paypal.com/signin` | paypal.com | PayPal |
| `https://paypal.com.account-verify.net/login` | account-verify.net | not PayPal |
| `https://secure-paypal.com/` | secure-paypal.com | not PayPal: a different name that contains theirs |
| `https://paypal.com@198.51.100.7/` | 198.51.100.7 | not PayPal: everything before `@` is ignored by browsers |
| `https://royalmail.redelivery-fee.co.uk/` | redelivery-fee.co.uk | not Royal Mail |
| `https://service.gov.uk.tax-refund.info/` | tax-refund.info | not the UK government |

## 2. Look closely at the letters

- Digits for letters: `paypa1`, `amaz0n`, `g00gle`, `micros0ft`.
- Pairs that read as one letter: `rn` for `m` (`rnicrosoft`), `vv` for `w`, `cl` for `d`.
- An extra, missing or swapped letter: `paypall`, `amazn`, `netfilx`.
- Letters from another alphabet that look identical. A host starting `xn--` is one of these in disguise. If any letter in a brand name looks slightly different in weight or shape, assume it is.

## 3. Things that hide the owner

- **Shorteners** (`bit.ly`, `tinyurl.com`, `t.co`, `cutt.ly`, `is.gd`, `rb.gy` and many more): you cannot see where they lead. Organisations that text customers use their own name. From a stranger, with pressure, treat as likely bad.
- **Bare numbers** (`http://185.220.101.4/`): no real organisation sends customers to a number.
- **Free page hosts** (`something.web.app`, `sites.google.com/...`, `something.github.io`, `something.weebly.com`, `forms.gle/...`): the name on the right is the host, and anyone can create a page there. A "bank login" on a free host is fake.
- **A second address inside the link** (`...?url=https://...`): the first site only passes you on to the second. Judge the last one.

## 4. Endings nobody can simply buy

These can be trusted to belong to who they say, because registration is restricted: `.gov` and `.mil` (United States), `.gov.uk`, `.gov.au`, `.gov.ae`, `.gov.in` and `.nic.in`, `.gov.sg`, `.gc.ca`, `.govt.nz`, `.gov.ie`, `.bank`, and `.bank.in` for Indian banks.

The reverse is the common trick: `usps-gov.com` or `gov.uk.something.info` only contain those letters.

## 5. Then read the message

Any one of these settles it, whatever the link looks like:

- Asks for a code that was sent to the person.
- Asks for payment in gift cards, crypto, or a transfer to a "safe account".
- Asks them to install an app so someone can help, or to share their screen.
- Tells them to keep it secret, or what to say if the bank asks.
- Requires a payment before a prize, refund, loan, job or delivery.
- An authority (police, court, tax office) demanding money now by phone or message.
- A new number for a family member, followed by a request for money.

And these add up: a deadline, a threat, an unexpected parcel or invoice, a sender on a free email address using an organisation's name, spelling that is slightly off, a greeting that does not use their name.

## 6. Give the answer in the usual shape

Verdict and the one thing to do, up to three reasons they can see for themselves, up to three steps including the safe route. Write any address so it cannot be tapped: `secure-paypal[.]com`.
