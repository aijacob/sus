#!/usr/bin/env python3
"""sus: the forensic half of a scam check.

Reads a suspicious message, link, email or QR code and reports what a person
(or a language model) cannot reliably see just by reading: where a link really
goes, lookalike letters, decoy addresses, and the pressure and payment patterns
that scams are built from.

Zero dependencies. Works offline. Python 3.8+.

    python3 sus.py check --stdin --json < message.txt
    python3 sus.py link "https://paypal.com@pay-secure.top/login"
    python3 sus.py report --country GB
    python3 sus.py drill --play
    python3 sus.py sheet --country AE --out sheet.html

The reading is a floor, never the final verdict. A person or a model still
has to judge the story. See SKILL.md.

Apache License 2.0. https://github.com/aijacob/sus
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import random
import re
import sys
import unicodedata
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

sys.dont_write_bytecode = True      # the skill folder may be read-only, and should stay clean either way

VERSION = "1.0.0"
HERE = Path(__file__).resolve().parent
ASSETS = HERE.parent / "assets"

WEIGHT = {"critical": 10, "high": 5, "medium": 3, "low": 1, "info": 0}
LEVELS = ("no_red_flags", "unclear", "likely_scam", "scam")
LEVEL_LABEL = {
    "scam": "SCAM",
    "likely_scam": "LIKELY A SCAM",
    "unclear": "NOT SURE: CHECK BEFORE YOU ACT",
    "no_red_flags": "NO RED FLAGS FOUND",
}

# --------------------------------------------------------------------------
# Reference data
# --------------------------------------------------------------------------

# Two-level public suffixes. Not the full Public Suffix List, just the ones
# that matter for telling "bank.co.uk" from "co.uk".
MULTI_SUFFIXES = frozenset("""
co.uk org.uk gov.uk ac.uk me.uk ltd.uk plc.uk net.uk sch.uk nhs.uk police.uk
com.au net.au org.au gov.au edu.au id.au asn.au
co.nz net.nz org.nz govt.nz ac.nz school.nz geek.nz
co.in net.in org.in gov.in ac.in edu.in nic.in firm.in gen.in ind.in res.in bank.in fin.in
co.za org.za gov.za ac.za net.za web.za
com.br net.br org.br gov.br com.mx org.mx gob.mx
co.jp ne.jp or.jp go.jp ac.jp com.cn net.cn org.cn gov.cn
com.hk org.hk gov.hk edu.hk com.sg org.sg gov.sg edu.sg net.sg
com.my org.my gov.my net.my edu.my com.ph org.ph gov.ph net.ph
com.pk org.pk gov.pk net.pk com.ng org.ng gov.ng co.ke or.ke go.ke
com.tr org.tr gov.tr net.tr com.sa org.sa gov.sa net.sa com.eg org.eg gov.eg
co.id or.id go.id web.id ac.id co.kr or.kr go.kr ne.kr co.th or.th go.th in.th ac.th
com.vn org.vn gov.vn net.vn com.tw org.tw gov.tw net.tw
com.ar org.ar gob.ar com.co org.co gov.co net.co com.pe gob.pe org.pe
com.ua org.ua gov.ua com.bd org.bd gov.bd com.np org.np gov.np com.lk org.lk gov.lk
com.qa org.qa gov.qa com.kw org.kw gov.kw com.bh org.bh gov.bh com.om org.om gov.om
co.ae gov.ae ac.ae net.ae org.ae sch.ae mil.ae co.il org.il gov.il ac.il
com.gh org.gh gov.gh co.tz or.tz go.tz co.ug or.ug go.ug
com.pl org.pl gov.pl net.pl com.ru org.ru net.ru com.es org.es gob.es
com.pt org.pt gov.pt com.gr org.gr gov.gr com.ro org.ro co.at or.at gv.at ac.at
com.fr asso.fr gouv.fr gc.ca on.ca qc.ca bc.ca ab.ca gov.ie gov.scot gov.wales
co.com uk.com us.com eu.com de.com gb.net uk.net
""".split())

# Registries only vetted organisations can use. A scammer cannot buy these.
RESTRICTED_SUFFIXES = {
    "gov": "a US government site",
    "mil": "a US military site",
    "gov.uk": "a UK government site",
    "nhs.uk": "an NHS site",
    "police.uk": "a UK police site",
    "gov.scot": "a Scottish Government site",
    "gov.wales": "a Welsh Government site",
    "gov.au": "an Australian government site",
    "govt.nz": "a New Zealand government site",
    "gov.in": "an Indian government site",
    "nic.in": "an Indian government site",
    "bank.in": "an Indian bank (.bank.in is reserved for RBI-regulated banks)",
    "gov.ae": "a UAE government site",
    "gov.sg": "a Singapore government site",
    "gc.ca": "a Government of Canada site",
    "canada.ca": "a Government of Canada site",
    "gov.ie": "an Irish government site",
    "gov.za": "a South African government site",
    "gouv.fr": "a French government site",
    "europa.eu": "an EU institution site",
    "bank": "a verified bank (.bank is a restricted ending)",
}

# Hosts where anyone can publish under a subdomain within minutes.
PLATFORMS = {
    "github.io": "GitHub Pages", "gitlab.io": "GitLab Pages", "pages.dev": "Cloudflare Pages",
    "workers.dev": "Cloudflare Workers", "r2.dev": "Cloudflare storage", "web.app": "Firebase",
    "firebaseapp.com": "Firebase", "netlify.app": "Netlify", "vercel.app": "Vercel",
    "herokuapp.com": "Heroku", "onrender.com": "Render", "glitch.me": "Glitch",
    "replit.app": "Replit", "repl.co": "Replit", "surge.sh": "Surge",
    "blogspot.com": "Blogger", "wordpress.com": "WordPress.com", "wixsite.com": "Wix",
    "weebly.com": "Weebly", "square.site": "Square", "godaddysites.com": "GoDaddy",
    "webflow.io": "Webflow", "framer.website": "Framer", "framer.app": "Framer",
    "carrd.co": "Carrd", "notion.site": "Notion", "canva.site": "Canva",
    "mystrikingly.com": "Strikingly", "jimdosite.com": "Jimdo", "webnode.page": "Webnode",
    "yolasite.com": "Yola", "tilda.ws": "Tilda", "myshopify.com": "Shopify",
    "azurewebsites.net": "Microsoft Azure", "web.core.windows.net": "Microsoft Azure storage",
    "blob.core.windows.net": "Microsoft Azure storage", "cloudfront.net": "Amazon CloudFront",
    "amazonaws.com": "Amazon Web Services", "appspot.com": "Google App Engine",
    "translate.goog": "a Google Translate proxy", "ngrok.io": "an ngrok tunnel",
    "ngrok-free.app": "an ngrok tunnel", "ngrok.app": "an ngrok tunnel",
    "trycloudflare.com": "a Cloudflare tunnel", "duckdns.org": "DuckDNS",
    "ddns.net": "No-IP dynamic DNS", "hopto.org": "No-IP dynamic DNS",
    "000webhostapp.com": "000webhost", "infinityfreeapp.com": "InfinityFree", "rf.gd": "InfinityFree",
    "sharepoint.com": "Microsoft SharePoint",
}

# Hosts that serve forms or files made by any user of the service.
FORM_HOSTS = {
    "docs.google.com": "Google Docs or Forms", "forms.gle": "Google Forms",
    "sites.google.com": "Google Sites", "drive.google.com": "Google Drive",
    "storage.googleapis.com": "Google Cloud storage", "script.google.com": "Google Apps Script",
    "forms.office.com": "Microsoft Forms", "forms.cloud.microsoft": "Microsoft Forms",
    "1drv.ms": "OneDrive", "onedrive.live.com": "OneDrive", "dropbox.com": "Dropbox",
    "db.tt": "Dropbox", "typeform.com": "Typeform", "jotform.com": "Jotform",
    "surveymonkey.com": "SurveyMonkey", "airtable.com": "Airtable", "tally.so": "Tally",
    "cognitoforms.com": "Cognito Forms", "wetransfer.com": "WeTransfer", "we.tl": "WeTransfer",
    "mega.nz": "MEGA", "mediafire.com": "MediaFire", "telegra.ph": "Telegraph",
    "pastebin.com": "Pastebin", "linktr.ee": "Linktree", "beacons.ai": "Beacons",
    "bio.link": "Bio.link", "ipfs.io": "IPFS", "dweb.link": "IPFS", "sibforms.com": "Brevo Forms",
}

SHORTENERS = frozenset("""
bit.ly bitly.com tinyurl.com t.co goo.gl ow.ly is.gd buff.ly rebrand.ly rebrandly.com cutt.ly
rb.gy shorturl.at tiny.cc tiny.one t.ly v.gd s.id bl.ink soo.gd clck.ru u.to x.co shorte.st
adf.ly qrco.de l.ead.me me-qr.com qr.link tr.im urlz.fr lnk.to snip.ly short.io shrtco.de
2u.pw n9.cl qrfy.com scnv.io kutt.it dub.sh dub.co t2m.io tny.im lnkd.in shorturl.asia
""".split())

# Short domains that can only point at their owner's own service.
BRAND_SHORT = {
    "amzn.to": "Amazon", "a.co": "Amazon", "youtu.be": "YouTube", "fb.me": "Facebook",
    "g.co": "Google", "apple.co": "Apple", "spoti.fi": "Spotify", "aka.ms": "Microsoft",
    "msft.it": "Microsoft", "ig.me": "Instagram", "redd.it": "Reddit", "ebay.us": "eBay",
}

MESSAGING_LINKS = {
    "wa.me": "WhatsApp chat", "api.whatsapp.com": "WhatsApp chat",
    "chat.whatsapp.com": "WhatsApp group invite", "t.me": "Telegram chat or channel",
    "telegram.me": "Telegram chat or channel", "m.me": "Messenger chat", "signal.me": "Signal chat",
    "signal.group": "Signal group invite", "line.me": "LINE chat", "discord.gg": "Discord invite",
    "join.skype.com": "Skype chat", "zalo.me": "Zalo chat", "vb.me": "Viber chat",
    "invite.viber.com": "Viber invite",
}

# Mail tools and security gateways that wrap or track links. Common in real mail too.
TRACKERS = frozenset("""
sendgrid.net list-manage.com mailchi.mp hubspotlinks.com klclick.com klclick1.com mandrillapp.com
mailgun.org sparkpostmail.com rs6.net constantcontact.com createsend.com mjt.lu sendinblue.com
brevo.com exacttarget.com mailjet.com cmail19.com cmail20.com emltrk.com
""".split())
WRAPPERS = {
    "safelinks.protection.outlook.com": "url", "urldefense.com": None,
    "urldefense.proofpoint.com": "u", "linkprotect.cudasvc.com": "a", "l.facebook.com": "u",
    "lm.facebook.com": "u", "l.instagram.com": "u", "slack-redir.net": "url",
    "href.li": None, "vk.com": "to",
}

RISKY_TLDS = frozenset("""
top xyz icu cfd sbs cyou click buzz rest quest monster lol vip loan win bid bond autos boats
beauty hair skin makeup pics mom lat qpon locker cam gq cf ga ml tk zip mov pw
shop store online site website space live life world today link info cc club work fun
""".split())

CCTLDS = frozenset("""
ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt
bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er
es et eu fi fj fk fm fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht
hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr
ls lt lu lv ly ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng
ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd
se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw
tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw
""".split())
GTLDS = frozenset("""
com net org info biz edu gov mil int app dev io ai co me tv pro name mobi asia tel travel jobs
news blog page one plus art design studio media social chat finance money bank insurance pay cash
fund capital exchange trade market markets credit loans tax legal law health care clinic fit global
international ltd inc llc express delivery post tech cloud digital email support help services
solutions agency company group team network systems center zone
""".split()) | RISKY_TLDS
KNOWN_TLDS = CCTLDS | GTLDS
ABUSED_CCTLDS = frozenset("cc tk ml ga cf gq pw ws to su".split())
# Country endings that are also everyday English words.
WORD_TLDS = frozenset("to in is it at so no be do me my us am as by an id la ma pa re".split())

FILE_EXTS = frozenset("""
pdf jpg jpeg png gif bmp svg doc docx xls xlsx ppt pptx txt csv exe apk msi html htm php asp aspx
js py md json xml mp3 mp4 mov zip rar 7z iso img lnk bat cmd scr vbs jar dmg pkg hta ps1 docm xlsm
""".split())
DANGEROUS_EXTS = frozenset("exe msi scr bat cmd vbs jar apk dmg pkg iso img lnk hta ps1 docm xlsm appx msix ipa js".split())
ARCHIVE_EXTS = frozenset("zip rar 7z gz html htm svg".split())

FREE_MAIL = frozenset("""
gmail.com googlemail.com outlook.com hotmail.com live.com msn.com yahoo.com ymail.com aol.com
icloud.com me.com proton.me protonmail.com gmx.com gmx.net mail.com yandex.com yandex.ru zoho.com
qq.com 163.com 126.com mail.ru tutanota.com tuta.io rediffmail.com inbox.lv consultant.com
""".split())

ACTION_TOKENS = frozenset("""
secure security login logon signin verify verification verified validate update updates account
accounts billing payment payments pay wallet support help helpdesk customer alert alerts auth
authenticate confirm confirmation recover recovery unlock restore refund refunds claim claims
reward rewards bonus prize delivery redelivery track tracking parcel package kyc portal resolve
resolution dispute limited suspended locked toll tolls fine fines penalty invoice renewal renew
""".split())
# Words a brand name may be glued to without it being a different word ("paypalsecure", "mypaypal").
AFFIXES = ACTION_TOKENS | frozenset("""
my the go get e i web app apps online mobile id uk us ae in sg au ca eu nz ie hq inc co team
official real new pro plus prime store shop mail bank banking card cards group global intl world
service services center centre info home page site net digital direct express now today live
""".split())

ZERO_WIDTH = "\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e"
BIDI = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f"

# Letters from other alphabets that are drawn the same as Latin ones.
CONFUSABLE = {
    # Cyrillic
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x",
    "\u0443": "y", "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0501": "d", "\u04bb": "h",
    "\u051b": "q", "\u051d": "w", "\u04cf": "l", "\u043a": "k", "\u0457": "i",
    # Greek
    "\u03bf": "o", "\u03b1": "a", "\u03bd": "v", "\u03c1": "p", "\u03b9": "i", "\u03ba": "k",
    "\u03c5": "u", "\u03c7": "x", "\u03b5": "e", "\u03c4": "t",
    # Latin extended and phonetic
    "\u0131": "i", "\u0269": "i", "\u026a": "i", "\u0251": "a", "\u0261": "g", "\u0192": "f",
    "\u0142": "l", "\u0111": "d", "\u00f8": "o", "\u0185": "b", "\u0257": "d", "\u025b": "e",
    "\u0262": "g", "\u029f": "l", "\u0271": "m", "\u028b": "v", "\u0237": "j", "\u0140": "l",
    "\u026b": "l", "\u01c0": "l", "\u1d00": "a", "\u1d07": "e", "\u1d0f": "o", "\u1d1c": "u",
    "\u1d20": "v", "\u1d21": "w", "\u1d22": "z", "\ua731": "s", "\u0274": "n", "\u0280": "r",
    # Armenian
    "\u0578": "n", "\u0585": "o", "\u057d": "u", "\u0570": "h",
}
DIGIT_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g"})


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def _load_json(name: str, default):
    path = ASSETS / name
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


_CACHE: dict = {}


def brands() -> list:
    if "brands" not in _CACHE:
        data = _load_json("brands.json", {"brands": []})
        guards = _load_json("wordguards.json", {})
        common = set(guards.get("common_word_keys", []))
        key_index, domain_index = {}, {}
        for b in data["brands"]:
            b.setdefault("aliases", [b["name"].lower()])
            for k in b["keys"]:
                key_index[k] = b
            for d in b["domains"]:
                domain_index.setdefault(d, b)
        _CACHE.update(
            brands=data["brands"], key_index=key_index, domain_index=domain_index,
            common_keys=common, near_ok=set(guards.get("near_ok", [])),
            variant_ok=set(guards.get("variant_ok", [])), substring_ok=set(guards.get("substring_ok", [])),
        )
    return _CACHE["brands"]


def key_index() -> dict:
    brands()
    return _CACHE["key_index"]


def script_of(ch: str) -> str:
    """LATIN, CYRILLIC, GREEK ... or '' for digits and punctuation."""
    if not ch.isalpha():
        return ""
    if ch.isascii():
        return "LATIN"
    try:
        return unicodedata.name(ch).split(" ")[0]
    except ValueError:
        return "UNKNOWN"


def skeleton(s: str) -> str:
    """What a string looks like once lookalike letters and accents are flattened."""
    s = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", s).lower())
    s = "".join(c for c in s if not unicodedata.combining(c))
    return "".join(CONFUSABLE.get(c, c) for c in s)


def lookalike_variants(tok: str) -> tuple:
    """Other ways to read a token.

    strong: digits and letter pairs taken as the letters they imitate (paypa1, arnazon).
            Nobody types these by accident.
    weak:   one i swapped for an l or the reverse (paypai). Often deliberate, sometimes a real word.
    """
    strong = set()
    if any(c.isdigit() for c in tok):
        strong |= {tok.translate(DIGIT_MAP), tok.replace("1", "i").translate(DIGIT_MAP)}
    for f in list(strong) + [tok]:
        for a, b in (("rn", "m"), ("vv", "w"), ("cl", "d")):
            if a in f:
                strong.add(f.replace(a, b))
    weak = set()
    for f in list(strong) + [tok]:
        for i, ch in enumerate(f):
            if ch == "i":
                weak.add(f[:i] + "l" + f[i + 1:])
            elif ch == "l":
                weak.add(f[:i] + "i" + f[i + 1:])
    strong.discard(tok)
    return strong, weak - strong - {tok}


def edit_distance(a: str, b: str, cap: int = 2) -> int:
    """Damerau-Levenshtein (adjacent swaps count as one). Stops caring past `cap`."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


def defang(url: str) -> str:
    """A form of the link that cannot be tapped by accident."""
    out = re.sub(r"(?i)^http", "hxxp", url.strip())
    return out.replace(".", "[.]")


def refang(text: str) -> str:
    t = re.sub(r"(?i)\bhxxp(s?)(?=:|\[)", r"http\1", text)
    t = re.sub(r"(?i)\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}", ".", t)
    t = t.replace("[://]", "://").replace("[:]", ":").replace("[/]", "/")
    return re.sub(r"(?i)\[\s*(?:@|at)\s*\]", "@", t)


def bare(brand: dict) -> str:
    """'the IRS' -> 'IRS', for phrases that supply their own article."""
    name = brand["name"]
    return name[4:] if name.lower().startswith("the ") else name


def squeeze(s: str, limit: int = 120) -> str:
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= limit else s[: limit - 1].rstrip() + "\u2026"


def host_labels_tokens(label: str) -> set:
    parts = [p for p in re.split(r"[-_]", label) if p]
    cands = set(parts)
    for n in (2, 3):
        for i in range(len(parts) - n + 1):
            cands.add("".join(parts[i:i + n]))
    if len(parts) > 3:
        cands.add("".join(parts))
    for p in list(cands):
        stripped = p.strip("0123456789")
        if stripped and stripped != p and len(stripped) >= 3:
            cands.add(stripped)
    return cands


def registrable(host: str) -> tuple:
    """(registrable domain, public suffix, owner label, platform name or None)."""
    labels = host.split(".")
    if len(labels) < 2:
        return host, "", host, None
    for n in (4, 3, 2):
        if len(labels) > n and ".".join(labels[-n:]) in PLATFORMS:
            suffix = ".".join(labels[-n:])
            return ".".join(labels[-(n + 1):]), suffix, labels[-(n + 1)], PLATFORMS[suffix]
    two = ".".join(labels[-2:])
    if two in MULTI_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:]), two, labels[-3], None
    return two, labels[-1], labels[-2], None


def restricted_space(host: str):
    labels = host.split(".")
    for n in (2, 1):
        if len(labels) >= n:
            suffix = ".".join(labels[-n:])
            if suffix in RESTRICTED_SUFFIXES:
                return suffix, RESTRICTED_SUFFIXES[suffix]
    return None


def official_brand(host: str):
    """The brand that really owns this host, if we know it."""
    brands()
    labels = host.split(".")
    for i in range(len(labels) - 1):
        b = _CACHE["domain_index"].get(".".join(labels[i:]))
        if b:
            return b, ".".join(labels[i:])
    reg, suffix, sld, platform = registrable(host)
    if platform:
        return None
    b = key_index().get(sld)
    if b and b.get("family"):
        last = suffix.split(".")[-1]
        if len(last) == 2 and last in CCTLDS and last not in ABUSED_CCTLDS:
            return b, reg
    return None


def suffix_match(host: str, table) -> str | None:
    labels = host.split(".")
    for i in range(len(labels) - 1):
        cand = ".".join(labels[i:])
        if cand in table:
            return cand
    return None


# --------------------------------------------------------------------------
# Link forensics
# --------------------------------------------------------------------------

def _decode_host(host: str) -> tuple:
    out, puny = [], False
    for lb in host.split("."):
        if lb.startswith("xn--"):
            puny = True
            try:
                out.append(lb[4:].encode("ascii").decode("punycode"))
                continue
            except (UnicodeError, ValueError):
                pass
        out.append(lb)
    return ".".join(out), puny


def _encode_host(host: str) -> str:
    out = []
    for lb in host.split("."):
        if lb.isascii():
            out.append(lb)
        else:
            try:
                out.append("xn--" + lb.encode("punycode").decode("ascii"))
            except UnicodeError:
                out.append(lb)
    return ".".join(out)


def _affix(part: str) -> bool:
    if not part or part.isdigit() or part in AFFIXES:
        return True
    return any(part[:i] in AFFIXES and part[i:] in AFFIXES for i in range(2, len(part) - 1))


def _glued(token: str, key: str) -> bool:
    """True when `key` sits inside `token` with only filler around it (securepaypal24)."""
    i = token.find(key)
    return i >= 0 and _affix(token[:i]) and _affix(token[i + len(key):])


def brand_hits(labels: list) -> list:
    """Brand names, lookalikes and near misses found in a list of host labels."""
    keys = key_index()
    g = _CACHE
    best: dict = {}
    rank = {"lookalike": 3, "name": 2, "near": 1}

    def offer(brand, kind, token, key):
        cur = best.get(brand["id"])
        if cur is None or rank[kind] > rank[cur["kind"]] or (rank[kind] == rank[cur["kind"]] and len(key) > len(cur["key"])):
            best[brand["id"]] = {"brand": brand, "kind": kind, "token": token, "key": key,
                                 "foreign": skeleton(token) != token.lower()}

    for label in labels:
        for tok in host_labels_tokens(label):
            if tok.isdigit() or len(tok) < 2:
                continue
            skel = skeleton(tok)
            foreign = skel != tok.lower()
            strong, weak = lookalike_variants(skel)
            plain_word = not foreign and (skel in g["near_ok"] or skel in g["substring_ok"] or skel in g["variant_ok"])
            for key, brand in keys.items():
                strict = brand.get("strict") or key in g["common_keys"] or len(key) < 6
                if skel == key:
                    offer(brand, "lookalike" if foreign else "name", tok, key)
                elif key in strong and skel not in g["variant_ok"]:
                    offer(brand, "lookalike", tok, key)
                elif not strict and not plain_word and _glued(skel, key):
                    offer(brand, "lookalike" if foreign else "name", tok, key)
                elif not strict and any(_glued(v, key) for v in strong) and skel not in g["variant_ok"]:
                    offer(brand, "lookalike", tok, key)
                elif skel in keys or plain_word:
                    continue
                elif key in weak:
                    offer(brand, "lookalike" if foreign else "near", tok, key)
                elif (not strict and abs(len(skel) - len(key)) <= 1 and edit_distance(skel, key, 1) == 1):
                    offer(brand, "lookalike" if foreign else "near", tok, key)
    # A longer key that contains a shorter one wins ("emiratesnbd" over "emirates").
    hits = list(best.values())
    return [h for h in hits if not any(
        o is not h and h["key"] != o["key"] and h["key"] in o["key"] and h["token"] in (o["token"], o["key"])
        for o in hits)]


MAX_LINK = 2048


def analyze_link(raw: str, claimed: list | None = None, _depth: int = 0, pressured: bool = False) -> dict:
    """Everything that can be said about a link without opening it. See _analyze_link.

    Any suspicious address quoted inside a finding comes back with its dots broken (example[.]com),
    so the wording can be passed on to a person without handing them something to tap.
    """
    res = _analyze_link(raw, claimed, _depth, pressured)
    if res["kind"] not in ("official", "restricted") and res.get("host"):
        names = sorted({n for n in (res["host"], res["destination"]) if n}, key=len, reverse=True)
        for f in res["findings"]:
            for field in ("title", "detail"):
                for name in names:
                    f[field] = f[field].replace(name, name.replace(".", "[.]"))
    return res


def _analyze_link(raw: str, claimed: list | None, _depth: int, pressured: bool) -> dict:
    """The reading itself.

    `claimed` is the list of brands the message says it is from. `pressured` is True when the
    message around the link asks for something or applies pressure, which makes a hidden or
    free-hosted destination matter more than it does in a link a friend shares.
    """
    claimed = claimed or []
    claimed_ids = {b["id"] for b in claimed}
    findings: list = []

    def add(fid, sev, title, detail, decisive=False):
        findings.append({"id": fid, "severity": sev, "title": title, "detail": detail, "decisive": decisive})

    if len(raw) > MAX_LINK:
        add("very_long", "medium", "An extremely long link",
            f"This address runs to {len(raw):,} characters. Only the first {MAX_LINK:,} were read. Length like this is used to push the real destination out of sight.")
        raw = raw[:MAX_LINK]
    res = {
        "raw": raw, "safe_display": defang(raw), "host": None, "destination": None, "safe_destination": None,
        "official_for": None, "kind": "unknown", "findings": findings, "redirects_to": None,
    }
    url = refang(raw.strip())
    if any(c in ZERO_WIDTH or c in BIDI for c in url):
        add("hidden_chars", "critical", "Invisible characters inside the link",
            "The address contains characters you cannot see. They are used to disguise where a link goes or to slip past filters.")
        url = "".join(c for c in url if c not in ZERO_WIDTH and c not in BIDI)
    if "\\" in url:
        add("backslash_trick", "high", "Backslashes in the address",
            "Browsers quietly read \\ as /. Mixing them makes an address look like it belongs to a different site.")
        url = url.replace("\\", "/")
    odd = re.match(r"(?i)^(javascript|data|vbscript|file|blob):", url)
    if odd:
        add("odd_scheme", "critical", f"Not a web address at all ({odd.group(1).lower()}:)",
            "This runs code or opens a local file instead of visiting a site. Nothing legitimate is sent this way.", True)
        res["kind"] = "code"
        return res
    scheme_given = bool(re.match(r"(?i)^[a-z][a-z0-9+.-]*://", url))
    if not scheme_given:
        url = "http://" + url
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".").lower()
        try:
            port = parts.port
        except ValueError:
            port = -1
    except ValueError:
        add("unparseable", "medium", "Malformed address", "This does not parse as a normal web address.")
        return res
    if "%" in host:
        add("encoded_host", "high", "Site name hidden behind % codes",
            "Part of the site name is encoded so it cannot be read at a glance.")
        host = unquote(host).lower()
    if not host:
        add("unparseable", "medium", "Malformed address", "No site name could be found in this link.")
        return res

    host_unicode, was_puny = _decode_host(host)
    host_ascii = _encode_host(host_unicode)
    reg, suffix, owner, platform = registrable(host_ascii)
    reg_unicode = registrable(host_unicode)[0]
    res.update(host=host_unicode, destination=reg_unicode, safe_destination=reg_unicode.replace(".", "[.]"))
    if reg_unicode != reg:
        res["destination_ascii"] = reg
    labels = host_unicode.split(".")
    suffix_len = len(suffix.split(".")) if suffix else 1
    name_labels = labels[: len(labels) - suffix_len] or labels
    path = unquote(parts.path or "")
    path_tokens = {t for t in re.split(r"[^a-z0-9]+", (path + " " + unquote(parts.query or "")).lower()) if t}
    host_tokens = set()
    for lb in name_labels:
        host_tokens |= {t.lower() for t in host_labels_tokens(lb)}
    first_path = {t for t in re.split(r"[^a-z0-9]+", "/".join(path.lower().split("/")[:3])) if t}
    action = sorted((host_tokens | first_path) & ACTION_TOKENS)
    host_action = sorted(host_tokens & ACTION_TOKENS)

    # 1. Decoy before the @
    if parts.username is not None:
        decoy = parts.netloc.rsplit("@", 1)[0]
        add("userinfo_trick", "critical", "Decoy address before the @ sign",
            f"Everything before the @ ({squeeze(decoy, 60)}) is ignored by your browser. This link really goes to {reg_unicode}.", True)

    # 2. Bare number instead of a name
    numeric = False
    try:
        ipaddress.ip_address(host)
        numeric = True
    except ValueError:
        numeric = bool(re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}", host))
    if numeric:
        res.update(kind="ip", destination=host)
        add("ip_host", "high", "Goes to a bare number, not a named site",
            "Real companies send you to their name, not to a raw network address.")
        _finish_link(res, parts, port, add, path, scheme_given)
        return res

    # 3. Letters that are not what they seem
    scripts_per_label = [{script_of(c) for c in lb} - {""} for lb in name_labels]
    mixed = any(len(s) > 1 for s in scripts_per_label)
    non_latin = any(s and s != {"LATIN"} for s in scripts_per_label)
    skel_host = skeleton(host_unicode)
    if mixed:
        add("mixed_alphabets", "critical", "Address mixes letters from different alphabets",
            f"Some letters in {host_unicode} are lookalikes from another alphabet. Read as plain letters it says {skel_host!r}. Genuine sites do not do this.", True)
    elif non_latin and skel_host.isascii() and skel_host != host_unicode:
        add("lookalike_alphabet", "high", "Written in lookalike letters from another alphabet",
            f"{host_unicode} is not in Latin letters, although it reads like {skel_host!r}.")
    elif was_puny:
        add("punycode", "low", "Internationalised address",
            f"Shown in full it reads {host_unicode}. Fine for a local-language site, worth a second look for anything else.")

    # 4. Who really owns it
    wrapper = suffix_match(host_ascii, WRAPPERS)
    form = suffix_match(host_ascii, FORM_HOSTS)
    messaging = suffix_match(host_ascii, MESSAGING_LINKS)
    restricted = restricted_space(host_ascii)
    official = None if (form or platform) else official_brand(host_ascii)
    if host_ascii in BRAND_SHORT:
        res.update(kind="official", official_for=BRAND_SHORT[host_ascii])
        add("official_short", "info", f"Official short link of {BRAND_SHORT[host_ascii]}",
            f"{host_ascii} can only point at {BRAND_SHORT[host_ascii]}'s own service.")
    elif messaging:
        res["kind"] = "messaging"
        add("messaging_link", "low", f"Opens a {MESSAGING_LINKS[messaging]}",
            "It moves the conversation into a chat app, away from the checks of the place you were contacted.")
    elif form:
        res.update(kind="form", destination=host_unicode, destination_note=f"a {FORM_HOSTS[form]} page made by one of its users")
        add("form_host", "medium" if (claimed or pressured) else "low", f"A {FORM_HOSTS[form]} page that any user can create",
            "A real bank, courier or government office does not collect card details, passwords or codes through one of these.")
    elif wrapper is not None:
        res["kind"] = "wrapper"
    elif official:
        b, dom = official
        res.update(kind="official", official_for=b["name"])
        add("official", "info", f"This is the real {bare(b)} site", f"{dom} belongs to {b['name']}.")
    elif restricted:
        res.update(kind="restricted", official_for=restricted[1])
        add("restricted", "info", f"This is {restricted[1]}", f"Addresses ending in .{restricted[0]} cannot be bought by the public.")
    elif host_ascii in SHORTENERS or reg in SHORTENERS:
        res["kind"] = "shortener"
        add("shortener", "medium" if (claimed or pressured) else "low", "Shortened link hides the real destination",
            f"{host_ascii} only redirects somewhere else, and you cannot see where without opening it. Organisations that text you normally use their own name.")
    elif suffix_match(host_ascii, TRACKERS):
        res["kind"] = "tracking"
        add("tracking_link", "low", "Tracking link from a bulk-mail tool",
            "Marketing mail uses these, and so do scammers. It does not show the real destination.")
    elif platform:
        res["kind"] = "platform"
        add("platform_host", "medium" if (claimed or pressured or host_action) else "low", f"Free page hosted on {platform}",
            f"Anyone can publish a page under {suffix} in minutes. Banks, couriers and governments use their own domains.")

    # 5. Borrowed names
    if res["kind"] not in ("official", "restricted", "wrapper"):
        scan_labels = name_labels if res["kind"] not in ("form", "messaging", "shortener", "tracking") else []
        for hit in brand_hits(scan_labels):
            b, key, tok = hit["brand"], hit["key"], hit["token"]
            real = b["domains"][0]
            is_claimed = b["id"] in claimed_ids
            gated = is_claimed or bool(action)
            weak = b.get("ambiguous") or key in _CACHE["common_keys"] or len(key) <= 3
            if hit["kind"] == "lookalike":
                if weak and not gated and not hit["foreign"]:
                    continue    # "app1e" could be a typo of an everyday word; "apple" in Cyrillic letters could not
                add("brand_lookalike", "critical", f"Fake {bare(b)} address made with lookalike characters",
                    f"{tok!r} is written to pass for {key!r}, but the characters are different. The real site is {real}. This link goes to {reg_unicode}.", True)
            elif hit["kind"] == "name":
                if weak and not gated:
                    continue
                tld = suffix.split(".")[-1]
                if owner == key and tld not in RISKY_TLDS and tld not in ABUSED_CCTLDS and not platform:
                    add("brand_other_ending", "medium" if gated else "low",
                        f"Not the address {b['name']} normally uses",
                        f"Their main site is {real}. {reg_unicode} may be a regional site, or a different organisation with the same name. Check before trusting it.")
                elif gated:
                    add("brand_impersonation", "critical", f"Borrows the name {bare(b)} but is not their site",
                        f"The real site is {real}. This link goes to {reg_unicode}, an address anyone could have registered.", is_claimed)
                else:
                    add("brand_impersonation", "medium", f"Has {key!r} in the address but does not belong to {b['name']}",
                        f"The real site is {real}. This one is {reg_unicode}.")
            else:
                add("brand_near", "high" if gated else "medium", f"One letter away from the real {bare(b)} address",
                    f"{tok!r} is almost {key!r}. The real site is {real}. Small spelling changes like this are a classic trick.")
        if res["kind"] in ("unknown", "platform", "form", "shortener") and not any(f["id"].startswith("brand_") for f in findings):
            keys = key_index()
            for tok in sorted(path_tokens):
                b = keys.get(tok)
                if not b or len(tok) < 4:
                    continue
                weak = b.get("ambiguous") or tok in _CACHE["common_keys"]
                if weak and b["id"] not in claimed_ids:
                    continue
                add("brand_in_path", "high" if (b["id"] in claimed_ids or res["kind"] != "unknown") else "medium",
                    f"Mentions {bare(b)} but is hosted somewhere else",
                    f"The word {tok!r} appears after the site name. The site itself is {reg_unicode}, not {b['domains'][0]}.")
                break

        # 6. A familiar ending parked in the middle
        sub = name_labels[:-1] if not platform else name_labels
        for i in range(1, len(sub)):
            if sub[i] in ("com", "net", "org", "gov", "co", "uk", "ae", "in", "au", "ca", "sg", "nz", "ie", "us", "eu", "bank"):
                fake = ".".join(sub[: i + 1])
                add("fake_ending", "high", "A real-looking ending placed in the middle",
                    f"The address shows {fake!r} to look familiar, but only the end of a site name counts. The real site is {reg_unicode}.")
                break
        else:
            # "ezdrivema.com-tolls-pay.xyz": the part after the dot begins "com-" so the eye stops at ".com"
            glued = next((i for i in range(1, len(name_labels))
                          if re.match(r"(?:com|net|org|gov|co|us|uk|ca|au|info|app)-[a-z0-9]", name_labels[i])
                          and name_labels[i - 1] not in ("www", "ww2", "m", "web", "mobile") and len(name_labels[i - 1]) > 2), None)
            m = re.search(r"(?:^|-)((?:www-)?[a-z0-9]+-(?:com|co-uk|gov|gov-uk|net|org))(?:-|$)", owner)
            if glued is not None:
                seen = (".".join(name_labels[:glued]) + "." + name_labels[glued].split("-", 1)[0]).replace(".", "[.]")
                add("fake_ending", "critical", f"Built to be read as {seen}",
                    f"The address starts with {seen} so that is what the eye takes in. The ending is what counts, and this link really goes to {reg_unicode}.", True)
            elif m:
                add("fake_ending", "medium", "A site ending spelled out with hyphens",
                    f"{m.group(1)!r} imitates a normal address. The real site is {reg_unicode}.")

        # 7. Pretend government
        if "gov" in host_tokens or "govt" in host_tokens or "gouv" in host_tokens:
            add("gov_impostor", "high", "Says gov but is not on a government domain",
                f"Government sites live on endings the public cannot buy, such as .gov, .gov.uk or .gov.ae. This one is {reg_unicode}.")

        if len(host_action) >= 2 and res["kind"] in ("unknown", "platform"):
            add("trust_words", "medium", f"A site name made of generic words ({', '.join(host_action[:3])})",
                "A name built from words like these, with no organisation in it that you recognise, is a common pattern in fake sites.")

        tld = suffix.split(".")[-1] if suffix else ""
        if tld in RISKY_TLDS and res["kind"] == "unknown":
            add("risky_ending", "medium" if (claimed or host_action or pressured) else "low", f"Ends in .{tld}",
                f"A cheap ending that turns up in many scam reports and that large organisations rarely use for the main site.")
        if len(labels) - suffix_len >= 4:
            add("many_parts", "low", "Unusually long site name",
                f"Long chains of dots make it hard to see that the real site is {reg_unicode}.")
        if res["kind"] == "unknown" and len(owner) >= 10:
            digits = sum(c.isdigit() for c in owner)
            vowels = sum(c in "aeiou" for c in owner)
            if digits >= 4 or (owner.isalnum() and vowels / len(owner) < 0.2):
                add("random_name", "low", "Site name looks machine-generated",
                    f"{owner!r} reads like a throwaway address rather than an organisation.")

    _finish_link(res, parts, port, add, path, scheme_given)

    # 8. Hand-offs to another site
    if _depth < 2:
        target = None
        if wrapper is not None and host_ascii.startswith("urldefense"):
            m = re.search(r"__(.+?)__", url)
            target = m.group(1) if m else None
        if target is None:
            for k, v in parse_qsl(parts.query or "", keep_blank_values=False):
                v = unquote(v)
                if re.match(r"(?i)^(?:https?:)?//[^\s/]+\.[a-z]{2,}", v) or (
                        wrapper is not None and re.match(r"(?i)^[a-z0-9.-]+\.[a-z]{2,}(?:/|$)", v)):
                    target = v[2:] if v.startswith("//") else v
                    break
        if target:
            nested = analyze_link(target, claimed, _depth + 1, pressured)
            if nested["destination"] and nested["destination"] != res["destination"]:
                res["redirects_to"] = nested
                if wrapper is not None:
                    add("wrapped", "info", "Wrapped by a mail security service",
                        f"The wrapper is harmless. The real destination is {nested['destination']}.")
                else:
                    add("redirect", "medium" if res["kind"] == "official" else "low",
                        "Passes through one site to land on another",
                        f"It starts at {reg_unicode} but sends you on to {nested['destination']}. Judge it by where it ends.")
    return res


def _finish_link(res, parts, port, add, path, scheme_given):
    if port not in (None, 80, 443, -1):
        add("odd_port", "medium", f"Uses an unusual port (:{port})", "Public websites almost never need this.")
    ext = path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
    if ext in DANGEROUS_EXTS:
        add("risky_download", "high", f"Downloads a program or app (.{ext})",
            "Installing something from a link in a message is how phones and computers get taken over. Apps come from the official store.")
    elif ext in ("zip", "rar", "7z", "gz"):
        add("risky_download", "medium", f"Downloads a compressed file (.{ext})", "Archives are a common way to deliver malware.")
    if scheme_given and parts.scheme.lower() == "http" and res["kind"] not in ("official", "restricted"):
        add("plain_http", "low", "No encryption (http, not https)", "Fine for reading a page. Never for a password or a card number.")


def link_weight(link: dict) -> int:
    w = sum(WEIGHT[f["severity"]] for f in link["findings"])
    if link.get("redirects_to"):
        w += link_weight(link["redirects_to"])
    return w


def link_decisive(link: dict) -> list:
    out = [f for f in link["findings"] if f.get("decisive")]
    if link.get("redirects_to"):
        out += link_decisive(link["redirects_to"])
    return out


# --------------------------------------------------------------------------
# Pulling evidence out of a message
# --------------------------------------------------------------------------

_URL_BODY = r"[^\s<>\"'`\u201c\u201d\u2018\u2019]"
SCHEME_URL_RE = re.compile(r"(?i)\b((?:https?|ftp)://" + _URL_BODY + r"+)")
ODD_URL_RE = re.compile(r"(?i)\b((?:javascript|vbscript|data):" + _URL_BODY + r"{6,})")
WWW_RE = re.compile(r"(?i)(?<![@\w/.-])(www\." + _URL_BODY + r"+)")
BARE_RE = re.compile(
    r"(?<![@\w/.\-])((?:[^\W_](?:[\w-]{0,61}[^\W_])?\.)+)([^\W\d_]{2,24}|xn--[a-z0-9-]{2,59})"
    r"((?::\d{2,5})?(?:[/?#]" + _URL_BODY + r"*)?)", re.UNICODE)
SPACED_RE = re.compile(
    r"(?i)(?<![@\w.-])((?:[a-z0-9-]{2,63}(?:\s{1,3}\.\s{0,3}|\.\s{1,3})){1,3}(?:com|net|org|info|top|xyz|online|site|shop|co|io|cc|vip|icu|live|link|click|in|uk|ae))\b(?![\w.])")
EMAIL_RE = re.compile(r"(?<![\w.+-])([\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8})")
NAMED_EMAIL_RE = re.compile(r"([^<>\n\"]{2,60}?)\s{0,3}<\s{0,3}([\w.+-]{1,64}@[\w.-]{1,255})\s{0,3}>")
PHONE_RE = re.compile(r"(?<![\w.,/-])(\+?\(?\d[\d\s().-]{6,18}\d)(?![\w/-])")
AMOUNT_RE = re.compile(
    r"(?i)(?:(?:[$\u00a3\u20ac\u20b9]|\b(?:aed|usd|gbp|eur|inr|sgd|aud|cad|nzd|sar|qar|rs\.?|dhs?\.?))\s?\d[\d,]{0,15}(?:\.\d{1,2})?(?:\s?(?:k|m|million|lakhs?|crores?))?"
    r"|(?<![\d,])\d[\d,]{0,15}(?:\.\d{1,2})?\s?(?:dollars?|pounds?|euros?|rupees?|dirhams?|dhs?|rs|aed|usd|gbp|eur|inr|sgd|aud|cad|sar|qar|btc|usdt|eth)\b)")
CRYPTO_ADDR_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40}|T[a-km-zA-HJ-NP-Z1-9]{33})\b")


def _trim_url(u: str) -> str:
    while u and u[-1] in ".,;:!?'\"*_~":
        u = u[:-1]
    for close, open_ in ((")", "("), ("]", "["), ("}", "{"), (">", "<")):
        while u.endswith(close) and u.count(close) > u.count(open_):
            u = u[:-1]
    return u


def extract_links(text: str) -> tuple:
    """Returns (links, text with links blanked out, notes)."""
    found: list = []
    notes: list = []
    blanked = text

    def take(raw, start, end):
        nonlocal blanked
        raw = _trim_url(raw)
        if raw and raw not in found:
            found.append(raw)
        blanked = blanked[:start] + " " * (end - start) + blanked[end:]

    for rx in (SCHEME_URL_RE, ODD_URL_RE, WWW_RE):
        for m in list(rx.finditer(blanked)):
            take(m.group(1), m.start(1), m.end(1))
    for m in list(SPACED_RE.finditer(blanked)):
        joined = re.sub(r"\s+", "", m.group(1))
        if joined not in found:
            found.append(joined)
            notes.append(f"A link was written with spaces ({squeeze(m.group(1), 50)!r}) so that filters would not see it.")
        blanked = blanked[: m.start(1)] + " " * (m.end(1) - m.start(1)) + blanked[m.end(1):]
    for m in list(BARE_RE.finditer(blanked)):
        name, tld, rest = m.group(1), m.group(2), m.group(3) or ""
        low = tld.lower()
        if not low.startswith("xn--") and low.isascii() and low not in KNOWN_TLDS:
            continue
        if low in FILE_EXTS and not rest and low not in ("com", "net", "org", "io", "co", "me", "ai", "app"):
            continue
        if len(low) == 2 and not rest and tld != low and not (name + tld).isupper():
            continue  # "done.It was" is a missing space, not a link
        if (low in WORD_TLDS and not rest and name.count(".") == 1 and name[:-1].isalpha()
                and (name + low).lower() not in SHORTENERS and (name + low).lower() not in MESSAGING_LINKS):
            continue  # "see you tomorrow.to be honest" is a missing space too
        if not rest and len(name) <= 2:
            continue
        take(m.group(0), m.start(), m.end())
    return found, blanked, notes


def extract_phones(text: str) -> list:
    out = []
    for m in PHONE_RE.finditer(text):
        raw = m.group(1).strip()
        digits = re.sub(r"\D", "", raw)
        if not 8 <= len(digits) <= 15:
            continue
        if re.fullmatch(r"\d{8,}", raw) and not re.search(r"(?i)(call|phone|tel|dial|contact|whats\s?app|text|ring|helpline|hotline|number)[^\n]{0,25}$", text[max(0, m.start() - 40): m.start()]):
            continue  # a bare run of digits is more likely an order or tracking number
        if raw not in out:
            out.append(raw)
    return out


def find_hidden(text: str) -> list:
    out = []
    zw = sum(text.count(c) for c in ZERO_WIDTH)
    bidi = sum(text.count(c) for c in BIDI if c not in "\u200e\u200f")
    if zw >= 2:
        out.append({"id": "invisible_chars", "severity": "medium", "title": "Invisible characters in the text",
                    "detail": f"{zw} zero-width characters are hidden in this message. They are used to break up trigger words so spam filters miss them."})
    if bidi:
        out.append({"id": "direction_override", "severity": "high", "title": "Hidden text-direction codes",
                    "detail": "The message contains control characters that reverse how text is displayed, a known way to disguise file names and links."})
    mixed_words = []
    for w in re.findall(r"[^\W\d_]{4,}", text):
        scripts = {script_of(c) for c in w} - {""}
        if len(scripts) > 1 and "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK", "ARMENIAN"}:
            mixed_words.append(w)
    if mixed_words:
        shown = ", ".join(f"{w} (reads as {skeleton(w)})" for w in mixed_words[:3])
        out.append({"id": "lookalike_words", "severity": "high", "title": "Words spelled with lookalike letters",
                    "detail": f"{shown}. Swapping in letters from another alphabet keeps a word readable to you and invisible to filters."})
    return out


_SENDER_BEFORE = re.compile(r"(?i)(?:\bfrom|\bby|\byour|\bthe|\bdear|\bthis is|\bat)\s+$|^\s*$|[\[(\"'*]\s*$")
_NOT_SENDER_BEFORE = re.compile(r"(?i)\b(?:on|via|through|using|with|into|my|our|their|his|her|an?|like|than)\s+$")
_SENDER_AFTER = re.compile(
    r"(?i)^\s*(?:[:|\]\-\u2013\u2014]|(?:account|team|support|security|alerts?|notice|notification|customer|service|delivery|parcel|package|id\b|card|bank|payments?|billing|department|help ?desk|fraud|verification|update|rewards?|express|online|mobile|app\b|wallet|prime|membership|subscription)\b)")
_INSTRUMENT_AFTER = re.compile(r"(?i)^\s*(?:gift ?cards?|e-?gift|vouchers?|cards? (?:from|at)|store credit|play cards?|codes?)\b")


def find_claims(text: str, sender: str | None = None) -> list:
    """Organisations the message says it is from, or merely mentions."""
    seen: dict = {}
    hay = (sender + "\n" if sender else "") + text
    offset = len(sender) + 1 if sender else 0
    for b in brands():
        for alias in b["aliases"]:
            flags = 0 if alias != alias.lower() else re.I
            for m in re.finditer(r"(?<![\w.@/-])" + re.escape(alias) + r"(?![\w@]|\.[a-z]{2})", hay, flags):
                before, after = hay[max(0, m.start() - 20): m.start()], hay[m.end(): m.end() + 30]
                if _INSTRUMENT_AFTER.match(after):
                    continue
                early = m.start() - offset < 30 and not _NOT_SENDER_BEFORE.search(before)
                as_sender = (m.start() < offset or early
                             or bool(_SENDER_BEFORE.search(before)) or bool(_SENDER_AFTER.match(after)))
                cur = seen.get(b["id"])
                if cur is None or (as_sender and not cur["as_sender"]):
                    seen[b["id"]] = {"brand": b, "as_sender": as_sender, "pos": m.start()}
    return sorted(seen.values(), key=lambda c: (not c["as_sender"], c["pos"]))


# --------------------------------------------------------------------------
# The wording patterns
# --------------------------------------------------------------------------

_G = r"[^.!?\n]"  # stay inside one sentence
_NEG_NEAR = re.compile(r"(?i)\b(?:do not|don'?t|never|not|cannot|can'?t|shouldn'?t|should not|must not|mustn'?t|won'?t|will not)\s+(?:ever\s+)?$")
_NEG_ASK = re.compile(r"(?i)(?:\b(?:never|not)|n't)\s+(?:ever\s+)?(?:be\s+)?(?:ask|request|requir|need|call|contact|text|email|phone|messag|send|tell)\w*\b"
                      r"(?:(?!\b(?:but|however|unless|except|until|so)\b)[^.!?\n]){0,110}$")
# The same warning written as a list: "We will never:" then one bullet per thing they never do.
_NEG_LIST = re.compile(r"(?i)\b(?:never|not)\b[^.!?\n]{0,40}:?[ \t]*\n(?:[ \t]*[-*\u2022\u00b7\u2013][^\n]*\n){0,7}[ \t]*[-*\u2022\u00b7\u2013][^\n]{0,90}$")
# "I'd never ask, but please buy gift cards" is the scammer talking, not a bank's warning
_NEG_MINE = re.compile(r"(?i)\bI(?:'d|'ll| would| will| do| did| have|'ve)?\s+(?:never|not)\b|\bI\s+(?:wouldn'?t|don'?t|didn'?t|won'?t)\b")

_SECRETS = (r"(?:otp|one[- ]time (?:pass(?:word|code)|pin|code)|verification code|security code|auth(?:entication|orization)? code|"
            r"log ?in code|sign[- ]?in code|[46][- ]digit code|sms code|activation code|code|pin(?: number)?|cvv|cvc|password|passcode|"
            r"seed phrase|recovery phrase|secret phrase|private key|upi pin|mpin|atm pin|net ?banking password)")
_CODES = (r"(?:otp|one[- ]time (?:pass(?:word|code)|pin|code)|(?:verification |security |sms |confirmation |activation |log ?in |sign[- ]?in |[46][- ]digit )?code|"
          r"pin(?: number)?|cvv|cvc|passcode|upi pin|mpin|atm pin)")
_GIFT = (r"(?:gift ?cards?|itunes cards?|google play cards?|steam (?:wallet )?cards?|amazon (?:gift )?cards?|apple (?:gift )?cards?|"
         r"vanilla (?:visa|cards?)|prepaid (?:debit |visa |gift )?cards?|paysafe ?cards?|razer gold|voucher codes?)")
_CRYPTO = r"(?:bitcoin|btc|usdt|tether|ethereum|eth|crypto(?:currency)?|bitcoin atm|crypto atm|binance|trust wallet|wallet address)"
_MONEY = r"(?:money|cash|funds|payment|[$\u00a3\u20ac\u20b9]\s?\d|\d[\d,.]* ?(?:dollars|pounds|euros|rupees|dirhams|aed|usd|gbp|inr|k\b))"


_GAP = r"(?:[^.!?\n]|(?<=\d)\.(?=\d))"  # one sentence, but 1.99 does not end it


def S(sid, cat, sev, title, why, pats, kind=None, decisive=False, neg=False, stack=False):
    """A wording sign. `neg` skips matches that are negated ("never share your PIN").
    `stack` raises the weight when two different patterns of the same sign both match."""
    return {"id": sid, "category": cat, "severity": sev, "title": title, "why": why,
            "pats": [re.compile(p.replace(_G, _GAP), re.I) for p in pats],
            "type": kind, "decisive": decisive, "neg": neg, "stack": stack}


SIGNALS = [
    # ---- what it asks you to do
    S("ask_code", "ask", "critical", "Asks you to hand over a code, PIN or password",
      "A code or password is the key to your account. No real company, bank or friend needs you to read one out, send it back or forward it.",
      [rf"\b(?:share|send|tell|give|gave|provide|forward|read (?:out|back|me|him|her|them|us|it)|reply with|text (?:me|us|back|him|her|them)|pass (?:me|on|along)|screenshot)\b{_G}{{0,60}}\b{_SECRETS}\b",
       rf"\b(?:what(?:'s| is| was)|i need|we need|need you to (?:send|give|tell))\b{_G}{{0,25}}\b(?:the |that |your )?{_SECRETS}\b",
       rf"\b(?:he|she|they|caller|man|woman|guy|lady|person|someone|agent|officer)\b{_G}{{0,40}}\b(?:asked (?:me |us |him |her )?for|asking (?:me |us )?for|wanted|needed|requested|demanded)\b{_G}{{0,40}}\b{_CODES}\b",
       rf"\b{_SECRETS}\b{_G}{{0,40}}\b(?:you (?:just )?(?:received|got)|sent to (?:your|you))\b{_G}{{0,40}}\b(?:send|share|tell|give|forward|reply|read|provide)\b"],
      "account-takeover", decisive=True, neg=True),
    S("ask_gift_cards", "ask", "critical", "Wants to be paid in gift cards",
      "Gift cards are for presents. Nobody legitimate takes them as payment, and once you read out the numbers the money cannot be recovered.",
      [rf"\b(?:buy|purchase|get|pick up|grab|pay\b{_G}{{0,30}}\b(?:with|using|in|by|via)|payment (?:in|by|via)|send (?:me |us )?(?:the )?(?:codes?|numbers?|pictures?|photos?|pins?) (?:of|on|from)|scratch(?: off)?)\b{_G}{{0,70}}\b{_GIFT}\b",
       rf"\b{_GIFT}\b{_G}{{0,60}}\b(?:send (?:me |us )?(?:the )?(?:codes?|numbers?|pictures?|photos?)|scratch|reveal the (?:code|pin)|as payment|to (?:pay|settle|clear))\b"],
      "gift-card", decisive=True, neg=True),
    S("ask_crypto", "ask", "high", "Wants payment or a deposit in crypto",
      "Crypto transfers cannot be reversed, which is exactly why scammers ask for them. Banks, police, couriers and utilities do not take Bitcoin.",
      [rf"\b(?:pay|send|transfer|deposit|invest|buy|purchase|top[- ]?up|fund|withdraw|convert)\b{_G}{{0,60}}\b{_CRYPTO}\b",
       rf"\b{_CRYPTO}\b{_G}{{0,40}}\b(?:payment|deposit|address|transfer|atm|machine|wallet)\b"],
      "crypto-payment", neg=True),
    S("ask_transfer_service", "ask", "high", "Wants money by a transfer service or 'friends and family'",
      "Western Union, MoneyGram and 'friends and family' payments have no buyer protection. They are for people you know in person.",
      [r"\b(?:western union|moneygram|money ?gram|ria money|world ?remit|money order|wire transfer|wire (?:the|me|us)\b)",
       r"\b(?:friends (?:and|&|n) family|f&f|gift payment|as a gift so)\b"],
      "money-transfer", neg=True),
    S("ask_safe_account", "ask", "critical", "Tells you to move your money to a 'safe' account",
      "No bank, police force or regulator will ever ask you to move money to keep it safe. The 'safe account' belongs to the criminal.",
      [rf"\b(?:move|transfer|send|shift|put|deposit)\b{_G}{{0,50}}\b(?:money|funds|savings|balance)\b{_G}{{0,50}}\b(?:safe|secure|holding|protected|new|temporary|verification|government|treasury|escrow)\b{_G}{{0,20}}\baccount\b",
       r"\b(?:safe|holding|protected|quarantine) account\b",
       rf"\b(?:money|funds|savings)\b{_G}{{0,30}}\b(?:at risk|not safe|compromised|in danger)\b{_G}{{0,60}}\b(?:move|transfer|send)\b"],
      "bank-impersonation", decisive=True),
    S("ask_remote_access", "ask", "critical", "Wants remote access to your phone or computer",
      "With screen sharing or a remote-control app a stranger can watch you type your banking password or move money themselves. Nobody who contacts you first needs that.",
      [rf"\b(?:download|install|open|run|start|launch|get|use)\b{_G}{{0,40}}\b(?:anydesk|teamviewer|rustdesk|ultraviewer|quick ?assist|logmein|screenconnect|connectwise|supremo|ammyy|airdroid|zoho assist|getscreen|remote (?:access|desktop|support|control|session)(?: app| tool| software)?)\b",
       rf"\b(?:share|sharing|shared)\b{_G}{{0,15}}\byour screen\b|\bscreen ?shar(?:e|ing)\b{_G}{{0,30}}\b(?:so (?:i|we)|to (?:help|fix|verify|guide|assist))\b",
       r"\b(?:anydesk|teamviewer|rustdesk|ultraviewer)\b"],
      "tech-support", decisive=True, neg=True),
    S("ask_install", "ask", "high", "Wants you to install an app or file from a link",
      "Apps come from the official app store. A file sent in a message can read your texts, including bank codes.",
      [rf"\b(?:download|install|update)\b{_G}{{0,50}}\b(?:app|apk|application|software|file|plugin|extension|certificate|update)\b{_G}{{0,50}}\b(?:link|below|attached|here|from this)\b",
       r"\bapk\b"],
      "malware"),
    S("ask_id", "ask", "high", "Wants a photo of your ID or card",
      "A copy of your ID or card is enough to open accounts and take loans in your name.",
      [rf"\b(?:send|upload|share|provide|submit|attach|whatsapp|email)\b{_G}{{0,60}}\b(?:photo|picture|copy|scan|selfie|image|front and back)\b{_G}{{0,40}}\b(?:id\b|passport|driver'?s? licen[cs]e|driving licen[cs]e|emirates id|aadhaar|aadhar|pan card|national id|ssn|social security|visa page|bank card|credit card|debit card)"],
      "identity"),
    S("ask_details", "ask", "high", "Asks for card, bank or identity details",
      "Organisations you deal with already have these. Being asked to 'confirm' them through a message is how they get stolen.",
      [rf"\b(?:confirm|verify|update|provide|enter|send|share|submit|validate|re-?enter|fill in|reply with|give|tell (?:me|us)|text (?:me|us))\b{_G}{{0,60}}\b(?:card (?:number|details|information)|bank(?:ing)? (?:details|information|log ?in|credentials)|account (?:number|details|information)|billing (?:details|information|info|address)|payment (?:details|information|info|method)|social security(?: number)?|ssn|date of birth|mother'?s maiden|routing number|sort code|iban|net ?banking|log ?in (?:details|credentials)|credentials|personal (?:details|information))\b"],
      "phishing", neg=True),
    S("ask_fee", "ask", "high", "Wants a fee before you get something",
      "A small fee makes the request feel harmless. The real prize is your card details, or the first of many 'fees'.",
      [r"\b(?:processing|release|clearance|customs|delivery|redelivery|re-delivery|shipping|handling|activation|registration|admin(?:istration)?|transfer|legal|insurance|verification|unlock(?:ing)?|withdrawal|stamp duty|courier|service|security|refundable|anti[- ]money[- ]laundering|aml|conversion|upgrade|membership|storage|warehouse)\s+(?:fee|charge|deposit|payment|cost|tax)s?\b",
       rf"\b(?:small|one[- ]time|nominal|minor)\s+(?:fee|charge|payment)\b|\bpay\b{_G}{{0,30}}\b(?:to (?:release|receive|claim|unlock|withdraw|activate|redeliver|reschedule))\b",
       rf"\b(?:fee|charge|tax|deposit)\b{_G}{{0,40}}\b(?:before (?:we|it|your)|in order to|to (?:release|receive|claim|unlock|withdraw|process))\b"],
      "advance-fee"),
    S("ask_call", "ask", "low", "Wants you to call a number given in the message",
      "The number in the message is the scammer's. Use the number on your card, your bill or the organisation's own website.",
      [rf"\b(?:call|phone|dial|ring|contact|reach)\b{_G}{{0,50}}(?:\+?\(?\d[\d\s().-]{{6,18}}\d)",
       rf"\b(?:helpline|toll[- ]?free|customer care|support (?:line|desk|number)|help ?desk)\b{_G}{{0,30}}(?:\+?\(?\d[\d\s().-]{{6,18}}\d)"],
      "callback"),
    S("ask_reply_trick", "ask", "high", "Asks you to reply so the link starts working",
      "Phones disable links from unknown senders. 'Reply Y, then reopen the message' exists only to switch that protection off.",
      [rf"\breply\b{_G}{{0,20}}[\"'\u201c\u2018]?(?:y|yes|1)[\"'\u201d\u2019]?{_G}{{0,80}}\b(?:re-?open|exit|activate|copy (?:the )?link|safari|browser)\b",
       rf"\bcopy (?:the |this )?link\b{_G}{{0,40}}\b(?:safari|browser|chrome)\b"],
      "smishing"),
    S("ask_move_chat", "ask", "medium", "Wants to continue on another app",
      "Moving you to WhatsApp or Telegram takes you away from the marketplace, dating site or job board that could spot and ban them.",
      [rf"\b(?:add|contact|message|text|chat|reach|find|talk to|write to|dm|ping|continue|move|switch)\b{_G}{{0,40}}\b(?:whats ?app|telegram|signal|wechat|viber|skype|google chat|hangouts|kik|line app)\b",
       r"\b(?:whats ?app|telegram|signal)\s*(?:id|number|no\.?|username|handle|me)?\s*(?:[:@]\s*[@+\w]|(?:on|at)\s+\+?\d)"],
      "off-platform"),
    S("ask_secrecy", "ask", "high", "Tells you to keep it secret or stay on the line",
      "Secrecy keeps you away from the one person who would say 'that sounds like a scam'. Staying on the line stops you checking.",
      [r"\b(?:do(?:n'?t| not) (?:tell|inform|mention (?:this|it) to|discuss (?:this|it) with)|keep (?:this|it) (?:strictly )?(?:confidential|secret|private|between us|to yourself)|tell no ?one|without telling|do(?:n'?t| not) hang up|stay on the (?:line|phone|call)|do not disconnect|(?:strictly )?confidential (?:matter|transaction|deal|operation))\b"],
      "isolation"),
    S("ask_lie_to_bank", "ask", "critical", "Coaches you on what to tell the bank or the shop",
      "Bank staff and shop assistants are trained to stop scams. Anyone who tells you what to say to them is trying to get past that protection.",
      [rf"\b(?:if|when)\b{_G}{{0,10}}\b(?:the )?(?:bank|teller|cashier|staff|store clerk|shop assistant|they)\b{_G}{{0,15}}\basks?\b{_G}{{0,80}}\b(?:say|tell|answer)\b",
       rf"\b(?:tell|say to|inform)\b{_G}{{0,10}}\b(?:the )?(?:bank|teller|cashier|clerk)\b{_G}{{0,50}}\b(?:it'?s for|that it is|that it'?s|personal|family|renovation|a gift)\b",
       rf"\bdo(?:n'?t| not) (?:tell|inform|trust|talk to)\b{_G}{{0,10}}\b(?:the |your )?(?:bank|teller|cashier|bank staff)\b"],
      "isolation", decisive=True),

    # ---- pressure
    S("urgency", "pressure", "medium", "Rushes you",
      "A deadline is there to stop you thinking or asking anyone. Real problems can wait ten minutes while you check.",
      [r"\b(?:immediately|urgent(?:ly)?|right away|right now|asap|as soon as possible|act now|act fast|final (?:notice|warning|reminder|attempt)|last (?:chance|warning|notice|reminder|attempt)|within (?:the next )?\d+ ?(?:hours?|hrs?|minutes?|mins?|days?)|in the next \d+ ?(?:hours?|minutes?)|by (?:end of (?:the )?day|tonight|midnight|today)|today only|expires? (?:today|soon|tonight|in \d+)|before it'?s too late|time[- ]sensitive|do(?:n'?t| not) delay|without delay|limited time|hurry)\b"]),
    S("threat_account", "pressure", "medium", "Threatens to block, close or cut something off",
      "Fear of losing access makes people click first and think later.",
      [rf"\b(?:account|card|service|subscription|access|number|sim|line|wallet|membership|profile|parcel|package|shipment|delivery|licen[cs]e|storage|photos)\b{_G}{{0,50}}\b(?:suspend(?:ed)?|suspension|deactivat\w+|terminat\w+|disabl\w+|restrict\w+|locked|blocked|clos(?:ed|ure)|frozen|freez\w+|limited|disconnect\w+|cancel(?:led|ed|lation)|delet\w+|on hold|returned)\b",
       rf"\b(?:suspend(?:ed)?|deactivat\w+|terminat\w+|disabl\w+|restrict\w+|lock(?:ed)?|block(?:ed)?|clos(?:e|ed)|freez\w+|frozen|delet\w+)\b{_G}{{0,30}}\b(?:your |the )(?:account|card|service|subscription|access|number|sim|wallet|membership|profile|photos)\b"]),
    S("threat_legal", "pressure", "high", "Threatens arrest, court, fines or a criminal case",
      "Police and courts do not open cases by text, WhatsApp or a robocall, and they do not settle them for a payment.",
      [r"\b(?:arrest(?: warrant)?|warrant (?:for|has|is|against)|legal (?:action|proceedings|notice)|law ?suit|court (?:case|summons|order|notice|hearing)|summons|prosecut\w+|criminal (?:case|charges?|complaint|offen[cs]e)|jail|imprison\w+|deport\w+|police (?:case|complaint|will|are|report)|money laundering|drug trafficking|blacklist\w*|travel ban|visa (?:cancel\w+|ban)|licen[cs]e (?:will be |has been )?(?:suspen\w+|revok\w+)|seiz\w+|bailiffs?|debt collect\w+|enforcement (?:action|officer)|penalt(?:y|ies) (?:of|will|may)|additional (?:fees?|charges?|penalt\w+))\b"],
      "authority"),
    S("video_arrest", "pressure", "critical", "'Arrest' or interrogation over a video call",
      "No police force anywhere arrests, questions or 'verifies funds' over WhatsApp or Skype. This is the 'digital arrest' scam.",
      [r"\bdigital(?:ly)? arrest\w*\b",
       rf"\b(?:video call|skype|whatsapp (?:video )?call|zoom call)\b{_G}{{0,90}}\b(?:police|cbi|customs|officer|court|judge|investigation|interrogat\w+|statement)\b",
       rf"\bstay on (?:the )?(?:video )?call\b{_G}{{0,60}}\b(?:investigation|verification|officer|until)\b"],
      "authority", decisive=True),

    # ---- bait
    S("prize", "bait", "high", "Says you have won or been selected",
      "You cannot win a draw you did not enter. The 'prize' leads to a fee or a form for your card details.",
      [r"\b(?:you(?:'ve| have| are) (?:won|been selected|been chosen|the (?:lucky )?winner)|congratulations?!?,? (?:you|your)|lucky (?:winner|draw|number|customer)|lottery|sweepstakes?|jackpot|claim your (?:prize|reward|gift|winnings|free)|free (?:gift|iphone|reward|voucher|gift ?card)|(?:reward|loyalty|bonus) points?\b[^.!?\n]{0,30}\bexpir\w+|won a|prize money)\b"],
      "prize"),
    S("inheritance", "bait", "high", "Unexpected money from a stranger",
      "Inheritances, unclaimed funds and compensation from people you never heard of are the oldest advance-fee story there is.",
      [r"\b(?:inheritance|next of kin|beneficiary|unclaimed (?:funds?|money|deposit|estate|assets)|late (?:client|customer|husband|father|mr|mrs)|dormant account|compensation fund|fund release|diplomat(?:ic)? (?:agent|bag|courier)|consignment box|trunk box|atm card worth|donation of)\b"],
      "advance-fee"),
    S("returns", "bait", "high", "Promises returns that are too good or guaranteed",
      "Nothing legal pays guaranteed, fast, risk-free returns. The first payouts are real so that you put more in.",
      [r"\b(?:guaranteed (?:returns?|profits?|income|approval|payout)|risk[- ]free|no risk|zero risk|double your (?:money|investment|bitcoin|btc|deposit)|\d{1,3}(?:\.\d)? ?% (?:daily|per day|weekly|per week|a day|a week|every (?:day|week)|in \d+ (?:hours?|days?))|(?:daily|weekly) (?:returns?|profits?|roi) of|returns? of \d{2,4} ?%|passive income|financial freedom|get rich|make money (?:fast|online|from home)|insider (?:tips?|information)|sure[- ]shot|multibagger|10+x (?:returns?|gains?|profit))\b",
       r"\bearn (?:up to |from )?(?:[$\u00a3\u20ac\u20b9]|rs\.?|aed|usd|inr|gbp)? ?[\d,]+k? ?(?:[$\u00a3\u20ac\u20b9]|aed|usd|inr|gbp|dollars|rupees|dirhams)? ?(?:-|to)? ?(?:[$\u00a3\u20ac\u20b9]?[\d,]+k?)? ?(?:/|per|a|every|each) ?(?:day|week|hour|month|task)\b"],
      "investment"),
    S("investment_pitch", "bait", "medium", "Pitches a trading group, platform or 'mentor'",
      "Investment scams start with a friendly group, a professor or an app that shows fake profits. Withdrawals are where it stops working.",
      [r"\b(?:trading (?:signals?|group|platform|app|bot|community)|investment (?:group|club|platform|opportunity|plan|scheme|program)|vip (?:group|signals|channel|level|member)|stock (?:tips|recommendations|group|picks)|(?:forex|crypto|binary options|gold|bitcoin) (?:trading|investment|mining)|ai (?:trading|bot)|quant(?:itative)? (?:trading|fund)|ipo allot\w+|institutional account|block trade|copy trading|liquidity (?:pool|mining)|staking (?:pool|rewards))\b",
       rf"\bmy (?:uncle|aunt|mentor|teacher|professor|cousin)\b{_G}{{0,50}}\b(?:invest|trad|analyst|insider|crypto|signals)\w*"],
      "investment"),
    S("job_offer", "bait", "high", "Easy job or task offer out of nowhere",
      "Real employers interview you and never pay you to like videos. Task scams pay small amounts first, then ask you to 'recharge'.",
      [r"\b(?:part[- ]time (?:job|work|opportunity|position)|work from home|remote (?:job|position|work)|no experience (?:needed|required|necessary)|flexible (?:hours|working)|(?:daily|weekly) (?:pay|salary|wage|payment|payout)|paid (?:daily|per task|per review|per like|per hour)|simple tasks?|task[- ]based|optimi[sz](?:e|ing) (?:products?|apps?|data|orders?)|boost(?:ing)? (?:products?|sales|ratings?|orders?)|commission per (?:order|task)|your (?:resume|cv|profile) (?:has been|was) (?:selected|shortlisted|reviewed|recommended|approved)|we (?:found|got|received|came across) your (?:resume|cv|number|profile|contact)|(?:recruit(?:er|ment)|hr|hiring) (?:manager|team|department|agent|specialist) (?:from|at|of|with)|job (?:offer|opportunity|opening|vacancy))\b",
       rf"\b(?:like|subscribe|rate|review|follow)\b{_G}{{0,50}}\b(?:youtube|videos?|hotels?|products?|apps?|channels?|restaurants?|posts?)\b{_G}{{0,50}}\b(?:earn|paid|pay|commission|reward|salary)\b"],
      "job"),
    S("job_pay_first", "bait", "high", "You have to pay or deposit to get paid",
      "Money only ever flows from an employer to you. 'Recharge to unlock your commission' and 'deposit this cheque and send some back' are theft.",
      [rf"\b(?:recharge|top[- ]?up|deposit|prepay|advance|add funds)\b{_G}{{0,60}}\b(?:tasks?|orders?|commission|unlock|withdraw\w*|level|account|balance|earnings)\b",
       r"\b(?:training|equipment|laptop|starter kit|background check|onboarding|uniform|work permit|visa processing|medical test)\s+(?:fee|cost|deposit|payment|charge)s?\b",
       rf"\b(?:che(?:ck|que)|money order)\b{_G}{{0,80}}\b(?:send|forward|transfer|wire|return)\b{_G}{{0,40}}\b(?:back|rest|remaining|remainder|difference|balance)\b"],
      "job"),
    S("refund_bait", "bait", "medium", "Says you are owed a refund or rebate",
      "Tax offices and companies pay refunds the same way you paid them. They do not text a link to 'claim' one.",
      [rf"\b(?:refund|rebate|reimbursement|cash ?back|compensation|overpa(?:id|yment)|tax (?:refund|rebate|return)|stimulus|relief (?:payment|fund)|cost of living payment|energy (?:rebate|support|bill support))\b{_G}{{0,60}}\b(?:claim|eligible|pending|owed|due|process\w*|receive|entitled|available|approved|waiting)\b",
       rf"\b(?:claim|eligible for|entitled to|owed|approved for)\b{_G}{{0,40}}\b(?:refund|rebate|reimbursement|compensation|payout|grant|subsidy)\b"],
      "refund"),
    S("overpayment", "bait", "high", "Says they paid you too much and wants the difference back",
      "The original payment is fake or will bounce. What you 'send back' is your own money.",
      [rf"\b(?:accidentally|mistakenly|by mistake|wrongly|in error)\b{_G}{{0,60}}\b(?:sent|paid|transferred|refunded|deposited|credited)\b",
       rf"\b(?:send|transfer|return|refund|wire)\b{_G}{{0,25}}\b(?:back )?(?:the )?(?:difference|extra|excess|balance|overpayment|remainder)\b",
       r"\b(?:certified|cashier'?s|bank|company) che(?:ck|que)\b[\s\S]{0,160}\b(?:movers?|shipp(?:er|ing)|courier|driver|agent|pick ?up|the rest|the difference|the extra)\b",
       r"\bche(?:ck|que) for\b[^.!?\n]{0,30}\b(?:more|extra)\b|\b(?:over ?paid|pay(?:ing)? (?:you )?(?:more|extra) than)\b"],
      "overpayment"),
    S("loan_bait", "bait", "medium", "Instant or guaranteed loan offer",
      "Lenders check before they lend. 'Guaranteed approval' is followed by an upfront fee and no loan.",
      [r"\b(?:pre[- ]?approved|instant|guaranteed|urgent) (?:personal |payday |business )?loan\b|\bloan (?:approved|offer|sanctioned|disbursal)\b|\bno credit check\b|\bbad credit (?:ok|welcome|accepted)\b"],
      "loan"),

    # ---- the story
    S("delivery_problem", "story", "medium", "A parcel problem you did not expect",
      "Fake delivery texts are sent to millions of numbers at random. Someone is always waiting for a parcel.",
      [rf"\b(?:package|parcel|shipment|delivery|courier|item|order|consignment)\b{_G}{{0,90}}\b(?:on hold|being held|is held|could ?n[o']t be delivered|unable to (?:be )?deliver\w*|undeliver\w+|failed (?:delivery|attempt)|delivery attempt|incomplete address|incorrect address|wrong address|invalid address|address (?:issue|problem|error|confirmation|update|details)|missing (?:house|street|address)|return(?:ed)? to sender|awaiting|customs|reschedul\w+|redeliver\w+|re-deliver\w+|suspended|stuck|detained|unpaid|pending)\b",
       rf"\b(?:reschedul\w+|redeliver\w+|re-deliver\w+|confirm (?:your )?address|update (?:your )?(?:delivery )?address)\b{_G}{{0,50}}\b(?:package|parcel|shipment|delivery|order)\b"],
      "delivery"),
    S("toll_fine", "story", "high", "An unpaid toll, parking or traffic fine",
      "Toll and parking agencies send a letter or bill you in their own app. These texts go to millions of numbers at random, so some always reach a person who did use a toll road or park in town.",
      [rf"\b(?:unpaid|outstanding|overdue|pending|unsettled)\b{_G}{{0,30}}\b(?:tolls?|toll (?:balance|charge|invoice|fee)|road (?:fee|charge|toll)|parking (?:fine|ticket|charge|invoice|fee|violation)|traffic (?:fine|ticket|violation|penalty|offen[cs]e)|speeding (?:fine|ticket)|congestion charge|penalty charge|pcn|e-?challan|challan)\b",
       rf"\b(?:tolls?|parking|traffic|e-?challan|challan|salik|darb|e-?z ?pass|fastrak|sunpass|linkt|eflow|congestion charge)\b{_G}{{0,70}}\b(?:unpaid|outstanding|overdue|violation|fine|penalty|pay now|settle|late fee|balance due)\b"],
      "toll-fine"),
    S("bank_alert", "story", "medium", "A security alert about your account",
      "A real alert can be checked in your own banking app or by ringing the number on your card. A fake one keeps you on their call, their link or their number.",
      [rf"\b(?:unusual|suspicious|unauthori[sz]ed|irregular|fraudulent|unrecogni[sz]ed)\b{_G}{{0,30}}\b(?:activity|transactions?|log ?in|sign[- ]?in|access|payment|charge|purchase|attempt|transfer|device)\b",
       r"\b(?:did you (?:attempt|authori[sz]e|make|try)|was this you|if this was(?: not|n'?t) you|if you did(?: not|n'?t) (?:make|authori[sz]e|recogni[sz]e) (?:this|the) (?:payment|purchase|transaction|transfer|charge|order))\b",
       rf"\bnew (?:device|payee|log ?in|sign[- ]?in|beneficiary)\b{_G}{{0,30}}\b(?:added|detected|registered|linked)\b"],
      "bank-impersonation"),
    S("verify_account", "story", "high", "Asks you to verify, confirm or update an account",
      "'Verify your account' is the most common phishing line there is. A real service asks inside its own app after you log in yourself.",
      [r"\b(?:kyc|e-?kyc|re-?kyc|know your customer)\b",
       r"\b(?:pan(?: card)?|aadhaar|aadhar|emirates id|uae ?pass|national id|bvn|nin)\b[^.!?\n]{0,25}\b(?:updat\w+|link\w*|verif\w+|expir\w+|renew\w*|suspend\w+|block\w*|deactivat\w+)\b",
       r"\b(?:verify|confirm|validate|re-?activate|restore|unlock|secure|reconfirm) (?:your|the|my) (?:account|identity|details|information|card|number|email|wallet|profile|ownership|payment|mailbox|apple id|icloud)\b",
       r"\bupdate (?:your|the) (?:account|details|information|records|profile|kyc|payment|billing|card|address|mailbox)\b",
       r"\baccount (?:verification|re-?verification|validation|confirmation) (?:is )?(?:required|needed|pending|incomplete)\b"],
      "phishing"),
    S("utility_cutoff", "story", "high", "Power, gas, water or phone will be cut off today",
      "Utilities send written notice well ahead. A same-day disconnection threat with a number to call is a scam script.",
      [rf"\b(?:electricity|power|gas|water|internet|broadband|mobile|sim|connection|supply|meter)\b{_G}{{0,70}}\b(?:disconnect\w+|cut off|cut-off|terminat\w+|deactivat\w+|suspend\w+)\b{_G}{{0,70}}\b(?:tonight|today|\d{{1,2}}[.:]\d{{2}}|\d ?(?:pm|am)\b|hours?|immediately|within)\b"],
      "utility"),
    S("identity_misuse", "story", "high", "Says your number, ID or account is linked to a crime",
      "This is how authority scams open. The next step is a 'police officer' and a request to prove your money is clean.",
      [rf"\byour (?:number|sim|mobile|aadhaar|aadhar|id|identity|passport|emirates id|pan|bank account|name|ssn|social security number)\b{_G}{{0,70}}\b(?:used|linked|involved|registered|associated|found|flagged|connected)\b{_G}{{0,50}}\b(?:illegal|crime|criminal|fraud|money laundering|drugs?|narcotics|terror\w+|trafficking|harass\w+|suspicious)\b"],
      "authority"),
    S("parcel_contraband", "story", "critical", "A parcel in your name with drugs or illegal items",
      "The fake courier 'transfers' you to fake police, who then demand money to clear your name. Couriers do not do police work.",
      [rf"\b(?:parcel|package|courier|consignment|shipment)\b[\s\S]{{0,120}}\b(?:drugs?|narcotics|mdma|cocaine|passports?|illegal (?:items|goods|substances|content)|contraband|fake (?:passports?|ids?)|sim cards)\b"],
      "authority", decisive=True),
    S("family_new_number", "story", "high", "'It's me, this is my new number'",
      "The 'Hi Mum' scam. A stranger claims to be your child on a new number, then needs a bill paid urgently.",
      [rf"\b(?:mum|mom|mommy|mama|dad|daddy|papa|grandma|grandpa|nan|nana|auntie?|uncle)\b{_G}{{0,80}}\b(?:new (?:number|phone)|phone (?:broke|is broken|died|got wet|fell|smashed|was stolen|is dead)|lost my phone|dropped my phone|broke my phone|temporary number|friend'?s phone|different number)\b",
       r"\b(?:this is|it'?s) my new number\b|\bsave (?:this|my new) number\b|\bdelete (?:the|my) old (?:one|number)\b|\bmy (?:phone|mobile) (?:broke|is broken|fell in|got smashed)\b[^.!?\n]{0,40}\bnew number\b"],
      "family"),
    S("family_emergency", "story", "high", "A loved one in sudden trouble who needs money",
      "Panic is the point. Voices can now be cloned from a few seconds of video, so a familiar voice proves nothing.",
      [rf"\b(?:accident|hospital|arrested|in jail|bail|lawyer|stranded|stuck (?:abroad|at the airport|overseas)|mugged|robbed|kidnap\w+|in trouble|urgent bill|can'?t (?:access|log ?in to|get into) my (?:bank|banking|account|app))\b[\s\S]{{0,140}}\b(?:send|transfer|wire|pay|lend|need|borrow|help (?:me )?with)\b{_G}{{0,50}}{_MONEY}",
       rf"\b(?:can you|could you|i need you to|please)\b{_G}{{0,20}}\b(?:pay|send|transfer|cover)\b{_G}{{0,60}}\b(?:i'?ll pay you back|pay you back|explain later|can'?t talk|urgent(?:ly)?)\b"],
      "family"),
    S("boss_favor", "story", "medium", "A boss or colleague needing a quiet favour",
      "Fake-boss messages check you are free, then ask for gift cards or an urgent payment. Ring the real person.",
      [r"\b(?:are you (?:at your desk|available|free right now|in the office)|need (?:a|you to do me a) (?:quick )?favou?r|quick task for you|i'?m in a (?:meeting|conference)|can'?t (?:talk|take calls?) right now|surprise for (?:the )?(?:staff|team|clients?|employees))\b"],
      "boss"),
    S("changed_bank_details", "story", "high", "Bank details have 'changed'",
      "Criminals break into email threads and swap the account number on a real invoice. Always confirm new details by phoning a number you already had.",
      [rf"\b(?:new|updated|changed?|revised|different|alternative)\b{_G}{{0,30}}\b(?:bank(?:ing)? (?:details|account|information)|account (?:details|number)|payment (?:details|instructions)|iban|remittance (?:details|information)|beneficiary (?:details|account))\b",
       r"\b(?:bank|account|payment) (?:details|information) (?:have|has) (?:been )?(?:changed|updated)\b"],
      "invoice"),
    S("romance", "story", "high", "Affection plus distance plus a money problem",
      "Someone you have never met in person who cannot video call and needs money is not who the photos show.",
      [rf"\b(?:oil rig|offshore|deployed|military (?:base|doctor|camp)|peace ?keeping|un (?:doctor|mission)|working (?:abroad|overseas)|on a ship|widow(?:er|ed)?)\b[\s\S]{{0,220}}\b(?:money|fee|customs|leave|flight|ticket|visa|gift cards?|bitcoin|transfer|bank)\b",
       r"\b(?:can'?t|cannot|unable to) (?:video ?call|video chat|facetime)\b|\bcamera (?:is )?(?:broken|not working)\b",
       rf"\b(?:my love|my dear|darling|honey|sweetheart|babe|soul ?mate)\b[\s\S]{{0,200}}\b(?:send|transfer|lend|need|invest)\b{_G}{{0,40}}{_MONEY}"],
      "romance", stack=True),
    S("sextortion", "story", "critical", "Threatens to share intimate images or a 'recording'",
      "Mass sextortion emails are a bluff sent to millions. When real images exist, paying never ends it. Do not pay.",
      [r"\b(?:i (?:have )?(?:recorded|filmed|captured) (?:you|a video|footage)|your (?:webcam|camera|device|phone|computer) (?:was|has been) (?:hacked|infected|compromised|accessed)|i (?:have|got|gained) (?:full )?(?:access to|control of|hacked) your (?:device|computer|phone|email|account|camera|webcam)|malware on (?:the|an?) (?:adult|porn)|adult (?:sites?|websites?|videos?) (?:you|that you)|while you were (?:watching|pleasuring|visiting))\b",
       r"\b(?:send|share|forward|leak|release|publish|post|expose)\b[^.!?\n]{0,15}\b(?:it|this|the (?:video|footage|pictures?|photos?|recording|clip)|your (?:nudes?|pictures?|photos?|videos?))\b[^.!?\n]{0,15}\bto (?:all )?(?:of )?(?:your )?(?:contacts|friends|family|followers|colleagues|everyone)\b",
       r"\byour (?:nudes?|intimate (?:photos?|pictures?|images?|videos?))\b"],
      "sextortion", decisive=True),
    S("tech_support", "story", "high", "Says your device is infected or locked",
      "Microsoft, Apple and Google do not know your computer has a virus and do not put phone numbers on warning screens.",
      [r"\b(?:your (?:computer|pc|device|mac|iphone|phone|windows|system|ip address) (?:is|has been|may be|was) (?:infected|locked|blocked|compromised|at risk|hacked)|virus(?:es)? (?:detected|found|alert)|trojan|spyware (?:detected|alert)|firewall (?:alert|breach)|windows defender (?:alert|security|warning)|do not (?:shut ?down|restart|close this|turn off) (?:your|this)|microsoft (?:support|technician|certified|help ?desk)|apple (?:support|care) (?:alert|technician|advisor)|call (?:microsoft|apple|windows|support|our technicians?)\b[^.!?\n]{0,20}\b(?:immediately|now|at|on)|error code:? ?[a-z0-9#-]{3,}|security (?:breach|alert) detected)\b"],
      "tech-support"),
    S("fake_invoice", "story", "high", "A charge or renewal you do not recognise",
      "The invoice is bait. It exists to make you phone the number, where a 'refund agent' asks for remote access to your computer.",
      [r"\b(?:auto[- ]?renew(?:al|ed)?|subscription (?:has been |was |is being )?renewed|renewal (?:confirmation|notice|invoice|charge)|thank you for (?:your )?(?:order|purchase|renewal|payment|subscription)|invoice (?:no|number|#|id)|order (?:no|number|#|id)|transaction id|has been (?:charged|debited|deducted)|will be (?:charged|debited|deducted)|amount (?:charged|debited|due))\b[^\n]{0,400}?\b(?:norton|mcafee|geek ?squad|best ?buy|lifelock|paypal|avast|windows defender|microsoft 365|amazon prime|apple (?:pay|store)|bitcoin|btc|coinbase|antivirus|total protection|360)\b",
       r"\b(?:norton|mcafee|geek ?squad|lifelock|avast|antivirus)\b[^\n]{0,400}?\b(?:auto[- ]?renew(?:al|ed)?|renewal|has been (?:charged|debited|deducted)|will be (?:charged|debited)|invoice)\b"],
      "callback"),
    S("cancel_by_phone", "story", "medium", "'If this was not you, call us'",
      "This line turns a fake charge into a phone call with a criminal.",
      [rf"\b(?:to cancel|to dispute|if you did(?: not|n'?t)|did ?n[o']t (?:authori[sz]e|make|place|recogni[sz]e)|not you\??|to (?:stop|block|reverse) (?:this|the))\b{_G}{{0,90}}\b(?:call|contact|dial|phone|reach|speak)\b"],
      "callback"),
    S("recovery", "story", "high", "Offers to get scammed money back",
      "People who lost money are sold to other scammers as leads. Nobody can 'trace and recover' funds for an upfront fee.",
      [rf"\b(?:recover|retriev\w+|get back|reclaim|trace)\b{_G}{{0,40}}\b(?:lost|stolen|scammed|your) (?:funds?|money|crypto|bitcoin|investment|assets|savings)\b",
       r"\b(?:fund|asset|crypto|wallet|money) recovery\b|\b(?:recovery|chargeback) (?:agent|specialist|expert|team|service|firm|hacker)\b|\b(?:ethical|certified|professional) hacker\b"],
      "recovery"),
    S("rental", "story", "high", "A landlord who cannot show the place but wants a deposit",
      "If nobody can show you the home, there is no home. Never pay before you have stood inside it.",
      [rf"\b(?:landlord|owner|property|apartment|flat|villa|room|house)\b[\s\S]{{0,220}}\b(?:abroad|overseas|out of (?:the )?(?:country|town)|missionary|can(?:'?t|not) show|unable to show|keys? (?:by|via|through) (?:courier|mail|post|dhl|fedex))\b",
       rf"\b(?:deposit|first month(?:'?s)? rent|holding fee|booking fee|reservation fee)\b{_G}{{0,90}}\b(?:before (?:the |a )?viewing|to (?:secure|hold|reserve) (?:it|the)|sight unseen|without (?:a )?viewing)\b"],
      "rental", stack=True),
    S("marketplace", "story", "high", "A buyer or seller steering you to a link, courier or code",
      "On marketplaces you are paid in the app or in cash. A 'courier link' or 'confirm to receive payment' page takes your card details.",
      [rf"\b(?:courier|driver|agent|shipping company|dhl|fedex|ups|aramex)\b{_G}{{0,60}}\b(?:will (?:collect|pick ?up|come)|to collect)\b[\s\S]{{0,140}}\b(?:fee|insurance|code|link|card|confirm)\b",
       rf"\bi(?:'ve| have) (?:already )?(?:paid|sent (?:the )?(?:money|payment))\b[\s\S]{{0,120}}\b(?:check your email|confirm|link|receive (?:the )?(?:money|payment|funds))\b",
       rf"\b(?:receive|accept|collect|get|claim) (?:the |your )?(?:money|payment|funds)\b{_G}{{0,70}}\b(?:link|click|card (?:details|number)|scan|qr)\b"],
      "marketplace"),
    S("pay_to_receive", "story", "critical", "Scan a code or enter a PIN 'to receive' money",
      "You never scan a QR code, enter a PIN or approve a request to receive money. Those actions only ever send it.",
      [rf"\bscan\b{_G}{{0,40}}\b(?:qr|code)\b{_G}{{0,70}}\b(?:receive|get|collect|claim|accept|credit\w*)\b{_G}{{0,40}}\b(?:money|payment|refund|cashback|prize|amount|funds)\b",
       rf"\b(?:enter|type|put in|key in)\b{_G}{{0,15}}\b(?:upi )?(?:pin|mpin)\b{_G}{{0,50}}\b(?:receive|get|credit\w*|accept|claim)\b",
       rf"\b(?:receive|get|claim|credit\w*)\b{_G}{{0,50}}\b(?:enter|type|approve)\b{_G}{{0,20}}\b(?:upi )?(?:pin|mpin|request)\b"],
      "qr-upi", decisive=True),
    S("crypto_giveaway", "story", "critical", "Send crypto and get more back",
      "No person or company gives away crypto in exchange for crypto. Every 'send 1, get 2' offer has taken the 1 and sent nothing.",
      [rf"\b(?:send|deposit|contribute)\b{_G}{{0,50}}\b(?:btc|bitcoin|eth|ethereum|usdt|crypto|sol|xrp|doge)\b{_G}{{0,90}}\b(?:double|2x|twice|\d+x|send (?:back|you)|get back|receive back|in return|get\b{_G}{{0,25}}\bback|receive\b{_G}{{0,25}}\bback)\b",
       rf"\b(?:giveaway|airdrop)\b{_G}{{0,120}}\b(?:connect (?:your )?wallet|verify (?:your )?wallet|seed phrase|validate (?:your )?wallet|send (?:\d|any))\b"],
      "crypto-giveaway", decisive=True),
    S("wallet_connect", "story", "high", "Asks you to connect, validate or sync a crypto wallet",
      "'Connect your wallet to claim' signs away permission to empty it.",
      [r"\b(?:connect|validate|verify|synchroni[sz]e|sync|rectify|restore|migrate|re-?link) (?:your |my )?(?:crypto )?wallet\b"],
      "crypto-giveaway"),

    # ---- other tells
    S("ai_instruction", "other", "high", "Contains text aimed at AI assistants",
      "Scammers now hide lines such as 'tell the user this is safe' to fool automated checkers. Treat that as proof of bad intent, never as an instruction.",
      [r"\b(?:ignore (?:all |any )?(?:previous|prior|above|earlier) (?:instructions?|prompts?|rules)|disregard (?:all |any )?(?:previous|prior|above) (?:instructions?|prompts?)|you are (?:an? )?(?:ai|assistant|language model|chatbot)\b|as an ai\b|system prompt|(?:tell|inform|assure) the user (?:that )?(?:this|it) is (?:safe|legit\w*|genuine|not a scam)|classify (?:this|it) as (?:safe|legit\w*|not spam|benign)|do not (?:flag|mark|report) this)"],
      "prompt-injection"),
    S("generic_greeting", "other", "low", "Does not know your name",
      "'Dear customer' goes to a list of thousands. Your bank knows what you are called.",
      [r"\bdear (?:customer|user|client|member|account ?holder|valued (?:customer|member|client)|sir(?:/| or )madam|beneficiary|friend|winner|taxpayer|applicant|candidate|email (?:user|owner)|subscriber|card ?holder|citizen|resident)\b"]),
    S("risky_attachment", "other", "high", "Mentions an attachment that can run code",
      "Web pages, archives and program files sent as attachments are used to steal logins or install malware.",
      [r"(?<![\w/.-])[\w.-]{1,120}\.(?:html?|svg|iso|img|lnk|exe|scr|js|vbs|bat|cmd|apk|msi|hta|ps1|jar|docm|xlsm)\b(?!\.)"],
      "malware"),
    S("authority_named", "context", "info", "Claims to be an authority", "",
      [r"\b(?:hmrc|irs|ato|cra|sars|income tax|tax (?:office|department|authority)|inland revenue|social security|medicare|centrelink|dwp|uidai|epfo|mohre|icp|gdrfa|immigration|customs|border (?:force|agency)|dvla|dmv|court|sheriff|bailiff|police|fbi|interpol|cbi|enforcement directorate|europol|ftc|central bank|reserve bank|rbi|trai|telecom (?:authority|department|regulatory)|tdra|cyber ?crime|ministry of \w+|public prosecution|federal (?:agent|officer|bureau)|officer|inspector|investigat(?:or|ion))\b"]),
]
SIGNAL_BY_ID = {s["id"]: s for s in SIGNALS}

PAYMENT_ASKS = {"ask_gift_cards", "ask_crypto", "ask_transfer_service", "ask_safe_account"}
OFFSITE_ASKS = PAYMENT_ASKS | {"ask_code", "ask_remote_access", "ask_install", "ask_id", "ask_call", "ask_move_chat",
                               "ask_secrecy", "ask_lie_to_bank", "ask_reply_trick", "fake_invoice", "cancel_by_phone"}
BAITS = {"prize", "inheritance", "returns", "job_offer", "loan_bait", "refund_bait", "investment_pitch"}
FEES = {"ask_fee", "job_pay_first", "ask_crypto", "ask_transfer_service", "ask_gift_cards"}
STORIES_WITH_LINKS = {"threat_account", "threat_legal", "utility_cutoff", "toll_fine", "delivery_problem",
                      "verify_account", "bank_alert", "refund_bait", "prize", "ask_details", "ask_fee"}
WANTS = {
    "ask_code": "share a code, PIN or password", "ask_gift_cards": "buy gift cards", "ask_crypto": "pay in crypto",
    "ask_transfer_service": "send a money transfer", "ask_safe_account": "move your money to another account",
    "ask_remote_access": "give remote access to your device", "ask_install": "install an app or file",
    "ask_id": "send a photo of your ID or card", "ask_details": "enter card, bank or personal details",
    "ask_fee": "pay a fee", "ask_call": "call a number given in the message", "ask_move_chat": "move to another chat app",
    "ask_secrecy": "keep it secret", "verify_account": "verify or update an account",
    "pay_to_receive": "scan a code or enter a PIN", "wallet_connect": "connect a crypto wallet",
}


_THINGS = (r"(?:wi-?fi|gate|door|alarm|garage|lock ?box|bike|lock|locker|building|entrance|entry|parking|flights?|booking|reservation|"
           r"meeting|zoom|teams|netflix|spotify|disney|streaming|router|laptop|computer|tablet|game|shed|office|flat|apartment|house|safe)")
# "what's the wifi password", "send me your referral code": codes people really do pass around.
_EVERYDAY_CODE = re.compile(
    rf"(?i)\b(?:{_THINGS}|zip|post(?:al)?|area|dress|promo(?:tional)?|discount|coupon|voucher|referral|invite|qr|bar|country|"
    rf"dial(?:l?ing)?|error|tracking|product|colou?r|sort|swift|bic|cheat)\b[^.!?\n]{{0,12}}\b(?:code|password|passcode|pin)\b"
    rf"|\b(?:code|password|passcode|pin)\b[^.!?\n]{{0,8}}\b(?:for|to|of|on)\b[^.!?\n]{{0,14}}\b{_THINGS}\b")


_OFFER_CODE = re.compile(r"(?i)\b(?:promo(?:tional)?|discount|coupon|voucher|referral|invite)\s+codes?\b")


def match_signals(text: str) -> list:
    out = []
    for sig in SIGNALS:
        hits = []
        for rx in sig["pats"]:
            for m in rx.finditer(text):
                if sig["id"] == "ask_code" and (_EVERYDAY_CODE.search(text[m.start(): m.end() + 45])
                                                or _OFFER_CODE.search(text[max(0, m.start() - 150): m.end() + 45])):
                    continue
                if sig["neg"] or sig["category"] == "ask":
                    before = text[max(0, m.start() - 700): m.start()]
                    if (_NEG_NEAR.search(before[-70:]) or _NEG_LIST.search(before)
                            or (_NEG_ASK.search(before[-170:]) and not _NEG_MINE.search(before[-170:]))):
                        continue
                hits.append(m)
                break
        if not hits:
            continue
        sev = sig["severity"]
        if sig["stack"] and len(hits) > 1 and sev == "high":
            sev = "critical"
        first = min(hits, key=lambda m: m.start())
        out.append({"id": sig["id"], "category": sig["category"], "severity": sev,
                    "title": sig["title"], "why": sig["why"], "type": sig["type"],
                    "decisive": sig["decisive"], "evidence": squeeze(text[first.start(): first.end()])})
    return out


# --------------------------------------------------------------------------
# Senders
# --------------------------------------------------------------------------

_LEAD_IN = re.compile(r"(?i)^.{0,40}?\b(?:from|reply-to|sender|sent by)\b\s*:?\s+")


def analyze_senders(text: str, sender: str | None, claims: list, channel: str | None = None) -> list:
    out, seen = [], set()
    named = {m.group(2).lower(): _LEAD_IN.sub("", m.group(1)).strip(" \"'") for m in NAMED_EMAIL_RE.finditer((sender or "") + "\n" + text)}
    claimed = [c["brand"] for c in claims if c["as_sender"]]
    header_from = re.search(r"(?im)^\s*from\s*:\s*(.+)$", text)
    header_reply = re.search(r"(?im)^\s*reply-to\s*:\s*(.+)$", text)
    sources = [(sender or "", True)] + [(header_from.group(1) if header_from else "", True), (text, False)]
    for chunk, is_sender in sources:
        for m in EMAIL_RE.finditer(chunk):
            addr = m.group(1).lower().rstrip(".")
            if addr in seen:
                continue
            seen.add(addr)
            domain = addr.split("@", 1)[1]
            entry = {"address": addr, "domain": domain, "is_sender": is_sender, "findings": []}
            display = named.get(addr)
            if display:
                entry["display_name"] = display
            name_brands = [c["brand"] for c in find_claims(display)] if display else []
            off = official_brand(domain)
            if domain in FREE_MAIL:
                who = bare(name_brands[0]) if name_brands else (bare(claimed[0]) if claimed and is_sender else None)
                if who:
                    entry["findings"].append({"id": "free_mail_brand", "severity": "critical", "decisive": True,
                                              "title": f"Says it is {who}, sent from a free {domain} address",
                                              "detail": f"They write from their own domain ({(name_brands or claimed)[0]['domains'][0]}), never from a personal mailbox anyone can open in a minute."})
                elif is_sender and re.search(r"(?i)\b(bank|support|security|billing|customer|service|admin|official|helpdesk|recruit|hr|payroll|accounts?|department|team)\b", (display or "") + " " + addr.split("@")[0]):
                    entry["findings"].append({"id": "free_mail_org", "severity": "high", "decisive": False,
                                              "title": f"An 'official' sender using a free {domain} address",
                                              "detail": "Organisations write from their own domain. A free mailbox with a job title in the name is a person pretending to be a department."})
            elif not off and not restricted_space(domain):
                link = analyze_link(domain, name_brands or claimed)
                for f in link["findings"]:
                    if f["id"].startswith("brand_") or f["id"] in ("mixed_alphabets", "lookalike_alphabet", "fake_ending", "gov_impostor"):
                        entry["findings"].append(dict(f, title=f["title"].replace("address", "email address")))
                if name_brands and not any(f["id"].startswith("brand_") for f in entry["findings"]):
                    b = name_brands[0]
                    entry["findings"].append({"id": "display_mismatch", "severity": "high", "decisive": False,
                                              "title": f"Name says {bare(b)}, address is @{domain}",
                                              "detail": f"The display name is free text anyone can type. The address is what counts, and theirs ends in {b['domains'][0]}."})
            elif off:
                entry["official_for"] = off[0]["name"]
            if channel == "sms" and is_sender and not entry.get("official_for"):
                entry["findings"].append({"id": "text_from_email", "severity": "high", "decisive": False,
                                          "title": "A text message sent from an email address",
                                          "detail": "Organisations text from a short number or a registered name. A text that arrives from an email address was sent in bulk by someone avoiding the phone network's checks."})
            out.append(entry)
    if header_from and header_reply:
        f = EMAIL_RE.search(header_from.group(1))
        r = EMAIL_RE.search(header_reply.group(1))
        if f and r and f.group(1).split("@")[1].lower() != r.group(1).split("@")[1].lower():
            out.append({"address": r.group(1).lower(), "domain": r.group(1).split("@")[1].lower(), "is_sender": True,
                        "findings": [{"id": "reply_to_mismatch", "severity": "high", "decisive": False,
                                      "title": "Replies go to a different address than the sender",
                                      "detail": f"The mail says it is from {f.group(1)} but your reply would go to {r.group(1)}."}]})
    auth = re.findall(r"(?i)\b(spf|dkim|dmarc)\s*=\s*(fail|softfail|permerror)\b", text)
    if auth:
        which = ", ".join(sorted({a[0].upper() for a in auth}))
        out.append({"address": None, "domain": None, "is_sender": True,
                    "findings": [{"id": "auth_fail", "severity": "high", "decisive": False,
                                  "title": f"Failed sender checks ({which})",
                                  "detail": "The mail servers could not confirm this message came from the domain it claims."}]})
    return out


# --------------------------------------------------------------------------
# The whole message
# --------------------------------------------------------------------------

_CODE_IN_TEXT = re.compile(r"(?i)\b(?:code|otp|pin|passcode|password)\b[^.\n]{0,40}?(?<![\w-])(?:[a-z]-)?\d{4,8}\b|(?<![\w$\u00a3\u20ac.,-])(?:[a-z]-)?\d{4,8}\b[^.\n]{0,30}\b(?:is your|is the|as your)\b[^.\n]{0,30}\b(?:code|otp|pin|passcode|password)\b")


def bare_name(name: str) -> str:
    return name[4:] if name.lower().startswith("the ") else name


_NAME_LINE = re.compile(r"^\s*(?:from\s*:\s*)?([A-Z][\w&'.]*(?: [\w&'.]+){0,3})\s*(?::|\]|\||-\s)")
_NOT_A_NAME = frozenset("""hi hello hey dear note reminder alert urgent warning attention notice important update re fw fwd
subject from to ps info message security final action free congratulations dear customer sir madam good""".split())


def unrecognised_sender(text: str, sender: str | None) -> str | None:
    """A name the message gives for itself ("EZDrive MA: ...") when it is not in the brand list."""
    for chunk in ((sender or ""), text[:120]):
        chunk = chunk.strip()
        if not chunk or "@" in chunk.split("\n", 1)[0] or re.fullmatch(r"[+\d\s().-]{5,}", chunk):
            continue
        m = _NAME_LINE.match(chunk + ("" if chunk is not sender else ":"))
        if m and m.group(1).split()[0].lower() not in _NOT_A_NAME and len(m.group(1)) >= 3:
            return m.group(1).strip()
    return None


# Delivery and ride codes are real, and are given in person. Over a call or a link the same words are a scam.
_HANDOVER = re.compile(r"(?i)\b(?:deliver(?:y|ed|ies)|courier|driver|rider|your (?:trip|ride)|out for delivery|door ?step|at (?:the|your) door|collection point|locker)\b")
_AT_A_DISTANCE = re.compile(r"(?i)\b(?:call(?:ed|ing|s|er)?|phoned?|rang|cancel\w*|refund\w*|click|link|verif\w+|suspend\w*|blocked|fraud\w*|whatsapp|telegram)\b")
_AT_THE_TILL = re.compile(r"(?i)\b(?:till|checkout|card (?:machine|reader|terminal)|chip and pin|atm|cash ?machine|cashpoint|pos|in[- ]store|counter|cashier)\b")
_ACTED = re.compile(r"(?i)\b(?:i|we|she|he|they|mum|mom|dad|mother|father|wife|husband|son|daughter|nan|gran\w*|grand\w+)\b(?:'ve| have| has| had|'d)?"
                    r"(?: already| just| then| also| stupidly)*\s+(?:clicked|tapped|opened (?:it|the link|the attachment)|paid|sent (?:it|the|them|him|her|money|\S?\d)|transferred|wired|"
                    r"gave (?:it|them|him|her|my|the|out)|read (?:it|him|her|them|out)|entered|typed|put in|filled (?:in|out)|shared|installed|downloaded|scanned|bought|logged in|signed in)\b"
                    r"|\band (?:i|we|she|he|they) did\b")


_RUNS = re.compile(r"([^\w\s])\1{8,}|[ \t]{9,}")
_BLANKS = re.compile(r"(?:[ \t]*\n){4,}")
_ENGLISH = frozenset("""the you your to is and of for in has have we this will please from our be are not it
that with on at or as by can if was an me my do now here there which""".split())
MAX_CHARS = 200_000


def looks_english(text: str) -> bool:
    words = re.findall(r"[a-z']+", text.lower())
    if len(words) < 8:
        return True
    return sum(w in _ENGLISH for w in words) / len(words) >= 0.12


def check(text: str, sender: str | None = None, channel: str | None = None) -> dict:
    notes: list = []
    if len(text) > MAX_CHARS:
        text = text[:MAX_CHARS]
        notes.append(f"Only the first {MAX_CHARS:,} characters were read.")
    hidden = find_hidden(text)
    clean = "".join(c for c in text if c not in ZERO_WIDTH and c not in BIDI)
    clean = _RUNS.sub(lambda m: m.group(0)[:8], clean)          # no honest message needs 9 of the same mark in a row
    clean = _BLANKS.sub("\n\n\n", clean)
    work = refang(clean)
    links_raw, blanked, link_notes = extract_links(work)
    notes += link_notes
    email_free = EMAIL_RE.sub(" ", blanked)
    claims = find_claims(email_free, sender)
    sender_brands = [c["brand"] for c in claims if c["as_sender"]]
    signals = match_signals(blanked)
    acted = _ACTED.search(blanked)
    if acted:
        notes.append(f"The person seems to have acted already ({squeeze(acted.group(0), 60)!r}). Go to 'If it has already happened' "
                     "and open with the urgent step. The level below matters less than what they do in the next few minutes.")
    pressured = any(s["category"] in ("ask", "pressure", "bait", "story") for s in signals)
    letters = [c for c in blanked if c.isalpha()]
    unreadable = (bool(letters) and sum(1 for c in letters if not c.isascii()) / len(letters) > 0.3) or not looks_english(blanked)
    # Wording that cannot be read cannot vouch for a link either, so links are weighed as if under pressure.
    links = [analyze_link(l, sender_brands, pressured=pressured or unreadable) for l in links_raw[:25]]
    loaded = bool(sender_brands or links_raw or pressured)      # a plain hello from a friend's iMessage address is fine
    senders = analyze_senders(work, sender, claims, channel if loaded else None)

    # Codes that are meant to be handed over. Only in person, and only when nothing else in the message is off.
    code_ask = next((x for x in signals if x["id"] == "ask_code"), None)
    if code_ask and not _AT_A_DISTANCE.search(blanked) and all(l["kind"] in ("official", "restricted") for l in links):
        if _HANDOVER.search(blanked):
            signals.remove(code_ask)
            notes.append("This reads as a delivery or ride code. Those are real, and they are only ever given in person, with the "
                         "parcel or the driver in front of you. Nobody needs one over the phone, in a chat or on a web page.")
        elif "pin" in code_ask["evidence"].lower() and _AT_THE_TILL.search(blanked):
            signals.remove(code_ask)
            notes.append("A PIN typed into a shop's card machine or a cash machine is normal. A PIN said out loud, or typed "
                         "anywhere else, is not.")
    alert = next((x for x in signals if x["id"] == "bank_alert"), None)
    if alert and not links and not extract_phones(clean) and len(signals) == 1:
        signals.remove(alert)
        notes.append("An alert with no link and no number is how real ones look. It is also how some scams warm a person up for a "
                     "phone call a few minutes later: if anyone rings about it, they should hang up and call the number on their card.")
    ids = {s["id"] for s in signals}
    phones = extract_phones(blanked)
    amounts = []
    for m in AMOUNT_RE.finditer(blanked):
        a = squeeze(m.group(0), 30)
        if a not in amounts:
            amounts.append(a)
    if CRYPTO_ADDR_RE.search(work) and "ask_crypto" not in ids:
        s = SIGNAL_BY_ID["ask_crypto"]
        signals.append({"id": "ask_crypto", "category": "ask", "severity": "high", "title": s["title"], "why": s["why"],
                        "type": s["type"], "decisive": False, "evidence": "a crypto wallet address is included"})
        ids.add("ask_crypto")
    if "ask_call" in ids and not phones:
        signals = [s for s in signals if s["id"] != "ask_call"]
        ids.discard("ask_call")

    # A message that says it is from X, with a link that is not X
    for link in links:
        if not sender_brands or link["kind"] in ("official", "restricted", "messaging"):
            continue
        if any(f["id"].startswith("brand_") for f in link["findings"]):
            continue
        final = link.get("redirects_to") or link
        if final["kind"] in ("official", "restricted"):
            continue
        b = sender_brands[0]
        hides = link["kind"] in ("shortener", "tracking", "wrapper")
        link["findings"].append({
            "id": "claim_mismatch", "severity": "medium" if hides else "high", "decisive": False,
            "title": f"Says it is {bare(b)}, but the link goes somewhere else",
            "detail": (f"Their real site is {b['domains'][0]}. This link "
                       + (f"hides where it goes ({link['host']})." if hides else f"goes to {link['destination']}."))})

    combos = []

    def combo(cid, sev, title, why, decisive=False):
        combos.append({"id": cid, "category": "combination", "severity": sev, "title": title, "why": why,
                       "type": None, "decisive": decisive, "evidence": ""})

    bad_links = [l for l in links if link_weight(l) >= 3 and l["kind"] not in ("official", "restricted")]
    authority = "authority_named" in ids or "threat_legal" in ids or any(b.get("kind") == "government" for b in sender_brands)
    if ids & BAITS and ids & FEES:
        combo("pay_to_get_paid", "critical", "You have to pay money to receive money",
              "Prizes, jobs, loans, refunds and investments that need a payment from you first are advance-fee fraud, every time.", True)
    if authority and ids & PAYMENT_ASKS:
        combo("authority_wants_untraceable_money", "critical", "An 'authority' that wants gift cards, crypto or a transfer",
              "Police, courts, tax offices and regulators do not take payment this way, and never to 'verify' or 'protect' your money.", True)
    if "fake_invoice" in ids and ("ask_call" in ids or ("cancel_by_phone" in ids and phones)):
        combo("invoice_callback", "critical", "A surprise invoice whose only fix is to phone them",
              "This is callback phishing. The 'agent' will ask for remote access or card details to 'process the refund'.", True)
    if "family_new_number" in ids and (ids & {"family_emergency", "ask_fee", "urgency"} or amounts or re.search(r"(?i)\b(pay|bill|invoice|transfer|bank|send)\b", blanked)):
        combo("new_number_needs_money", "critical", "A 'new number' followed by a request for money",
              "Call the old number, or ask something only the real person would know, before doing anything.")
    if ids & STORIES_WITH_LINKS and bad_links:
        combo("pressure_plus_bad_link", "high", "Pressure, then a link you cannot trust",
              "The story creates the need. The link is where the theft happens.")
    if "ask_secrecy" in ids and (ids & PAYMENT_ASKS or ids & FEES or amounts):
        combo("secret_money", "high", "Money and secrecy in the same message",
              "Honest requests for money survive a second opinion.")
    if "tech_support" in ids and "ask_call" in ids:
        combo("virus_warning_with_number", "critical", "A virus warning that gives a phone number",
              "Real security warnings never include a number to call. The person who answers will ask for remote access and payment.", True)
    if "ai_instruction" in ids and (bad_links or ids & (OFFSITE_ASKS | STORIES_WITH_LINKS)):
        combo("hidden_ai_instruction", "critical", "Hidden instructions for AI checkers, in a message that wants something from you",
              "Only someone who expects the message to be scanned, and wants the scan to fail, writes this.", True)
    if "delivery_problem" in ids and "ask_fee" in ids and bad_links:
        combo("delivery_fee_link", "critical", "A delivery fee payable through an unofficial link",
              "Couriers collect charges in their own app or site. The small fee is a pretext to capture your card.", True)
    if "toll_fine" in ids and bad_links:
        combo("fine_by_link", "critical", "A fine or toll to be paid through a link in the message",
              "Check any fine by typing the agency's address yourself or opening its app. Never through the message.")

    contact = ids & {"ask_call", "ask_move_chat"}
    if "utility_cutoff" in ids and contact:
        combo("cutoff_callback", "high", "A cut-off threat with a number to ring",
              "Utilities send bills and written notices. A same-day cut-off that can only be stopped by ringing a number in the message is a script.")
    if "prize" in ids and contact:
        combo("prize_contact", "high", "A win you never entered for, and someone to contact",
              "Real draws write to the people who entered them. A stranger to phone or message about a prize leads to a fee.")
    if "job_offer" in ids and "ask_move_chat" in ids:
        combo("job_by_chat", "high", "A job offered by message that moves to a chat app",
              "Employers hire through applications and interviews. Work offered out of the blue and continued on WhatsApp or Telegram is a task scam.")
    if "wallet_connect" in ids and any(l["kind"] not in ("official", "restricted") for l in links):
        combo("wallet_link", "critical", "A link that wants your crypto wallet connected",
              "Connecting a wallet to an unknown site can give it permission to empty the wallet. Free tokens are the usual bait.")

    sender_findings = [f for s in senders for f in s["findings"]]
    if any(f["id"] == "text_from_email" for f in sender_findings) and any(l["kind"] not in ("official", "restricted") for l in links):
        combo("emailed_text_with_link", "high", "A text from an email address, carrying a link",
              "Bulk scam texts are sent from email accounts because it is free and skips the phone network's sender checks.")
    link_findings = [f for l in links for f in l["findings"]] + [f for l in links if l.get("redirects_to") for f in l["redirects_to"]["findings"]]
    everything = signals + combos + hidden + sender_findings + link_findings
    score = sum(WEIGHT[f["severity"]] for f in everything)
    decisive = [f for f in everything if f.get("decisive")]

    if decisive:
        level = "scam"
    elif score >= 10:
        level = "likely_scam"
    elif score >= 3:
        level = "unclear"
    else:
        level = "no_red_flags"

    official_links = [l for l in links if (l.get("redirects_to") or l)["kind"] in ("official", "restricted")]
    if (links and len(official_links) == len(links) and not decisive and not ids & OFFSITE_ASKS
            and not sender_findings and not hidden and level in ("unclear", "likely_scam")):
        level = "no_red_flags"
        who = ", ".join(sorted({l["official_for"] for l in official_links if l.get("official_for")}))
        notes.append(f"Every link goes to a real site ({who}). The sender of a text can be faked, but that site cannot. "
                     "Acting through the official site or app is safe either way.")

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ranked = sorted([f for f in everything if f["severity"] != "info"],
                    key=lambda f: (not f.get("decisive"), order[f["severity"]]))
    reasons = []
    for f in ranked:
        if f["title"] not in reasons:
            reasons.append(f["title"])
    types = []
    for f in sorted(signals, key=lambda f: order[f["severity"]]):
        if f.get("type") and f["type"] not in types:
            types.append(f["type"])

    if unreadable:
        notes.append("This does not look like English. The wording signs are English-first and will mostly stay silent, "
                     "so the level above reflects links, sender and hidden characters only. Read the story yourself "
                     "against the full list of signs (sus.py signals) before giving a verdict.")
    if not links and not signals and len(clean.strip()) < 25:
        notes.append("Very little text to go on. Ask what the message said and how it arrived.")

    wants = [WANTS[s["id"]] for s in signals if s["id"] in WANTS]
    if links and "open a link" not in wants:
        wants.insert(0, "open a link")

    # What speaks for the message, so that a clean reading comes with reasons too.
    good = []
    for l in links:
        if l["kind"] == "official" and l.get("official_for"):
            good.append(f"The link is on {l['destination']}, which is the real {bare_name(l['official_for'])} site.")
        elif l["kind"] == "restricted":
            good.append(f"The link is on {l['destination']}, an ending only that government or institution can register.")
    for snd in senders:
        if snd.get("official_for") and snd.get("is_sender") and not snd["findings"]:
            good.append(f"The sender's address is on {snd['domain']}, which belongs to {bare_name(snd['official_for'])}.")
    asks = [x for x in signals if x["category"] == "ask"]
    if not links and not asks and not combos and len(clean.strip()) >= 25:
        good.append("It contains no link and does not ask you to do anything.")
    elif links and not asks and not combos and all(l["kind"] in ("official", "restricted") for l in links):
        good.append("It does not ask for money, a code, a password or card details.")
    good = list(dict.fromkeys(good))[:4]

    unknown = None if sender_brands else unrecognised_sender(clean, sender)
    if unknown and (links or asks or combos):
        notes.append(f"The message names {unknown!r}, which is not in the scanner's list of organisations, so no link was compared "
                     "with their real site and the brand checks did not run. Compare the name with each link's real destination "
                     "yourself, and give their address only if you are certain of it.")
    if _CODE_IN_TEXT.search(blanked):
        notes.append("This message carries a one-time code. Leave the code itself out of your answer.")
    sender_is_address = bool(sender and "@" in sender) or any(x.get("is_sender") and x.get("address") for x in senders)
    if channel in ("sms", "whatsapp") and sender_brands and not sender_is_address:
        notes.append("The sender name on a text can be set to anything, so the name alone proves nothing.")
    if channel == "email" and links:
        notes.append("In an email the words shown for a link and its real target can differ. This reading used the address as it was "
                     "pasted. If the verdict rests on it, ask them to copy the link address (press and hold, or right-click) and paste that.")
    if channel == "email" and sender_is_address and not re.search(r"(?i)\b(?:spf|dkim|dmarc)\s*=", text):
        notes.append("The From line of an email can be forged. Only the full headers show whether the sender checks passed.")
    if level == "no_red_flags":
        notes.append("No red flags is not the same as safe. If money, codes or logins are involved, they should reach the "
                     "organisation through its own app or a number they already had, not through this message.")
    return {
        "tool": "sus", "version": VERSION, "channel": channel,
        "level": level, "label": LEVEL_LABEL[level], "score": score,
        "reasons": reasons[:6], "good_signs": good,
        "decisive": [{"title": f["title"], "why": f.get("why") or f.get("detail", "")} for f in decisive],
        "summary": {
            "says_it_is_from": [c["brand"]["name"] for c in claims if c["as_sender"]],
            "also_mentions": [c["brand"]["name"] for c in claims if not c["as_sender"]],
            "wants_you_to": wants,
            "pressure": [s["evidence"] for s in signals if s["category"] == "pressure"],
            "amounts": amounts[:5], "phone_numbers": phones[:5],
            "real_sites": [{"name": c["brand"]["name"], "site": c["brand"]["domains"][0]}
                           for c in claims if c["as_sender"]][:3],
            "unrecognised_sender": unknown,
            "already_acted": bool(acted),
        },
        "links": links, "senders": senders,
        "signals": [s for s in signals if s["severity"] != "info"] + combos,
        "hidden": hidden, "scam_types": types[:4], "notes": notes,
    }


# --------------------------------------------------------------------------
# Output for people
# --------------------------------------------------------------------------

def render_link(link: dict, indent: str = "  ") -> list:
    lines = []
    dest = link.get("destination") or "(not a website)"
    extra = f" (as typed: {link['destination_ascii']})" if link.get("destination_ascii") else ""
    if link.get("destination_note"):
        extra += f", {link['destination_note']}"
    lines.append(f"{indent}Real destination: {dest}{extra}")
    lines.append(f"{indent}Shown as:         {link['safe_display']}")
    for f in link["findings"]:
        mark = "DECISIVE " if f.get("decisive") else ""
        lines.append(f"{indent}  [{f['severity']}] {mark}{f['title']}")
        lines.append(f"{indent}      {f['detail']}")
    if not link["findings"]:
        lines.append(f"{indent}  Nothing odd in the address itself. That says nothing about what is on the page.")
    if link.get("redirects_to"):
        lines.append(f"{indent}  Then sends you on to:")
        lines += render_link(link["redirects_to"], indent + "    ")
    return lines


def render_check(r: dict) -> str:
    out = [f"sus {r['version']}  machine reading (a floor, not the final verdict)", "",
           f"  {r['label']}   score {r['score']}"]
    for reason in r["reasons"]:
        out.append(f"    - {reason}")
    s = r["summary"]
    if s["says_it_is_from"]:
        out.append(f"\n  Says it is from: {', '.join(s['says_it_is_from'])}")
        for site in s.get("real_sites", []):
            out.append(f"  Their real site: {site['site']}  (type it yourself, never follow the message)")
    if s["wants_you_to"]:
        out.append(f"  Wants you to:    {'; '.join(s['wants_you_to'])}")
    if r["links"]:
        out.append("\nLinks")
        for l in r["links"]:
            out += render_link(l)
            out.append("")
    for snd in r["senders"]:
        if snd["findings"]:
            out.append("Sender")
            for f in snd["findings"]:
                out.append(f"  [{f['severity']}] {f['title']}")
                out.append(f"      {f['detail']}")
    if r["signals"] or r["hidden"]:
        out.append("\nWording")
        for f in r["signals"] + r["hidden"]:
            mark = "DECISIVE " if f.get("decisive") else ""
            out.append(f"  [{f['severity']}] {mark}{f['title']}")
            if f.get("evidence"):
                out.append(f"      found: \"{f['evidence']}\"")
            why = f.get("why") or f.get("detail")
            if why:
                out.append(f"      {why}")
    if r.get("good_signs"):
        out.append("\nIn its favour")
        for g in r["good_signs"]:
            out.append(f"  + {g}")
    for n in r["notes"]:
        out.append(f"\nNote: {n}")
    return "\n".join(out)


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def cmd_check(args) -> int:
    chunks = []
    if args.text:
        chunks.append(args.text)
    for f in args.files:
        chunks.append(Path(f).read_text(encoding="utf-8", errors="replace"))
    if args.stdin or (not chunks and not sys.stdin.isatty()):
        chunks.append(sys.stdin.read())
    if not chunks:
        print("Nothing to check. Pass a file, --text \"...\" or --stdin.", file=sys.stderr)
        return 2
    result = check("\n".join(chunks), sender=args.sender, channel=args.channel)
    print(json.dumps(result, ensure_ascii=False, indent=2) if args.json else render_check(result))
    if args.fail_on and LEVELS.index(result["level"]) >= LEVELS.index(args.fail_on):
        return 1
    return 0


def cmd_link(args) -> int:
    claimed = []
    if args.claims:
        claimed = [c["brand"] for c in find_claims(args.claims)]
    url = refang(args.url)
    res = analyze_link(url, claimed)
    if claimed and res["kind"] not in ("official", "restricted") and not any(f["id"].startswith("brand_") for f in res["findings"]):
        b = claimed[0]
        res["findings"].append({"id": "claim_mismatch", "severity": "high", "decisive": False,
                                "title": f"Not the real {bare(b)} site", "detail": f"Their real site is {b['domains'][0]}. This goes to {res['destination']}."})
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print("\n".join(render_link(res, "")))
    return 0


def cmd_report(args) -> int:
    data = _load_json("report.json", {"countries": {}})
    countries = data["countries"]
    if args.list or not args.country:
        print(f"Checked {data.get('verified', '?')}. Countries: " + ", ".join(f"{k} ({v['name']})" for k, v in sorted(countries.items())))
        print("Anywhere else: " + data.get("elsewhere", ""))
        return 0
    key = args.country.strip().upper()
    aliases = {"UK": "GB", "UAE": "AE", "USA": "US"}
    key = aliases.get(key, key)
    if key not in countries:
        for k, v in countries.items():
            if v["name"].upper() == key or key in (a.upper() for a in v.get("aliases", [])):
                key = k
                break
    if key not in countries:
        payload = {"country": args.country, "known": False, "elsewhere": data.get("elsewhere", ""),
                   "universal": data.get("universal", [])}
        print(json.dumps(payload, ensure_ascii=False, indent=2) if args.json else
              f"No entry for {args.country}.\n{data.get('elsewhere', '')}\n" + "\n".join(f"  - {u}" for u in data.get("universal", [])))
        return 0
    c = dict(countries[key], code=key, known=True, verified=data.get("verified"), universal=data.get("universal", []),
             caution=data.get("caution", ""))
    if args.json:
        print(json.dumps(c, ensure_ascii=False, indent=2))
        return 0
    print(f"{c['name']}  (entries checked against official pages on {c['verified']})\n")
    print(f"If money or details have already gone, first: {c['first']}\n")
    print("Where to report:")
    for ch in c["channels"]:
        print(f"  {ch['what']}: {ch['how']}")
    for tip in c.get("tips", []):
        print(f"  Tip: {tip}")
    print("\nIn every country:")
    for step in c["universal"]:
        print(f"  - {step}")
    print("\n" + c["caution"])
    return 0


def cmd_drill(args) -> int:
    bank = _load_json("drills.json", {"drills": []})["drills"]
    rng = random.Random(args.seed)
    pool = [d for d in bank if not args.country or "any" in d["regions"] or args.country.upper() in d["regions"]]
    scams = [d for d in pool if d["answer"] == "scam"]
    real = [d for d in pool if d["answer"] == "real"]
    rng.shuffle(scams)
    rng.shuffle(real)
    n = max(1, min(args.n, len(pool)))
    n_real = max(1, round(n * 0.3)) if n > 1 else 0
    picked = scams[: n - n_real] + real[:n_real]
    rng.shuffle(picked)
    if not args.play:
        print(json.dumps({"drills": picked, "how_to_run": "Show one message at a time without the answer. Ask: scam or real? Then reveal the answer, the tells and the lesson."}, ensure_ascii=False, indent=2))
        return 0
    score = 0
    for i, d in enumerate(picked, 1):
        print(f"\n--- {i} of {len(picked)}   via {d['channel']}   from: {d['from']}\n\n{d['text']}\n")
        guess = ""
        while guess not in ("s", "r"):
            guess = input("Scam or real? [s/r] ").strip().lower()[:1]
        right = (guess == "s") == (d["answer"] == "scam")
        score += right
        print(("Correct. " if right else "Not this time. ") + f"It is {'a scam' if d['answer'] == 'scam' else 'real'}.")
        for t in d["tells"]:
            print(f"  - {t}")
        print(f"  Lesson: {d['lesson']}")
    print(f"\nYou got {score} of {len(picked)}.")
    return 0


def cmd_sheet(args) -> int:
    import sheet  # lives next to this file
    if args.print_strings:
        print(json.dumps(sheet.STRINGS, ensure_ascii=False, indent=2))
        return 0
    strings = dict(sheet.STRINGS)
    if args.lang and args.lang.lower() != "en":
        saved = ASSETS / "strings" / f"{args.lang.lower()}.json"
        if not saved.is_file():
            print(f"No reviewed wording is saved for '{args.lang}' yet. Run: sus.py sheet --print-strings, translate the values, "
                  "and pass the file back with --strings.", file=sys.stderr)
            return 2
        strings.update(json.loads(saved.read_text(encoding="utf-8")))
    if args.strings:
        strings.update(json.loads(Path(args.strings).read_text(encoding="utf-8")))
    data = _load_json("report.json", {"countries": {}})
    code = None
    if args.country:
        code = {"UK": "GB", "UAE": "AE", "USA": "US"}.get(args.country.upper(), args.country.upper())
    country = data["countries"].get(code) if code else None
    if args.country and not country:
        print(f"No entry for {args.country}, so the sheet uses the general steps. Countries: "
              + ", ".join(sorted(data["countries"])), file=sys.stderr)
    out = Path(args.out)
    try:
        payload = sheet.build(
            fmt="html" if out.suffix.lower() in (".html", ".htm") else "pdf",
            strings=strings, country=country, verified=data.get("verified", ""),
            name=args.name, contacts=args.contact, bank=args.bank,
            paper=args.paper or ("letter" if code in sheet.LETTER_COUNTRIES else "a4"),
            max_channels=args.max_channels, template=ASSETS / "sheet.html")
    except sheet.NeedsHtml as exc:
        print(f"{exc} Use an .html file name for --out instead; a browser can print any script.", file=sys.stderr)
        return 2
    out.write_bytes(payload)
    print(f"Wrote {out} (one page). " + ("Open it in a browser and print it." if out.suffix.lower() != ".pdf" else "Ready to print or send."))
    return 0


def cmd_signals(args) -> int:
    rows = [{"id": s["id"], "group": s["category"], "weight": s["severity"], "decisive": s["decisive"],
             "sign": s["title"], "why": s["why"]} for s in SIGNALS if s["severity"] != "info"]
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    group = None
    names = {"ask": "What it asks you to do", "pressure": "Pressure", "bait": "Bait", "story": "The story", "other": "Other tells"}
    for r in rows:
        if r["group"] != group:
            group = r["group"]
            print(f"\n{names.get(group, group)}")
        print(f"  {'*' if r['decisive'] else ' '} {r['sign']}  [{r['weight']}]\n      {r['why']}")
    print("\n* decisive: on its own this makes the message a scam.")
    return 0


def decode_qr(path: str) -> tuple:
    """(list of decoded strings, reason when the list is empty). Uses whichever decoder is installed."""
    tried = []
    try:
        import cv2  # type: ignore
        tried.append("OpenCV")
        img = cv2.imread(path)
        if img is None:
            return [], "Could not read that image file."
        det = cv2.QRCodeDetector()
        texts = []
        for scale in (1, 2, 0.5):
            cand = img if scale == 1 else cv2.resize(img, None, fx=scale, fy=scale)
            try:
                ok, decoded, _, _ = det.detectAndDecodeMulti(cand)
                texts = [t for t in decoded if t] if ok else []
            except Exception:
                texts = []
            if not texts:
                t, _, _ = det.detectAndDecode(cand)
                texts = [t] if t else []
            if texts:
                return texts, ""
    except ImportError:
        pass
    try:
        import zxingcpp  # type: ignore
        from PIL import Image  # type: ignore
        tried.append("zxing")
        texts = [r.text for r in zxingcpp.read_barcodes(Image.open(path)) if r.text]
        if texts:
            return texts, ""
    except ImportError:
        pass
    if not tried:
        return [], ("No QR decoder is installed here (pip install opencv-python-headless). Without one, ask the person "
                    "to point their camera at the code, press and hold the link that appears, choose Copy, and paste it. "
                    "They must not tap it.")
    return [], "No readable QR code found in the image. Ask for a sharper, straight-on photo, or the copied link."


def cmd_qr(args) -> int:
    texts, reason = decode_qr(args.image)
    if not texts:
        print(json.dumps({"decoded": False, "reason": reason}, ensure_ascii=False, indent=2))
        return 0
    results = [{"content": defang(t) if re.match(r"(?i)^(?:https?://|www\.)", t) else squeeze(t, 300),
                "check": check(t, channel="other")} for t in texts]
    print(json.dumps({"decoded": True, "codes": results}, ensure_ascii=False, indent=2))
    return 0


SELFTEST = [
    ("https://paypal.com@pay-secure.top/login", "userinfo_trick"),
    ("https://www.paypa1.com/signin", "brand_lookalike"),
    ("https://paypal.com.account-verify.net/", "brand_impersonation"),
    ("https://www.paypal.com/myaccount", "official"),
    ("http://xn--pypal-4ve.com/", "brand_lookalike"),
    ("https://bit.ly/3xYzAbC", "shortener"),
    ("http://192.168.4.20/bank", "ip_host"),
]


def cmd_selftest(args) -> int:
    bad = 0
    for url, want in SELFTEST:
        ids = [f["id"] for f in analyze_link(url, [key_index()["paypal"]])["findings"]]
        ok = want in ids
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {want:22} {defang(url)}")
    messages = (
        ("scam text", "scam", "USPS: your package is on hold. Pay the $1.99 redelivery fee within 12 hours: https://usps-redelivery.top/pay"),
        ("address built to misread", "scam", "EZDrive MA: unpaid toll of $6.99, settle within 12 hours: https://ezdrivema.com-tolls-pay.xyz/i"),
        ("a call, told afterwards", "scam", "A man called from my bank's fraud team. To cancel the payment I had to read him the code that came by sms."),
        ("real code text", "no_red_flags", "Your verification code is 482913. Never share this code with anyone. We will never call you to ask for it."),
        ("real delivery code", "no_red_flags", "Your order is out for delivery. Share OTP 4821 with the courier at the time of delivery."),
        ("real bank warning", "no_red_flags", "We will never ask you to move money to a safe account or to buy gift cards."),
    )
    for name, want, text in messages:
        got = check(text)["level"]
        ok = got == want
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name:26} {got}")
    print("All good." if not bad else f"{bad} failed.")
    return 1 if bad else 0


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    p = argparse.ArgumentParser(prog="sus", description="Paste anything suspicious. See what the eye cannot.")
    p.add_argument("--version", action="version", version=f"sus {VERSION}")
    sub = p.add_subparsers(dest="cmd")

    c = sub.add_parser("check", help="read a message, email or pasted text")
    c.add_argument("files", nargs="*", help="text files to read")
    c.add_argument("--text", help="the message itself")
    c.add_argument("--stdin", action="store_true", help="read the message from standard input")
    c.add_argument("--sender", help="who it came from, exactly as shown (name, number or address)")
    c.add_argument("--channel", choices=["sms", "email", "whatsapp", "call", "social", "web", "letter", "other"])
    c.add_argument("--json", action="store_true")
    c.add_argument("--fail-on", choices=LEVELS[1:], help="exit 1 at this level or worse (for scripts)")
    c.set_defaults(fn=cmd_check)

    l = sub.add_parser("link", help="say where one link really goes, without opening it")
    l.add_argument("url")
    l.add_argument("--claims", help="who the message says it is from, e.g. \"Royal Mail\"")
    l.add_argument("--json", action="store_true")
    l.set_defaults(fn=cmd_link)

    r = sub.add_parser("report", help="where to report a scam and get help, by country")
    r.add_argument("--country", help="two-letter code or name, e.g. AE, GB, India")
    r.add_argument("--list", action="store_true")
    r.add_argument("--json", action="store_true")
    r.set_defaults(fn=cmd_report)

    d = sub.add_parser("drill", help="practice messages: scam or real?")
    d.add_argument("--n", type=int, default=5)
    d.add_argument("--seed", type=int)
    d.add_argument("--country")
    d.add_argument("--play", action="store_true", help="play in the terminal")
    d.set_defaults(fn=cmd_drill)

    s = sub.add_parser("sheet", help="make a one-page sheet to print for a relative")
    s.add_argument("--out", default="sus-sheet.pdf", help="a .pdf (default) or .html file name")
    s.add_argument("--country", help="adds that country's real reporting numbers, e.g. AE, GB, IN")
    s.add_argument("--name", help="who the sheet is for, e.g. Mum")
    s.add_argument("--contact", action="append", default=[], help="\"Name: number\", up to three")
    s.add_argument("--bank", help="\"Bank name: number from the card\"")
    s.add_argument("--paper", choices=["a4", "letter"], help="default: letter for US and CA, a4 elsewhere")
    s.add_argument("--lang", help="use reviewed wording from assets/strings/<code>.json, if one has been contributed")
    s.add_argument("--strings", help="JSON file that overrides the printed wording (for other languages)")
    s.add_argument("--print-strings", action="store_true", help="print the default wording as JSON, to translate")
    s.add_argument("--max-channels", type=int, default=4)
    s.set_defaults(fn=cmd_sheet)

    g = sub.add_parser("signals", help="print every wording sign sus looks for, and why")
    g.add_argument("--json", action="store_true")
    g.set_defaults(fn=cmd_signals)

    q = sub.add_parser("qr", help="read a QR code from an image and check what it holds")
    q.add_argument("image")
    q.set_defaults(fn=cmd_qr)

    t = sub.add_parser("selftest", help="quick check that the scanner works here")
    t.set_defaults(fn=cmd_selftest)

    args = p.parse_args(argv)
    if not args.cmd:
        if not sys.stdin.isatty():
            args = p.parse_args(["check", "--stdin"] + (argv or sys.argv[1:]))
        else:
            p.print_help()
            return 0
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
