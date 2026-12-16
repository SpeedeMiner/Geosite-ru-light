from pathlib import Path
import os
import re
import json
import subprocess
from locked_geosite_inputs import locked_cli

DATA = Path("domain-list-community/data")
output = Path(os.environ["CATEGORY_FILE"])

selected = set()

excluded = {
    "private",
    "tld-ru",
    "category-geoblock-ru",
}

def normalize(name: str) -> str:
    return name.strip().lower()

def is_negative_category(name: str) -> bool:
    name = normalize(name)
    if not name:
        return False
    if any(marker in name for marker in ("blocked", "geoblock", "re-filter", "refilter")):
        return True
    return re.search(r"(^|[-_.])ban([-_.]|$)", name) is not None

roots = ["category-ru", "category-ip-geo-detect"]
for path in sorted(DATA.iterdir()):
    if path.is_file() and not path.name.startswith(".") and path.name.lower().endswith("-ru"):
        roots.append(normalize(path.name))

extra_categories = {
    "2gis", "aviasales", "autoru", "avito", "dzen", "kinopoisk",
    "mailru", "mailru-group", "max", "mosmetro", "mts", "ok", "okko",
    "ozon", "rutube", "sokolov", "wildberries", "wb", "wink", "x5",
    "yandex",
    "beget", "carrotquest", "cdek", "comssone", "drweb", "envybox", "habr",
    "gismeteo", "group-ib", "headhunter", "ideco-ru", "kaspersky", "kontur",
    "mindbox", "myoffice-ru", "netcraze", "nic-ru", "positive-technologies",
    "regru", "selectel", "servicepipe", "skyeng", "smena", "tilda",
    "timeweb", "ucoz", "whoosh",
    "megafon", "mts-ru", "rostelecom", "t2-ru",
    "vk", "sberbank", "tinkoff", "alfabank", "vtb", "gazprombank",
}

optional_missing = []
for name in sorted(extra_categories):
    normalized = normalize(name)
    path = DATA / normalized
    if path.is_file():
        roots.append(normalized)
    else:
        optional_missing.append(normalized)

# Reuse the caller's built delta when available; the standalone CLI uses the
# existing local compatibility compiler. Keep Python's IDNA 2003 normalization
# until a byte-equivalent replacement is proven.
binary = os.environ.get("GEOSITE_CATEGORY_DELTA") or locked_cli()[1]
result = subprocess.run([binary, "category-graph", DATA], input=json.dumps(roots),
                        text=True, capture_output=True)
if result.returncode:
    raise SystemExit(result.stderr.strip())
graph = json.loads(result.stdout)
selected.update(f"runetfreedom|{name}" for name in graph["selected"])
missing_v2fly = graph["missing"]

if missing_v2fly:
    print()
    print("ERROR: required v2fly include categories are missing:")
    for name in sorted(missing_v2fly):
        print(f"  - {name}")
    raise SystemExit(1)

print()
print(f"Optional standalone categories present: {len(extra_categories) - len(optional_missing)}/{len(extra_categories)}")
if optional_missing:
    print("Optional standalone categories absent in current v2fly data (not fatal):")
    for name in optional_missing:
        print(f"  - {name}")

# Import positive RU-tree suffix rules directly: a v2fly category may
# be absent as a top-level category in runetfreedom's compiled DAT.
# No global DNS/TLD, generic cloud provider or negative category promotion.
corporate_domains = set()
for token in graph["suffixes"]:
    try:
        token = token.strip(".").lower().encode("idna").decode("ascii")
    except UnicodeError:
        continue
    if re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", token):
        corporate_domains.add(token)
if not corporate_domains:
    raise SystemExit("empty direct v2fly corporate domain extraction")
direct_output = Path("v2fly-corporate-extra-domains.txt")
direct_output.write_text(
    "# Generated positive v2fly suffix rules\n"
    + "".join(f"domain:{value}\n" for value in sorted(corporate_domains)),
    encoding="utf-8",
)
print(f"Direct v2fly positive RU-tree suffix rules: {len(corporate_domains)}")

def add_external_categories(source: str, categories) -> int:
    excluded_count = 0
    for raw_name in categories:
        name = normalize(raw_name)
        if not name:
            continue
        if is_negative_category(name):
            print(f"Excluded negative external category: {source}|{name}")
            excluded_count += 1
            continue
        selected.add(f"{source}|{name}")
    return excluded_count

excluded_external_count = 0

excluded_external_count += add_external_categories("hydra", {
    "whitelist",
    "private",
    "category-ru",
})

excluded_external_count += add_external_categories("mvrvntn", {
    "category-ru",
})

excluded_external_count += add_external_categories("yularzhi", {
    "category-ru",
    "private",
})

excluded_external_count += add_external_categories("kirill", {
    "category-ru",
})

excluded_external_count += add_external_categories("grimbird", {
    "category-ru-whitelist",
    "ozon",
    "ru-analytics",
    "ru-cdn",
    "ru-finance",
    "ru-medical",
    "ru-retail-extra",
    "ru-transport",
    "ru-tv",
    "ru-whitelist-extended",
    "swift",
})

leaked_negative = sorted(
    item for item in selected
    if is_negative_category(item.split("|", 1)[1])
)
if leaked_negative:
    print("ERROR: negative categories leaked into manifest:")
    for item in leaked_negative:
        print(f"  - {item}")
    raise SystemExit(1)

with output.open("w", encoding="utf-8") as f:
    for item in sorted(selected):
        f.write(item + "\n")

hydra_append_categories = [
    "apple",
    "epicgames",
    "escapefromtarkov",
    "faceit",
    "github",
    "google-deepmind",
    "google-play",
    "microsoft",
    "pinterest",
    "riot",
    "steam",
    "telegram",
    "twitch",
    "twitch-ads",
    "youtube",
    "win-spy",
]

append_output = Path(os.environ["HYDRA_APPEND_FILE"])
append_output.write_text(
    "\n".join(f"hydra|{name}" for name in hydra_append_categories) + "\n",
    encoding="utf-8",
)

print()
print("========================================")
print("RU CATEGORY MANIFEST")
print("========================================")
print(f"Manifest entries: {len(selected)}")
print(f"Manifest written to: {output}")
print(f"Excluded v2fly categories: {len(excluded)} fixed names + negative-name patterns")
print(f"Excluded negative external categories: {excluded_external_count}")
