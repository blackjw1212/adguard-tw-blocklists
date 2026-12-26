#!/usr/bin/env python3
"""Convert Content Farm Terminator lists to AdGuard Home rules that also block subdomains."""
import json, pathlib, re, sys, urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
RAW = "https://raw.githubusercontent.com/danny0838/content-farm-terminator/gh-pages/docs/files/blocklist/"
PSL_URL = "https://raw.githubusercontent.com/publicsuffix/list/main/public_suffix_list.dat"
LISTS = {
    "scam-sites": "TW 詐騙網站（165／數位部，含子網域）",
    "content-farms": "TW 內容農場（含子網域）",
}
MIN_RATIO = 0.8  # refuse to publish if a list suddenly shrinks below this share
LABEL = r"[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?"
HOST = re.compile(rf"{LABEL}(?:\.{LABEL})+")
WILD_TLD = re.compile(rf"({LABEL}(?:\.{LABEL})*)\.\*")


def fetch(url):
    with urllib.request.urlopen(url, timeout=60) as r:
        return r.read().decode("utf-8")


def read_domains(name):
    lines = (ROOT / name).read_text("utf-8").splitlines()
    return {l.split("#")[0].strip() for l in lines if l.split("#")[0].strip()}


def parse_psl(text):
    return {l.split()[0].lstrip("*.!") for l in text.splitlines() if l.strip() and not l.startswith("//")}


def suffixes(host):
    parts = host.split(".")
    return [".".join(parts[i:]) for i in range(len(parts))]


def convert(text, exact_only):
    rules, skipped = set(), {"path_regex": 0, "broad_wildcard": 0, "invalid": 0}
    exact = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("/"):  # URL-path rules: DNS never sees the path
            skipped["path_regex"] += 1
            continue
        token = line.split()[0].lower().rstrip(".")
        try:
            token = token if token.isascii() else token.encode("idna").decode()
        except UnicodeError:
            pass
        wild = WILD_TLD.fullmatch(token)
        if wild:
            rules.add(f"||{wild[1]}.*^")
        elif "*" in token:
            skipped["broad_wildcard"] += 1
        elif not HOST.fullmatch(token) or token.rsplit(".", 1)[1].isdigit():
            skipped["invalid"] += 1
        elif token in exact_only:
            exact.add(token)
            rules.add(f"|{token}^")
        else:
            rules.add(f"||{token}^")
    return sorted(rules, key=lambda r: r.strip("|")), exact, skipped


def blocks(rules, host):
    """Return True if any generated rule would block this host."""
    names = suffixes(host)
    if f"|{host}^" in rules or any(f"||{n}^" in rules for n in names):
        return True
    # "||name.*^" matches name.<anything>, so compare every leading part of each suffix
    return any(f"||{'.'.join(n.split('.')[:i])}.*^" in rules
               for n in names for i in range(1, n.count(".") + 1))


def main():
    psl = parse_psl(fetch(PSL_URL))
    if len(psl) < 5000:
        sys.exit("public suffix list looks truncated")
    exact_only = psl | read_domains("exact_only.txt")
    canaries = read_domains("never_block.txt")
    status, outputs = {}, {}
    for name, title in LISTS.items():
        text = fetch(RAW + name + ".txt")
        modified = re.search(r"Last modified:\s*(\S+)", text)
        rules, exact, skipped = convert(text, exact_only)
        ruleset = set(rules)
        bad = sorted(c for c in canaries if blocks(ruleset, c))
        if bad:
            sys.exit(f"{name}: would block protected domains: {bad}")
        out = ROOT / f"{name}.txt"
        old = sum(l.startswith("|") for l in out.read_text("utf-8").splitlines()) if out.exists() else 0
        if not rules or len(rules) < old * MIN_RATIO:
            sys.exit(f"{name}: rule count dropped {old} -> {len(rules)}, not publishing")
        stamp = modified[1] if modified else "unknown"
        head = [f"! Title: {title}", f"! Upstream last modified: {stamp}", "! Expires: 1 day",
                f"! Source: https://danny0838.github.io/content-farm-terminator/files/blocklist/{name}.txt",
                "! Upstream project: https://danny0838.github.io/content-farm-terminator/ (Danny Lin and contributors)",
                "! Licence: MIT License", f"! Rules: {len(rules)}", "!"]
        outputs[out] = "\n".join(head + rules) + "\n"
        status[name] = {"upstream_modified": stamp, "rules": len(rules), "exact_only": sorted(exact), "skipped": skipped}
    for out, body in outputs.items():
        out.write_text(body, "utf-8")
    (ROOT / "status.json").write_text(json.dumps(status, ensure_ascii=False, indent=2) + "\n", "utf-8")
    print(json.dumps(status, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
