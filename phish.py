"""Phishing Analyzer: check a link or a pasted email for phishing red flags. Never visits the link.

python phish.py "http://paypa1-login.xyz/verify"     check one URL
python phish.py --file email.txt                    check an email saved as text (all links inside too)
python phish.py --file email.txt --explain          also ask a local Ollama model for a plain-English verdict
python phish.py --selfcheck
"""
import argparse
import ipaddress
import json
import re
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

OLLAMA = "http://localhost:11434"
BRANDS = ["paypal", "apple", "microsoft", "google", "amazon", "netflix", "chase", "wellsfargo", "steam",
          "discord", "instagram", "facebook", "outlook", "office365", "coinbase", "roblox"]
RISKY_TLDS = {"xyz", "top", "zip", "mov", "click", "country", "gq", "tk", "ml", "cf", "ga", "work", "rest", "cam"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly"}
LOOKALIKE = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})
URGENT = ["urgent", "immediately", "within 24 hours", "account suspended", "account will be closed", "verify your account",
          "unusual activity", "final notice", "act now", "confirm your identity", "password expires", "you have won"]
ASKS = ["password", "login", "sign in", "credit card", "bank details", "social security", "gift card", "wire transfer",
        "verification code", "ssn"]


def registered_domain(host):
    # shortcut: last two labels; wrong for co.uk-style suffixes, upgrade to the public suffix list if that matters
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def check_url(url):
    flags = []
    if "://" not in url:
        url = "http://" + url
    u = urlparse(url)
    host = (u.hostname or "").lower()
    reg = registered_domain(host)
    name = reg.split(".")[0]
    try:
        ipaddress.ip_address(host)
        flags.append((3, "Uses a raw IP address instead of a domain name"))
    except ValueError:
        pass
    if "@" in u.netloc:
        flags.append((3, "Contains '@' before the domain, which hides the real destination"))
    if "xn--" in host:
        flags.append((3, "Punycode domain (xn--): may use look-alike foreign characters"))
    if u.scheme != "https":
        flags.append((1, "Not HTTPS"))
    if host.split(".")[-1] in RISKY_TLDS:
        flags.append((2, f"Domain ending .{host.split('.')[-1]} is common in throwaway scam sites"))
    if reg in SHORTENERS:
        flags.append((2, "Link shortener hides the real destination"))
    if host.count(".") >= 4:
        flags.append((1, "Lots of subdomains"))
    if name.count("-") >= 2:
        flags.append((1, "Many hyphens in the domain name"))
    if len(url) > 120:
        flags.append((1, "Very long URL"))
    for b in BRANDS:
        if b in name:
            if b != name and not host.endswith(f"{b}.com"):
                flags.append((2, f"Domain '{reg}' adds extra words to the brand '{b}'"))
            break  # the brand really owns (or is embedded in) this domain name
        if b in host.replace(reg, "") or b in u.path.lower():
            flags.append((3, f"Mentions '{b}' but the real domain is {reg}"))
            break
        if b in name.translate(LOOKALIKE):
            flags.append((3, f"Domain '{reg}' looks like '{b}' with swapped characters"))
            break
    return {"url": url, "domain": reg, "flags": flags, "score": sum(s for s, _ in flags)}


def check_text(text):
    low = text.lower()
    flags = [(2, f"Urgent wording: \"{w}\"") for w in URGENT if w in low]
    flags += [(2, f"Asks for sensitive info: \"{w}\"") for w in ASKS if w in low]
    if re.search(r"\bdear (customer|user|member|client)\b", low):
        flags.append((1, "Generic greeting instead of your name"))
    urls = re.findall(r"https?://[^\s<>\"')]+", text)
    return flags, [check_url(u) for u in urls]


def verdict(score):
    return "🔴 Likely phishing" if score >= 6 else "🟠 Suspicious" if score >= 3 else "🟢 No strong red flags"


def explain(text, flags):
    prompt = ("You are a security assistant. Here is a message and red flags an automatic checker found. In 3 short "
              "sentences, say whether it's likely phishing and what the reader should do.\n\nMESSAGE:\n"
              f"{text[:3000]}\n\nRED FLAGS:\n" + "\n".join(f"- {f}" for _, f in flags))
    body = json.dumps({"model": "qwen2.5:7b", "messages": [{"role": "user", "content": prompt}], "stream": False,
                       "options": {"temperature": 0}}).encode()
    req = urllib.request.Request(OLLAMA + "/api/chat", body, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return json.load(r)["message"]["content"]
    except OSError:
        return "(Ollama isn't running, so no AI explanation.)"


def show(title, flags):
    score = sum(s for s, _ in flags)
    print(f"\n{title}\n  {verdict(score)} (risk score {score})")
    for s, f in sorted(flags, reverse=True):
        print(f"  {'!' * s:3} {f}")
    return score


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url", nargs="?")
    ap.add_argument("--file")
    ap.add_argument("--explain", action="store_true")
    ap.add_argument("--selfcheck", action="store_true")
    a = ap.parse_args()
    if a.selfcheck:
        return selfcheck()
    if a.file:
        text = Path(a.file).read_text(encoding="utf-8", errors="replace")
        tflags, urls = check_text(text)
        all_flags = tflags + [f for u in urls for f in u["flags"]]
        show("Email text", tflags)
        for u in urls:
            show(f"Link: {u['url']}", u["flags"])
        print(f"\nOVERALL: {verdict(sum(s for s, _ in all_flags))}")
        if a.explain:
            print("\nAI explanation:\n" + explain(text, all_flags))
    elif a.url:
        r = check_url(a.url)
        show(f"Link: {r['url']}", r["flags"])
        if a.explain:
            print("\nAI explanation:\n" + explain(a.url, r["flags"]))
    else:
        ap.print_help()


def selfcheck():
    assert check_url("https://www.google.com/search?q=cats")["score"] < 3
    assert check_url("https://github.com/anthropics")["score"] < 3
    assert check_url("https://accounts.google.com/signin")["score"] < 3
    assert check_url("http://paypal.com.account-verify.xyz/login")["score"] >= 6
    assert check_url("https://paypa1.com/signin")["score"] >= 3
    assert check_url("http://192.168.4.20/office365/login")["score"] >= 6
    assert check_url("https://amazon-security-alert.top/")["score"] >= 3
    tflags, urls = check_text("Dear customer, unusual activity was detected. Verify your account within 24 hours: "
                              "http://secure-chase-login.xyz/verify and enter your password.")
    assert sum(s for s, _ in tflags) >= 6 and urls and urls[0]["score"] >= 3
    print("selfcheck passed")


if __name__ == "__main__":
    main()
