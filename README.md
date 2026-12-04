# Phishing Analyzer

Checks a link or a pasted email for phishing red flags, and **never visits the link**.

```
python phish.py "http://paypal.com.account-verify.xyz/login"
python phish.py --file suspicious_email.txt            # checks the wording and every link inside
python phish.py --file suspicious_email.txt --explain  # adds a plain-English verdict from local qwen2.5:7b
python phish.py --selfcheck
```

**Link checks:**

- raw IP addresses
- hidden `@` redirects
- punycode (`xn--`) look-alike domains
- brand names used on the wrong domain (`paypal.com.evil.xyz`)
- swapped characters (`paypa1`, `micr0soft`)
- risky top-level domains like `.xyz` and `.top`
- link shorteners
- no HTTPS
- piles of subdomains or hyphens

**Email checks:**

- urgent wording ("within 24 hours", "account suspended")
- requests for passwords, codes, cards or gift cards
- generic "Dear customer" greetings

Every red flag adds to a risk score: 🟢 under 3, 🟠 3–5, 🔴 6 or more. It's a quick first check, not a guarantee. When in doubt, go to the site by typing its address yourself instead of clicking.

Uses only the Python standard library. `--explain` needs Ollama running.
