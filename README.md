# phish-triage

Helps a SOC analyst **decide which suspicious email to look at first, and why**. It reads
`.eml` files, looks for signs of phishing and adds up points. Every point shows the rule that
gave it and the evidence behind it.

**It is not a reliable phishing detector.** It sorts and explains; the analyst decides. In the
only measurement so far, its local rules flagged:

| | Flagged by the local rules |
|---|---:|
| All the phishing emails kept apart for the test | **7 of 10** |
| Only those from campaigns not seen while adjusting the rules | **2 of 5** |

The two numbers differ because five of the seven hits belong to campaigns that were already in
the emails used to adjust the rules. Almost everything depends on one sign, long random filler
text: without it, the rules would have flagged 1 of 10. [Full results](#results).

![Real output of the demo for one fictional email](docs/demo.png)

*Real output of `phish-triage demo` for one of its eight fictional emails. The AI and VirusTotal
answers in the demo are simulated, and the output says so.*

## Contents

- [Try it in one minute](#try-it-in-one-minute)
- [Use it](#use-it)
- [How it works](#how-it-works)
- [How the verdict is calculated](#how-the-verdict-is-calculated)
- [Results](#results)
- [Status of the AI check](#status-of-the-ai-check)
- [Limits](#limits)
- [Privacy and safety](#privacy-and-safety)
- [Next steps](#next-steps)
- [Development](#development)
- [License](#license)

## Try it in one minute

Needs Python 3.11 or later. No keys, no cost, and no internet once installed.

Windows (PowerShell):

```powershell
git clone https://github.com/SpromBash/phish-triage.git
cd phish-triage
py -m venv .venv
.\.venv\Scripts\pip install -e .
.\.venv\Scripts\phish-triage demo
```

Linux or macOS:

```bash
git clone https://github.com/SpromBash/phish-triage.git && cd phish-triage
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/phish-triage demo
```

## Use it

The examples assume that the virtual environment is active (`.\.venv\Scripts\activate` on
Windows, `source .venv/bin/activate` elsewhere).

```bash
phish-triage analyze mail.eml                         # one email, local rules only
phish-triage analyze folder --report reports          # a folder, with Markdown and JSON reports
phish-triage analyze mail.eml --trusted-server mx.example.com   # also use SPF, DKIM and DMARC
phish-triage analyze mail.eml --virustotal            # look up its links; needs a free key
phish-triage analyze mail.eml --ai                    # ask Claude; needs your own paid key
```

- `--trusted-server` is the name of the server that received the email, as written at the start
  of its `Authentication-Results` header. An attacker can write a fake one, so without this
  option those results are not used.
- `--ai` shows the model, the data that would be sent and an estimated cost, and asks before
  sending anything.
- Keys go in `.env`. Copy `.env.example` and write them there.

## How it works

```mermaid
flowchart LR
    A[.eml file] --> B[Read headers, links<br>and attachments]
    B --> C[Local rules]
    B -. --virustotal .-> D[VirusTotal:<br>existing reports only]
    B -. --ai .-> E[Claude: signs<br>with a quote]
    E --> F[Discard quotes that<br>are not in the email]
    C --> G[Add up points]
    D --> G
    F --> G
    G --> H[Verdict, reasons,<br>what was not checked,<br>next action]
```

Nothing in the email is opened or run, and no link is visited.

## How the verdict is calculated

The score is a sum. Each rule counts once, and nothing takes points away: an attacker controls
the text and can also pass SPF, DKIM and DMARC, so none of that proves good intentions.

| Score | Verdict |
|---:|---|
| 0-29 | `low risk`: few signs found. It does not mean that the email is safe |
| 30-59 | `suspicious` |
| 60 or more | `malicious` |

If a check was not done, the verdict says `PARTIAL` and lists what is missing.

| Points | Rule |
|---:|---|
| 40 | Attachment with a double extension |
| 40 | VirusTotal: 3 or more engines call a link malicious |
| 30 | Dangerous attachment type |
| 25 | DMARC failed: the visible sender is not authenticated |
| 25 | Link shows one domain and goes to another |
| 25 | Domain resembles a known brand |
| 20 | Sender name does not match its domain |
| 20 | Link goes to an IP address |
| 20 | Long random text, often used to confuse filters |
| 15 | Replies go to another domain |
| 15 | Domain uses special characters (punycode) |
| 15 | No link goes to the sender's own domain |
| 15 | VirusTotal: 1 or 2 engines call a link malicious |
| 15 | AI: asks for passwords, codes or card details |
| 15 | AI: asks for money |
| 10 | SPF or DKIM failed |
| 10 | Link shortener hides the destination |
| 10 | VirusTotal: 3 or more engines call a domain malicious |
| 10 | AI: pretends to be someone else |
| 5 | Return-Path uses another domain |
| 5 | VirusTotal: 1 or 2 engines call a domain malicious |
| 5 | AI: pressure to act fast |
| 5 | AI: other sign of deception |

Rules that describe the same problem do not add up: only the strongest counts. All the AI signs
together give 30 points at most, so the AI alone can never reach `malicious`. Weights and
thresholds are in one file: [`scoring.py`](src/phish_triage/scoring.py).

### Why three VirusTotal detections are not enough for `malicious`

They give 40 points, which is `suspicious`. That already means keeping the email out of the
inbox, and any other sign worth 20 points makes it `malicious`. Three detections alone do not,
because:

- engines make mistakes and can copy each other, so three detections are not three independent
  proofs;
- a hacked website can be detected while the email that links to it is legitimate;
- a report describes the link on the day it was analysed, not today;
- in this measurement only one test email had a link with three or more detections. One case is
  not enough to justify a stronger rule.

## Results

Measured once on 2026-12-25, with version
[`v0.1.0`](https://github.com/SpromBash/phish-triage/tree/v0.1.0) and the weights already frozen.

**How.** 40 emails, half phishing and half legitimate, were split at random before seeing any
score: 20 to adjust the rules and 20 kept apart for this test. Each group had:

- 10 phishing emails, from the 1,000 newest samples of
  [phishing_pot](https://github.com/rf-peixoto/phishing_pot);
- 7 recent legitimate emails from my own mailbox;
- 3 old legitimate emails from the
  [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/).

With the first weights, the rules flagged 0 of the 10 phishing emails of the adjustment group.
Two rules were added because of that: the random filler text and "no link goes to the sender's
own domain".

**What came out**, for the 20 emails kept apart:

| Version | Real type | `low risk` | `suspicious` | `malicious` |
|---|---|---:|---:|---:|
| Local rules | Phishing | 3 | 7 | 0 |
| | Legitimate | 10 | 0 | 0 |
| Rules + SPF, DKIM, DMARC | Phishing | 3 | 7 | 0 |
| | Legitimate | 10 | 0 | 0 |
| Rules + VirusTotal | Phishing | 2 | 7 | 1 |
| | Legitimate | 10 | 0 | 0 |
| All three | Phishing | 2 | 7 | 1 |
| | Legitimate | 10 | 0 | 0 |

In campaigns not seen while adjusting, the rules flagged 2 of 5, and 3 of 5 with VirusTotal.
"Seen" means that the email links to the same domain as some email of the adjustment group.

**What it missed**

| Email | Score | Why |
|---|---:|---|
| `pot-14` | 0, or 5 with VirusTotal | The subject uses look-alike letters, which no rule checks. It passed SPF and DKIM |
| `pot-20` | 15 | Money fraud written as plain text, without links. Only the different reply address counted |
| `pot-08` | 25, or 30 with VirusTotal | Fake phone bill. One sign was not enough without VirusTotal |

**Why these numbers look better than they are**

- Five of the seven hits come from campaigns that were also in the adjustment group.
- One sign carries the result. Without the filler text rule, the rules would have flagged 1 of 10.
- `pot-06` and `pot-08` got points partly by accident: Outlook had rewritten their links, so the
  visible domain and the real one no longer matched. The same can happen to legitimate emails.
- Many samples are casino spam rather than classic phishing.
- The phishing and the legitimate emails come from different sources, and some from different
  decades.
- No legitimate email was flagged, but there were only ten. The real rate could still be as high
  as about 26% (95% confidence).
- My own emails were not sent to VirusTotal, for privacy. Its false alarms on recent legitimate
  email were not measured.
- The AI check was not measured at all.

The emails are not published. The scripts are in [`scripts/`](scripts).

## Status of the AI check

**The connection to the Claude API has been tested with simulated answers only. No real call has
been made.** The tests cover how the request is built, how private data is removed, how the
answer is validated, the score, the cache and the errors. They do not show:

- that a real request works from start to end;
- how well the model finds phishing: there are no accuracy figures for the AI;
- how the real model reacts to emails that try to give it orders. The tests show that such an
  email cannot lower its score, even if the AI obeys it.

## Limits

- It does not read images, QR codes or the content of attachments. It does not flag zip files.
- The brand list is short (25) and written by hand. Other brands are not recognised.
- Newsletters whose visible links go through a tracking domain can get 25 points for nothing.
- Without `--ai`, a fraud that only uses words gets few points or none.
- It believes the first `Authentication-Results` header with the name you give. If your server
  does not add its own, a fake one could be believed.
- The free VirusTotal API does not allow commercial use: a company would need the paid one.

## Privacy and safety

- **By default nothing leaves your computer.** The program can only connect to VirusTotal and to
  the Claude API, and only if you ask for it. The tests fail if it tries to connect.
- **VirusTotal:** it only reads existing reports and never submits anything. Links that seem to
  carry personal data or tokens are not sent: only their domain is, if it looks clean. "No
  report" is shown as unknown, not as safe.
- **AI:** email addresses, numbers of 7 or more digits and the recipient's name are replaced by
  labels, and links are reduced to their domain. Names of other people, postal addresses and
  company names can remain.
- **Local cache:** `.cache/` keeps the VirusTotal answers without the links, and the AI answers
  with short quotes from the emails. Git ignores it.
- **Output:** links are always disabled (`hxxps://example[.]com`), and control characters and
  Markdown from the email are neutralised.

## Next steps

For v0.2:

- Read the real destination inside links rewritten by Outlook, without visiting it.
- Detect look-alike letters in the subject.
- Improve on fraud without links.
- Measure again with new emails from varied campaigns. The ones used here cannot be a clean test
  again.

## Development

```bash
pip install -e ".[dev]"
python -m pytest
ruff check .
```

The tests need no keys and no internet. `scripts/find_leaks.py` checks that no data of private
emails ended up in the repository, its reports or its history.

## License

[MIT](LICENSE). The emails in this repository are fictional and use reserved domains.
