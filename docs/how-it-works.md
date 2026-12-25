# How it works, in detail

[Back to the README](../README.md)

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
thresholds are in one file: [`scoring.py`](../src/phish_triage/scoring.py).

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

## Limits

- It does not read images, QR codes or the content of attachments. It does not flag zip files.
- The brand list is short (25) and written by hand. Other brands are not recognised.
- Newsletters whose visible links go through a tracking domain can get 25 points for nothing.
- Without `--ai`, a fraud that only uses words gets few points or none.
- It believes the first `Authentication-Results` header with the name you give. If your server
  does not add its own, a fake one could be believed.
- The free VirusTotal API does not allow commercial use: a company would need the paid one.

## Status of the AI check

**The connection to the Claude API has been tested with simulated answers only. No real call has
been made.** The tests cover how the request is built, how private data is removed, how the
answer is validated, the score, the cache and the errors. They do not show:

- that a real request works from start to end;
- how well the model finds phishing: there are no accuracy figures for the AI;
- how the real model reacts to emails that try to give it orders. The tests show that such an
  email cannot lower its score, even if the AI obeys it.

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
