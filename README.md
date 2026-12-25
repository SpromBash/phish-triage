# phish-triage

**Got a suspicious email? This program tells you how suspicious it is, and why.**

You give it an email saved as a file. It checks the sender, the links and the attachments, and
gives you a verdict with its reasons and what to do next. It is made for SOC analysts who have to
decide which email to look at first.

It never opens links or attachments. By default, nothing leaves your computer.

![Real output of the demo for one fictional email](docs/demo.png)

*Real output of the demo. The email is fictional, and its AI and VirusTotal answers are simulated.*

## 1. Install it and see the demo

You need Python 3.11 or later and Git. In Windows PowerShell:

```powershell
git clone https://github.com/SpromBash/phish-triage.git
cd phish-triage
py -m venv .venv
.\.venv\Scripts\pip install -e .
.\.venv\Scripts\phish-triage demo
```

The demo analyses eight fictional emails. It needs no keys, and no internet once installed.

<details>
<summary>Linux or macOS</summary>

```bash
git clone https://github.com/SpromBash/phish-triage.git && cd phish-triage
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/phish-triage demo
```

To analyse your own emails (step 2):

```bash
mkdir my-emails
.venv/bin/phish-triage analyze my-emails
.venv/bin/phish-triage analyze my-emails/message.eml
```

The program is tested on Linux and Windows. It has not been tested on macOS.

</details>

## 2. Analyse your own emails

**Save the email as an `.eml` file.** In Gmail, on a computer: open the email, click the three dots
and choose **Download message**. In other mail programs, look for *Save as* or *Download* and
choose `.eml`. Do not click anything inside the email.

**Put the files in a folder.** For example, create one called `my-emails` inside `phish-triage`:

```powershell
mkdir my-emails
```

**Analyse the folder**, or just one email:

```powershell
.\.venv\Scripts\phish-triage analyze my-emails
.\.venv\Scripts\phish-triage analyze my-emails\message.eml
```

**To save the result**, add `--report reports`. It creates a Markdown and a JSON report in the
`reports` folder.

## 3. Read the result

| Verdict | Points | What it means |
|---|---:|---|
| `LOW RISK` | 0-29 | Few signs found. **It does not mean that the email is safe** |
| `SUSPICIOUS` | 30-59 | Keep it out of the inbox and review it |
| `MALICIOUS` | 60 or more | Several signs, or very serious ones. Quarantine it |

- **Reasons:** each sign found, its points and the evidence. The score is their sum.
- **Not checked:** what the program could not check. The verdict then says `PARTIAL`.
- **Next:** what to do with the email.

`PARTIAL` is normal: the optional checks below are off until you ask for them.

## How it works

1. It reads the email file without opening anything in it.
2. It looks for signs of phishing: a fake sender, a link that shows one address and goes to
   another, a dangerous attachment, and so on.
3. Each sign adds points. Nothing takes points away.
4. The total gives the verdict.

[All the rules and their points](docs/how-it-works.md)

## Optional checks

Add them at the end of the `analyze` command.

| Option | What it adds | What it needs |
|---|---|---|
| `--trusted-server NAME` | Uses the SPF, DKIM and DMARC results. Without it they are ignored, because an attacker can fake them | The name of the server that received the email, at the start of its `Authentication-Results` header |
| `--virustotal` | Looks up the reputation of the links | A free VirusTotal key |
| `--ai` | Asks Claude for signs of deception in the text | Your own paid Claude API key. It shows the cost and asks before sending |

To add a key, copy `.env.example`, name the copy `.env` and write the key there. These two checks
send data to those services: [what is sent](docs/how-it-works.md#privacy-and-safety).

The AI check has been tested **with simulated answers only**, never with a real call.

## How reliable is it?

**It helps you decide, but it is not a reliable phishing detector.** In a small test with 20
emails, the local rules flagged:

| Phishing emails | Flagged |
|---|---:|
| All of them | **7 of 10** |
| Only those from campaigns not seen while adjusting the rules | **2 of 5** |

The first number looks better because five of its seven hits came from campaigns already seen.
Almost everything depends on one sign, long random filler text: without it, 1 of 10. None of the
10 legitimate emails was flagged, but ten are too few to be sure.

It does not read images, QR codes or the content of attachments, and it can miss frauds that only
use words.

The test used `v0.1.0`. Use `v0.1.1` or later, which has the same rules and fixes how long emails
are read.

[Full results, failures and limits](docs/results.md) · [All the limits](docs/how-it-works.md#limits)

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
