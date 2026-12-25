# phish-triage

Suspicious email triage for SOC analysts. It reads `.eml` files and gives each one an
explainable score: every reason shows its points and its evidence. It never opens links or
attachments.

## Try it in one minute

Needs Python 3.11 or later. No keys, no internet once installed, no cost.

```powershell
py -m venv .venv
.\.venv\Scripts\pip install -e .
.\.venv\Scripts\phish-triage demo
```

The demo uses fictional emails. Its AI and VirusTotal answers were written by hand, and the
output says so: `SIMULATED AI`.

## Use it

```powershell
.\.venv\Scripts\phish-triage analyze mail.eml --report reports
```

- Only the local rules run by default. Nothing leaves your computer.
- `--virustotal` looks up links in VirusTotal. Needs a free key.
- `--ai` asks Claude for signs of deception in the text. Needs your own paid key. It shows the
  model, the data that would be sent and an estimated cost, and asks before sending anything.

Keys go in `.env`: copy `.env.example`.

## Status of the AI check

**The connection to the Claude API has been tested with simulated answers only. No real call has
been made.** The tests cover how the request is built, how private data is removed, how the
answer is validated, the score, the cache and the errors. They do not show:

- that a real request works from start to end;
- how well the model finds phishing: there are no accuracy figures for the AI;
- how the real model reacts to emails that try to give it orders. The tests show that such an
  email cannot lower its score even if the AI obeys it.
