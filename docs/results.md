# Results

[Back to the README](../README.md)

**It is not a reliable phishing detector.** It sorts and explains; the analyst decides. In the
only measurement so far, its local rules flagged:

| | Flagged by the local rules |
|---|---:|
| All the phishing emails kept apart for the test | **7 of 10** |
| Only those from campaigns not seen while adjusting the rules | **2 of 5** |

The two numbers differ because five of the seven hits belong to campaigns that were already in
the emails used to adjust the rules. Almost everything depends on one sign, long random filler
text: without it, the rules would have flagged 1 of 10.

Measured once on 2026-12-25, with version
[`v0.1.0`](https://github.com/SpromBash/phish-triage/tree/v0.1.0) and the weights already frozen.

**To use the tool, take `v0.1.1` or later.** The numbers here belong to `v0.1.0`, on Python
3.12.10, and were not measured again. `v0.1.1` has the same rules and weights, but fixes how long
HTML is read: on more recent Python releases (seen on 3.11.18 and 3.14), `v0.1.0` can miss links
at the end of it and can go past its time limit.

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

The emails are not published. The scripts are in [`scripts/`](../scripts).
