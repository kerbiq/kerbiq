# kerbiq (Python)

Tamper-evident timestamps for files, logs, datasets and AI output. Hash locally, anchor the SHA-256 on Algorand mainnet, get a small `.kerbiq.json` proof that anyone can verify **without trusting KERBIQ**. Standard library only, Python 3.9+.

```bash
pip install kerbiq
export KERBIQ_API_KEY=kq_...          # free key, 1,000 stamps per month: https://kerbiq.eu/en/api-key/
kerbiq stamp results.csv              # -> results.csv.kerbiq.json
kerbiq stamp ./dataset/               # whole folder: one transaction (Merkle batch), one proof per file
kerbiq verify results.csv.kerbiq.json results.csv
```

```python
import kerbiq

# a file
kerbiq.stamp_file("model-card.md")

# an AI output or a decision, without uploading it
res = kerbiq.stamp_text(answer, save_to="answer.kerbiq.json")

# a whole dataset in one transaction
kerbiq.stamp_files(["./data/raw"])

# verify later, against a public Algorand indexer only
r = kerbiq.verify_file("results.csv.kerbiq.json", "results.csv")
print(r["valid"], r["time"])
```


## Seal running logs (AI Act Art. 12, audit trails)

Every run seals only what was written since the last run; all logs of one run share one transaction. Same format as the npm package (`kerbiq-seal-v1`), so both can check each other's seals.

```bash
kerbiq seal agent.jsonl                 # e.g. from cron every hour
kerbiq seal --every 300 logs/*.jsonl    # or keep running
kerbiq verify-log agent.jsonl           # VALID, or which bytes were changed after sealing
kerbiq prove-line agent.jsonl 1234      # one entry for an auditor, without the rest of the log
```

```python
from kerbiq import seal_logs, verify_log
seal_logs(["agent.jsonl"])
print(verify_log("agent.jsonl")["valid"])
```

Each seal is a small manifest in `<log>.kerbiq/` (byte range, SHA-256, Merkle root over the lines, hash of the previous manifest) whose hash is stamped on Algorand. Logs must be append-only; after rotation start a new file and keep the old one with its `.kerbiq` folder. One stamp per log and run: hourly is about 720 per month (free plan), every 5 minutes about 8,640 (Developer plan).

## Typical uses

- **Research data:** prove which version of a dataset, notebook or preregistration existed on a given date.
- **AI logs (EU AI Act, Art. 12):** seal log files or model outputs so later changes are detectable.
- **Releases and reports:** timestamp builds, exports and documents you may have to defend later.

## What gets verified

1. The SHA-256 of your file equals the stamped hash (computed locally).
2. The Algorand mainnet transaction exists and its note is `kerbiq/v1:sha256:<hash>`; for batches the Merkle path is recomputed to the root and the note is `kerbiq/v1:merkle-sha256:<root>`. Round and time come from the chain.
3. The post-quantum chain (up to a Falcon-signed Algorand state proof) is added to the proof 25 to 70 minutes after stamping: `kerbiq refresh file.kerbiq.json`. `kerbiq verify` checks it completely, down to every Falcon signature.

Verification never contacts KERBIQ. Proof format: [PROOF-FORMAT.md](https://github.com/kerbiq/kerbiq/blob/main/PROOF-FORMAT.md). Same format as the [npm package](https://www.npmjs.com/package/kerbiq).

## Honest limits

KERBIQ proves that data existed at a point in time and has not changed since. It is not a notary, not a qualified eIDAS timestamp and not legal advice.

Source: https://github.com/kerbiq/kerbiq · Docs: https://kerbiq.eu/en/docs/ · Contact: info@kerbiq.de · MIT licensed.
