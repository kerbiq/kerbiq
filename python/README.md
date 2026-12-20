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

## Typical uses

- **Research data:** prove which version of a dataset, notebook or preregistration existed on a given date.
- **AI logs (EU AI Act, Art. 12):** seal log files or model outputs so later changes are detectable.
- **Releases and reports:** timestamp builds, exports and documents you may have to defend later.

## What gets verified

1. The SHA-256 of your file equals the stamped hash (computed locally).
2. The Algorand mainnet transaction exists and its note is `kerbiq/v1:sha256:<hash>`; for batches the Merkle path is recomputed to the root and the note is `kerbiq/v1:merkle-sha256:<root>`. Round and time come from the chain.
3. The post-quantum chain (up to a Falcon-signed Algorand state proof) is added to the proof 25 to 70 minutes after stamping: `kerbiq refresh file.kerbiq.json`. Cryptographic verification of that chain is on the roadmap.

Verification never contacts KERBIQ. Proof format: [PROOF-FORMAT.md](https://github.com/kerbiq/kerbiq/blob/main/PROOF-FORMAT.md). Same format as the [npm package](https://www.npmjs.com/package/kerbiq).

## Honest limits

KERBIQ proves that data existed at a point in time and has not changed since. It is not a notary, not a qualified eIDAS timestamp and not legal advice.

Source: https://github.com/kerbiq/kerbiq · Docs: https://kerbiq.eu/en/docs/ · Contact: info@kerbiq.de · MIT licensed.
