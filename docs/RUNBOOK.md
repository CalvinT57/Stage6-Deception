# Stage 6 Runbook

## Requirements

- Ubuntu Linux
- Python virtual environment
- Replay dataset
- Python 3.12
- pytest
- Make

## Setup

Activate the virtual environment.

```bash
source .venv/bin/activate
```

## Execute Tests

```bash
make test
```

Expected Result

- All tests pass successfully.

## Normalize Replay Data

```bash
make ingest
```

Expected Result

- 250000 normalized events written to:

```
replay/derived/normalized-events.jsonl
```

## Analyze Events

```bash
make analyze
```

Expected Result

Reports generated in:

```
reports/
```

Artifacts generated in:

```
submission/
```

## Generated Outputs

- STIX Bundle
- Credential Analysis
- Infrastructure Clusters
- Payload Hashes
- Command Session Analysis
- Analysis Summary
- Sigma Detection
- Suricata Detection Rule