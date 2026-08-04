# Stage 6 Project Brief

**Student:** Calvin Trammell  
**Candidate Badge:** UBI-2026-0154  
**Date:** August 3, 2026


## Objective

The objective of Stage 6 was to build a reproducible deception analysis pipeline capable of processing the supplied sealed honeypot replay. The pipeline ingests raw replay data, normalizes events into a common schema, reconstructs attacker sessions, analyzes infrastructure and credential activity, extracts payload hashes, and produces threat intelligence outputs.

## Deliverables

The completed project produces:

- Normalized replay dataset
- Session reconstruction
- Credential analysis
- Infrastructure clustering
- Payload hash analysis
- Command session analysis
- STIX 2.1 bundle
- Sigma detection rule
- Suricata detection rule

## Verification

The pipeline is fully reproducible using:

make test

make ingest

make analyze

The project completed successfully with:

- 41 passing automated tests
- 250000 normalized replay events
- 252 unique source IPs
- 4 payload hashes
- 586 successful authenticated connections
