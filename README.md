# Stage 6 Deception Analysis Pipeline

## Overview

This project processes the supplied sealed honeypot replay through a reproducible Python pipeline. It validates and normalizes raw events, reconstructs reordered sessions, analyzes credentials, protocols, infrastructure clusters, payload hashes, and command-level activity, and produces STIX 2.1 and detection content.

## Safety

Captured payloads are never executed. The sealed replay remains unchanged. Each normalized event contains a raw locator connecting it to the source file, line number, and event ID.

## Requirements

- Ubuntu Linux
- Python 3.12
- Python virtual environment at `.venv`
- GNU Make
- pytest
- Sealed replay at `replay/raw/honeypot-replay.jsonl`

## Reproduce the Project

Activate the environment:

```bash
source .venv/bin/activate
