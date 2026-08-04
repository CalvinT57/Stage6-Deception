# Stage 6 Honeypot Analysis Runbook

## Purpose

This project ingests the sealed honeypot replay, normalizes raw events, reconstructs sessions, analyzes credentials, protocols, infrastructure clusters, payload hashes, and command-level activity, then produces STIX 2.1 and detection content.

## Requirements

- Ubuntu Linux
- Python virtual environment at `.venv`
- Sealed replay at `replay/raw/honeypot-replay.jsonl`

## Commands

Run all tests:

```bash
make test
