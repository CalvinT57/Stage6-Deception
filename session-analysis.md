# Session Analysis

**Student:** Calvin Trammell  
**Candidate Badge:** UBI-2026-0154  
**Date:** August 3, 2026
UBI-A6-SHARED-B1

## Overview

The replay dataset was analyzed after normalization and session reconstruction. Events were grouped by connection identifier, source IP address, protocol, and timestamp to rebuild attacker activity.

## Findings

The analysis identified repeated authentication attempts across multiple protocols. Successful authentication events were followed by payload download and command execution activity when present.

Infrastructure clustering grouped related sessions based on common network characteristics and replay identifiers. Payload hashes were extracted without executing any downloaded content.

## Results

Analysis completed successfully with:

- 250000 normalized events
- 252 unique source IP addresses
- 4 unique payload hashes
- 586 successful authenticated connections

The resulting analysis was exported to:

- reports/analysis-summary.json
- reports/credential-analysis.json
- reports/infrastructure-clusters.json
- reports/payload-hashes.json
- reports/command-session-analysis.json
- submission/stix-bundle.json