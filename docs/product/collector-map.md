# Collector Product Map

Status: Phase 0 classification baseline

This document classifies existing collectors by their role in the first-response product. It is a product/semantic map, not a claim that every individual detection in a collector is already perfectly classified.

| Collector | Product role | Default evidence class | Direction |
|---|---|---|---|
| `file_scanner` | Core threat evidence | `MALICIOUS_BEHAVIOR` | Keep/deepen; exact malicious hash may be `CONFIRMED_INDICATOR` |
| `network_scanner` | Core threat evidence | `MALICIOUS_BEHAVIOR` | Keep/deepen; correlation with process/persistence is high value |
| `process_scanner` | Core threat evidence | `MALICIOUS_BEHAVIOR` | Keep/deepen; command-line evidence is central |
| `persistence_scanner` | Core threat evidence | `MALICIOUS_BEHAVIOR` | Keep/deepen |
| `scheduled_task_scanner` | Core threat evidence | `MALICIOUS_BEHAVIOR` | Keep/deepen on Windows |
| `eventlog_scanner` | Core threat evidence | `MALICIOUS_BEHAVIOR` | Keep/deepen; 4104 and 4688 syntax/context remain supporting until stronger evidence exists; future Sigma-compatible direction |
| `service_scanner` | Core threat evidence | `MALICIOUS_BEHAVIOR` | Keep, but validate benign service patterns |
| `memory_scanner` | Core threat evidence | `MALICIOUS_BEHAVIOR` | Keep, high-value but difficult; require strong FP validation |
| `dns_scanner` | Core threat evidence | `MALICIOUS_BEHAVIOR` | Keep; distinguish IOC from weak DGA/tunnel heuristics |
| `hosts_scanner` | Core/supporting mixed | `MALICIOUS_BEHAVIOR` | Keep; audit protected-domain findings for benign policy cases |
| `prefetch_scanner` | Historical execution evidence | `FORENSIC_TRACE` | Keep Windows-first; add true event time |
| `amcache_scanner` | Historical execution evidence | `FORENSIC_TRACE` | Keep Windows-first; add true event time |
| `ps_history_scanner` | Historical command evidence | `FORENSIC_TRACE` | Keep; privacy/sensitive-evidence rules remain important |
| `port_scanner` | Attack surface | `EXPOSURE` | Supporting only; an open port alone is not compromise evidence |
| `credential_scanner` | Sensitive-material exposure | `EXPOSURE` | Supporting only; existence is not credential theft |
| `security_config_scanner` | Hardening/posture | `POSTURE` | Report separately from threat assessment |
| `certificate_store_scanner` | Trust/posture | `POSTURE` | Supporting; do not infer compromise from weak/expired cert alone |
| `browser_scanner` | Extension anomaly/context | `ANOMALY` | Supporting by default; curated known-malicious IDs can be confirmed |
| `attack_vector_scanner` | Suspicious artifact context | `ANOMALY` | Supporting; ISO/VHD/XLL/CHM presence alone must not drive assessment |
| `usb_scanner` | Investigative context | `CONTEXT` | Optional/supporting; useful mainly with an incident story |
| `vulnerability_scanner` | Vulnerability management | `POSTURE` | Disabled/deferred; not part of core compromise-assessment direction |

## Audit priority

The module defaults are only a migration safety net. The next semantic audit should inspect individual finding kinds/titles in this order:

1. `file_scanner`
2. `network_scanner`
3. `process_scanner`
4. `persistence_scanner`
5. `scheduled_task_scanner`
6. `eventlog_scanner`
7. `service_scanner`
8. `memory_scanner`
9. `dns_scanner`
10. `hosts_scanner`

For each finding, decide whether it is actually malicious behavior, forensic trace, anomaly, exposure, posture, or context. Do not promote generic reputation/heuristic findings to confirmed evidence.

## Removal/defer candidates

Do not delete supporting collectors merely because they are not verdict-bearing. A first-response report can still use them to recommend hardening or explain risk. Remove/defer a collector when its maintenance/noise cost exceeds its investigative value.

The vulnerability scanner is the clearest current defer candidate because reliable package/version/CVE matching is a separate product problem and the scanner is already intentionally excluded from profiles.
