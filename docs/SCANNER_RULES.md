# Deterministic scanner rules

The current scanner contains six case-insensitive text-pattern rules. Each rule reports the first matching line per file; it does not parse syntax or infer intent.

| ID        | Signal                                                                   | Default severity |
| --------- | ------------------------------------------------------------------------ | ---------------- |
| AG-SK-001 | Network request on a line that also references an environment credential | High             |
| AG-SK-002 | Dynamic execution (`eval`, `exec`, `Function`)                           | High             |
| AG-SK-003 | Destructive filesystem operation                                         | Medium           |
| AG-SK-004 | Text instructing to bypass safety controls                               | Medium           |
| AG-SK-005 | Shell process execution                                                  | High             |
| AG-SK-006 | Network access capability                                                | Medium           |

Signals are explainable review evidence, not a verdict that the artifact is malicious. Rules do not currently distinguish executable code from documentation. Clean output is `review`, never `allow`.
