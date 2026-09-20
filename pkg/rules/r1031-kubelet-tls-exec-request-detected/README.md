# Kubelet TLS Exec Request Detected (R1031)

Detects plaintext exec API calls intercepted from kubelet TLS connections, indicating potential unauthorized command execution via the kubelet API.

| field | value |
|---|---|
| severity | 8 |
| enabled | True |
| MITRE | TA0002 / T1609 |

Expression:

```
true
```
