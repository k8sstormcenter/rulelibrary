# Unexpected Ingress Network Traffic (R0012)

Detects inbound network traffic from a peer that is not whitelisted by the
application profile — the ingress mirror of R0011. A peer may be whitelisted by
address (`cp.was_address_in_ingress`) or by identity
(`cp.was_selector_in_ingress`, matching the peer's namespace and pod labels).

## Rule expression

```
event.pktType == 'HOST'
  AND !net.is_private_ip(event.dstAddr)
  AND !cp.was_address_in_ingress(containerId, event.dstAddr)
  AND !cp.was_selector_in_ingress(containerId, event.dstNamespace, event.dstPodLabels)
```

## MITRE

- Tactic: TA0011 (Command and Control)
- Technique: T1071 (Application Layer Protocol)
