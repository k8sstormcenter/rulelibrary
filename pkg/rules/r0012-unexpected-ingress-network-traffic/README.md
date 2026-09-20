# Unexpected Ingress Network Traffic (R0012)

Detecting unexpected ingress network traffic — an inbound connection whose peer is not whitelisted by the application profile ingress.

| field | value |
|---|---|
| severity | 8 |
| enabled | True |
| MITRE | TA0010 / T1041 |

Expression:

```
event.pktType == 'HOST' && !event.dstAddr.startsWith('127.') && event.dstAddr != '::1' && !cp.was_address_port_protocol_in_ingress(event.containerId, event.dstAddr, event.dstPort, event.proto) && !cp.was_selector_in_ingress(event.containerId, event.dstNamespace, event.dstPodLabels, event.dstPort, event.proto)
```
