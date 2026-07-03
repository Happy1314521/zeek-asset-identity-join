# Zeek Asset Identity Join

Zeek scripts for building asset identity records from ARP and DHCP, then enriching those records with `software.log` and `known_services.log` observations.

The project is designed for passive network asset discovery in environments where ARP and DHCP are visible near the access layer.

## What It Does

```text
custom ARP observations
  + Zeek DHCP observations
  -> join by normalized MAC
  -> arp_dhcp_join_stage1.log

arp_dhcp_join_stage1 records
  + software.log observations
  + known_services.log observations
  -> attach by host IP
  -> assets_join_state_stage2.log
```

The core model is:

```text
MAC is used as the identity anchor.
IP is used as the enrichment anchor.
```

## Requirements

- Zeek 8.x, validated against Zeek 8.0.0 style APIs.
- Traffic visibility for ARP and DHCP if you want complete identity joins.
- `policy/protocols/conn/known-services` and `base/frameworks/software` enabled by the included loader.

## Quick Start

Run against a pcap:

```bash
zeek -C -r sample.pcap scripts/__load__.zeek
```

Run on an interface:

```bash
zeek -i eth0 scripts/__load__.zeek
```

Expected output logs:

```text
arp.log
arp_dhcp_join_stage1.log
assets_join_state_stage2.log
```

## Repository Layout

```text
scripts/
  __load__.zeek
    Loader for the whole pipeline.

  00_common.zeek
    Shared helpers for MAC normalization, IP/MAC validation, relation checks,
    and standalone/cluster-manager aggregation checks.

  00_config.zeek
    Optional Zeek policy loads that add useful asset context fields.

  01_arp_assets.zeek
    Custom ARP request/reply log writer.

  02_arp_dhcp_join.zeek
    Stage 1: join ARP and DHCP by normalized MAC.

  03_attach_software_knownservices.zeek
    Stage 2: enrich JoinRec records with software and known-services data.
```

## Output Logs

| Log | Purpose |
| --- | --- |
| `arp.log` | Custom ARP request/reply observations. |
| `arp_dhcp_join_stage1.log` | ARP and DHCP observations joined by normalized MAC. |
| `assets_join_state_stage2.log` | Final asset identity records enriched with software and known-services observations. |

## Important Semantics

- `arp.log` is custom output from `01_arp_assets.zeek`; it is not a default Zeek log.
- `arp_dhcp_join_stage1.log` is written only when both ARP and DHCP exist for the same normalized MAC within the cache window.
- `software.log` and `known_services.log` do not create final asset records by themselves. They only enrich an existing `JoinRec`.
- Enrichment is asset-level by host IP. When both software and known-services exist, the final log may output the Cartesian product of software and service observations.
- In cluster mode, aggregation is performed on the manager node.

## Tuning

| Option | Default | Meaning |
| --- | --- | --- |
| `AssetsJoin::cache_expire` | `300secs` | How long ARP/DHCP observations wait for their peer side by MAC. |
| `AssetsAttachJoinState::cache_expire` | `900secs` | How long IP buckets keep early software/services observations. |
| `AssetsAttachJoinState::state_wait` | `30secs` | Quiet window before a `JoinState` is flushed to the final log. |

Example:

```zeek
redef AssetsJoin::cache_expire = 5mins;
redef AssetsAttachJoinState::state_wait = 15secs;
```

## Documentation

- [Architecture](docs/architecture.md)

## Limitations

- If only ARP or only DHCP is visible for a device, the custom ARP log or Zeek DHCP log may still exist, but no `JoinRec` is created.
- If ARP is observed across a routed boundary, the MAC address may be a gateway MAC rather than the endpoint MAC.
- IP reuse can cause wrong enrichment if cache windows are too large for the environment.
- Software and services are attached by host IP. This is not a strict per-port software-to-service binding.
