# Architecture

This document describes the publishable design of the asset identity join pipeline.

## Pipeline

```text
+-------------------+       +-------------------+
| ARP packets       |       | DHCP conversations |
+---------+---------+       +---------+---------+
          |                           |
          v                           v
+-------------------+       +-------------------+
| arp.log           |       | DHCP::log_dhcp    |
| custom ARP log    |       | Zeek DHCP log     |
+---------+---------+       +---------+---------+
          |                           |
          +-------------+-------------+
                        |
                        v
              +-------------------+
              | Stage 1           |
              | Join by MAC       |
              +---------+---------+
                        |
                        v
              +-------------------+
              | JoinRec           |
              | base identity     |
              +---------+---------+
                        |
                        v
              +-------------------+
              | Stage 2           |
              | JoinState         |
              +---------+---------+
                        |
          +-------------+-------------+
          |                           |
          v                           v
+-------------------+       +-------------------+
| software.log      |       | known_services.log|
| by host IP        |       | by host IP        |
+---------+---------+       +---------+---------+
          |                           |
          +-------------+-------------+
                        |
                        v
              +-------------------+
              | by_ip buckets     |
              | attach by IP      |
              +---------+---------+
                        |
                        v
              +-------------------+
              | final flush       |
              | timeout/done/key  |
              +---------+---------+
                        |
                        v
              +-------------------------------+
              | assets_join_state_stage2.log  |
              +-------------------------------+
```

## Main Data Structures

```text
ARP::Info
  One custom ARP observation.

DHCP::Info
  One Zeek DHCP conversation record.

AssetsJoin::JoinRec
  Stage 1 output. ARP and DHCP joined by normalized MAC.

AssetsAttachJoinState::JoinState
  Stage 2 in-memory state. A JoinRec plus attached software/services.

AssetsAttachJoinState::HostBucket
  IP bucket used as both reverse index and out-of-order cache.

AssetsAttachJoinState::Info
  Final log record written to assets_join_state_stage2.log.
```

## Script Layout

```text
00_common.zeek
  shared helper functions

00_config.zeek
  optional policy loads for richer Zeek logs

01_arp_assets.zeek
  custom arp.log

02_arp_dhcp_join.zeek
  ARP + DHCP -> JoinRec

03_attach_software_knownservices.zeek
  JoinRec + software + known_services -> final enriched output
```

## Stage 1: Identity Join

Stage 1 uses normalized MAC as the join key.

```text
ARP::Info
  -> arp_t[mac]

DHCP::Info
  -> dhcp_t[mac]

if arp_t[mac] and dhcp_t[mac] both exist:
  -> build JoinRec
  -> write arp_dhcp_join_stage1.log
```

Single-sided observations are not written to `arp_dhcp_join_stage1.log`.

```text
ARP-only:
  can write arp.log
  does not create JoinRec

DHCP-only:
  can write Zeek dhcp.log
  does not create JoinRec
```

## Stage 2: Enrichment Join

Stage 2 uses IP as the enrichment key.

```text
JoinRec arrives:
  create JoinState
  extract arp_orig_h, dhcp_assigned_addr, dhcp_client_addr
  add join_key to by_ip[ip].keys
  attach cached software/services from by_ip[ip]

Software::Info arrives:
  cache in by_ip[host].software
  if by_ip[host].keys exists:
    attach to each matching JoinState

Known::ServicesInfo arrives:
  cache in by_ip[host].knownservices
  if by_ip[host].keys exists:
    attach to each matching JoinState
```

`software.log` and `known_services.log` are enrichment sources. They do not create final asset records alone.

## Flush Rules

The final log is written by `flush_value()`.

There are three triggers:

```text
quiet_timeout:
  states[join_key] write_expire reached state_wait.

zeek_done:
  Zeek is stopping and remaining states are flushed.

duplicate_join_key:
  a new JoinRec would overwrite an existing state, so the old one is flushed first.
```

`Software::log_software` and `Known::log_known_services` do not write the final log. They only update state and refresh the quiet window.

## Output Shapes

| `attach_state` | Meaning |
| --- | --- |
| `base_only` | JoinRec exists, no software or service attached. |
| `software_only` | One output row per attached software record. |
| `knownservices_only` | One output row per attached service record. |
| `software_knownservices` | Software and services are expanded as a Cartesian product. |

## Cluster Behavior

```text
standalone:
  local node maintains caches and writes logs

cluster:
  worker nodes publish observations to manager
  manager maintains arp_t, dhcp_t, states, and by_ip
  manager writes joined logs
```
