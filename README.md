<p align="center">
  <img src="assets/icon-256.png" width="120" alt="unraid" />
</p>

# unraid

Unraid is a NAS/virtualization OS with a flexible array, Docker, and VM support.

A first-party [orca](https://github.com/argyle-labs/orca) plugin. It connects orca to an existing Unraid host through its GraphQL API; nothing is deployed.

## Instances

Each Unraid host is a core instance of plugin `unraid`:

| Field | Meaning |
| --- | --- |
| `config.routes` | Reachable URLs, tried in order. Empty means this host is the Unraid server and the API is reached on loopback. |
| `config.insecure` | Accept a self-signed TLS certificate. |
| `secrets.api_key` | Secret reference to the Unraid API key, sent as `x-api-key`. |

On loopback the host's emhttp `csrf_token` is sent as `x-csrf-token`.

## Seams

| Seam | What unraid provides |
| --- | --- |
| `topology` | Docker workloads per host. |
| `unit` | Unraid Docker containers: list, detail, restart, autostart, remove. |
| `storage` | User shares and NFS exports, through emhttp. |
| `diagnostics` | Power-loss shutdown, syslog, parity, disk, ZFS, SMB, NFS and VM findings. |
| `ups` | apcupsd state and configuration. |
| `permissions` | Share permissions under `/mnt/user`. |
| `backup` | The `unraid-config` kind: the flash configuration. |

## Tools without a core seam

`unraid.host.settings.set`, `unraid.mover.{run,status}`, `unraid.share.update`, `unraid.smb.share.set`, `unraid.parity.control`, `unraid.vm.{power,autostart,xml,availability}`, `unraid.docker.{adopt,set_icon}`. Each plans on `dryRun: true` and requires admin for both the plan and the apply.

## Schemas

The typed client is generated at build time from `schemas/<version>.introspection.json` and the operations in `queries/`.
