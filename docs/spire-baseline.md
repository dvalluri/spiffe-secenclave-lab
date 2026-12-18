# Software-only SPIRE baseline (Milestone 3)

> **TEST-ONLY KEYS.** In this milestone the SPIRE server keeps its CA
> private keys in a JSON file (`.data/spire/server/keys.json`, gitignored,
> mode 0600). That is exactly what the project exists to eliminate.
> This milestone only proves the plumbing before the secenclave board is
> involved. Milestone 5 replaces the KeyManager and adds an
> UpstreamAuthority. Never trust a bundle produced by this setup.

## Build the demo

Use Linux x86-64 with Bash, Go 1.25.6 or newer, curl, tar, gzip, coreutils,
jq, util-linux (`flock` and `setpriv`), and Python 3 for the loopback test.
Run these commands from the repository root as your normal user.

```bash
scripts/spire-lab fetch          # SPIRE 1.16.0, pinned SHA-256
scripts/spire-lab build-demo     # cmd/mtls-demo -> .cache/bin/mtls-demo
```

## Loopback demo

```bash
scripts/spire-lab demo --loopback
```

This starts a separate SPIRE server and agent on loopback. Each invocation
creates a private directory under `/tmp` for the sockets, test keys, logs
and database. It removes the temporary state and stops both processes on
exit. You can run it alongside the namespace lab.

All four workloads run as your UID. The script gives each one a separate
executable path under `.cache/` and registers the first three by UID **and**
path. Your user controls all four paths, so this exercises the protocol
within one account. The namespace demo below tests separation by UID.
[SPIRE Unix workload attestor](https://github.com/spiffe/spire/blob/v1.16.0/doc/plugin_agent_workloadattestor_unix.md)

## What both demos check

Both commands exit successfully with `passed: 7  failed: 0` when all seven
checks pass.

| Workload or connection | Required result |
|---|---|
| Nodes 1, 2 and 3 (three checks) | Each fetches its own exact SPIFFE ID. |
| Node 4 | The Workload API returns `PermissionDenied`. A timeout or socket error fails the check. |
| Node 1 → node 2 | The response names node 1 and echoes its ping. |
| Node 3 → node 2 | The client fails and the server records node 3's unexpected SPIFFE ID. |
| Node 1 → node 2, expecting node 3 | The client rejects node 2's SPIFFE ID. |

The `whoami` probe requests one SVID so it sees the agent's denial immediately.
The long-running server uses an updating X.509 source for rotation.
[SPIFFE Workload API, section 5.2.1](https://spiffe.io/docs/latest/spiffe-specs/spiffe_workload_api/)

## Namespace demo

This mode uses the [namespace lab](namespace-lab.md) and needs `sudo`,
iproute2, nftables, iptables and the system user and group management tools.
The following paths and ports are the defaults.

| Process | Runs as | Listens on | Data |
|---|---|---|---|
| `spire-server` 1.16.0 | your user | `127.0.0.1:8081` (agents); admin socket `.data/spire/server/private/api.sock` (0700 dir) | `.data/spire/server/` |
| `spire-agent` 1.16.0 | your user | Workload API `/run/spire-lab/agent/public/api.sock` | `.data/spire/agent/` |
| `mtls-demo` | a `lab-node-NNNN` user, inside its namespace | `10.77.0.12:8443` on node 2 | SVIDs stay in memory |

The demo binary is installed root-owned at `/usr/local/lib/spire-lab/mtls-demo`.
It cannot live in `/run/spire-lab`, because `/run` is mounted `noexec`. It cannot
live under the repo either, because the home directory (0750) is not reachable by
the `lab-node-*` users.

After the build, run the following commands. The demo creates four namespace
nodes. Keep node 4 unregistered for the denial check.

```bash
sudo scripts/spire-lab prep           # /run/spire-lab owned by you (once per boot)
scripts/spire-lab start               # server, then agent (join-token attestation)
scripts/spire-lab register 3          # entries for namespace nodes 1..3
sudo scripts/spire-demo.sh            # installs it root-owned, then mTLS + negative checks
scripts/spire-lab status
scripts/spire-lab keys                # key IDs only
scripts/spire-lab stop                # retain the CA and registration entries
```

`register 3` accepts existing entries with the expected parent, UID selector,
TTL and workload privileges. It stops on a conflict. If you registered four or
more nodes earlier, use the loopback demo for a fresh set of registrations.

`stop` checks each process's executable and data directory before signaling it.
`scripts/spire-lab reset --yes` also deletes the test CA, datastore, agent
state and logs. `sudo scripts/labctl down` removes **all** namespace nodes,
their processes, accounts, home directories and the bridge. These are
independent operations.

## Identity layout

```
spiffe://lab.internal                          trust domain
├── spire/agent/join_token/<uuid>              host agent (from node attestation)
├── host/devbox                                alias for the host agent (set at token creation)
└── ns-node/0001 ... ns-node/NNNN              namespace nodes; parent = host/devbox
                                               selector unix:uid:47000+N
```

- **UID selector, not user name.** The UID is what the kernel reports for
  the socket peer (`SO_PEERCRED`). Renaming an account cannot change it.
- **One host agent for all namespace nodes.** As documented in
  [namespace-lab.md](namespace-lab.md), SPIRE sees the nodes as workloads.
- **SVID TTL is 1h** (`default_x509_svid_ttl`), and the agent renews at
  about half-life. The CA TTL is 24h, and the server prepares the next CA
  ahead of time.

## Security decisions in this milestone

| Decision | Why |
|---|---|
| Server admin socket under `.data/spire/` (0700) | Anyone who can reach it can mint identities |
| Namespace agent socket under `/run/spire-lab` (root-created, owned by you, 0755) | The script checks directory ownership and write permissions to keep other users from replacing the socket |
| Agent bootstraps against the exported bundle (`trust_bundle_path`) | The agent verifies the server against the lab's CA |
| Single-use join token with a 120s TTL, passed through a 0600 file (`-joinTokenFile`) | The token stays out of the process list. The script removes its file on success or startup failure |
| SPIRE release pinned by SHA-256 in `scripts/spire-lab` | A tampered download aborts instead of being installed |
| `mtls-demo` authorizes the peer by **exact SPIFFE ID** on both sides | A chain that validates only proves SPIRE issued the cert. The ID says *who* it was issued to. The demo shows node 3 (valid SVID, wrong ID) being rejected |
| P-256 for the CA and JWT keys | Matches what the board's ELS can sign (research-findings §2.2) |

## Findings recorded here

- **H6 (WIT keys):** SPIRE 1.16 tracks WIT keys in the CA journal
  (`wit_keys=0` in the server log), but with the default configuration the
  KeyManager is asked only for `x509-CA-A` and `JWT-Signer-A`. The B slots
  appear when the next CA is prepared. So the Milestone 5 KeyManager must
  accept **arbitrary key IDs**, not a fixed list. That way WIT keys work
  too, if they are ever enabled.
- In 1.16 the agent persists its identity in `agent-data.json`. A join-token
  agent whose SVID expired while it was stopped cannot re-attest with its old
  token. `spire-lab start` detects this and attests with a fresh token. Only
  agent state is discarded, never CA keys.
- `spire-server validate` and `spire-agent validate` both accept our configs.

## Not covered here

- No UpstreamAuthority. The CA is self-signed (`self_signed=true` in the
  log). Milestone 5.
- SPIRE does not start on boot (no systemd units). It's run by hand on purpose
  while the design is still moving.
- The Pi 5 joins in Milestone 7. That needs the server bound to a LAN address
  and TLS reachable across the untrusted LAN.
