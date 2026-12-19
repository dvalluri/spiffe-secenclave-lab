# spiffe-secenclave-lab

A home lab for **short-lived cryptographic identities** with SPIFFE and SPIRE.
The hardware goal is to keep the CA keys inside a network secure enclave
("secenclave") built from an NXP microcontroller.

This is a personal learning project. It is not production software, the
hardware is a development board, and parts of the threat model are explicitly
out of scope. See [docs/threat-model.md](docs/threat-model.md).

> **SPIRE still uses test-only CA keys on disk.** In a separate
> [Milestone 4 hardware test](docs/board-proof.md), the FRDM-MCXN947
> recovered two P-256 signing keys from an encrypted master stored in
> board flash. The host verified fresh signatures using only public keys.
> The [software baseline](docs/spire-baseline.md) runs independently.

## Try it without root

On Linux x86-64 with Go 1.25.6 or newer, Bash, curl, jq, Python 3 and
util-linux, run these commands from the repository root.

```bash
scripts/spire-lab fetch
scripts/spire-lab build-demo
scripts/spire-lab demo --loopback
```

The demo starts a temporary SPIRE server and agent, issues three X.509-SVIDs,
and checks an authenticated ping, both directions of peer rejection, and a
fourth workload with no registration. A successful run reports
`passed: 7  failed: 0`. For separate network namespaces and Unix users, see
[the namespace demo](docs/spire-baseline.md#namespace-demo).

## Try the board proof

With the MCUXpresso SDK installed, `scripts/board-lab build` cross-compiles
the SRAM firmware and builds the Go verifier. Run
`scripts/board-lab test` for local checks without USB access. Read the
[board requirements and recovery steps](docs/board-proof.md) before
running the hardware test. It interrupts the current application, creates
a disposable identity and checks fresh signatures against pinned public keys.
Only the optional [`store` step](docs/board-proof.md#store-the-encrypted-master-on-the-board)
programs data flash. Check the application's reservations first.

<!-- TODO: photo of the FRDM-MCXN947 board on its dedicated secenclave link -->
<!-- ![FRDM-MCXN947 secenclave](docs/images/secenclave-board.jpg) -->
*[Photo placeholder: FRDM-MCXN947 on the dedicated secenclave Ethernet link]*

## Goals

1. **Workload identity everywhere.** SPIFFE/SPIRE issues X.509-SVIDs with a TTL of
   about 1 hour, rotated automatically, to every node and workload.
2. **No CA private key on a general-purpose computer.** The root and the issuing
   CA keys live on the secenclave board, protected by its PUF-backed device key. The SPIRE server
   asks the board for every CA signature, including every workload SVID.
3. **A documented root of trust.** The root comes from an offline key ceremony
   with a paper backup.
4. **Scale without buying hardware.** You can add any number of virtual nodes as
   Linux network namespaces, alongside real hardware nodes.
5. **Be honest about trust.** Namespace nodes and hardware nodes have different
   trust levels, and the docs say so plainly.
6. **Room to grow.** Phase 2 adds a second, mirrored secenclave board for active-active
   fault tolerance. The Phase 1 board client already takes a list of boards.

## Hardware

| Role | Device | Notes |
|---|---|---|
| SPIRE server, a SPIRE agent, namespace nodes | AMD Ryzen devbox (Linux) | Also the only host on the secenclave link |
| Physical node | Raspberry Pi 5 | Runs a SPIRE agent (Milestone 7) |
| Network secure enclave (secenclave) | NXP FRDM-MCXN947 | Ethernet only, on a dedicated link. A second board comes in Phase 2 |
| Home router | TP-Link Archer AX23 | No reliable LAN VLAN isolation, so the LAN is treated as untrusted |

## Planned hardware architecture

```
                    OFFLINE (air-gapped laptop, key ceremony)
                    root seed + issuing seed  -->  paper backup
                                  |
                                  | one-time import during the ceremony (Milestone 6)
                                  v
 +--------------------------------------------------------------------------+
 |  FRDM-MCXN947  "secenclave"                                              |
 |   - CA key material stored only in device-wrapped form                   |
 |   - signing done in the ELS security subsystem (ECDSA P-256)             |
 |   - device-wrapped TLS identity key and mutual TLS listener              |
 |   - allow-list of SPIRE server client certs; logs every signature        |
 +-----------------------------------+--------------------------------------+
                                     |  dedicated Ethernet (2nd NIC / USB NIC)
                                     |  mTLS; NOT bridged to the home LAN
 +-----------------------------------+--------------------------------------+
 |  Ryzen devbox                                                             |
 |   spire-server                                                            |
 |     +- UpstreamAuthority plugin --> board: "sign this intermediate"       |
 |     +- KeyManager plugin --------> board: "sign this digest"              |
 |        (both share one Go board client: list of boards + failover)        |
 |   spire-agent (host)                                                      |
 |   br-lab bridge                                                           |
 |     +- ns lab-node-0001 (uid 47001) 10.77.0.11                           |
 |     +- ns lab-node-0002 (uid 47002) 10.77.0.12                           |
 |     +- ... N namespaces (shared kernel: NOT a security boundary)          |
 +-----------------------------------+--------------------------------------+
                                     | home LAN (untrusted, no VLANs)
                          +----------+----------+
                          | Raspberry Pi 5      |
                          | spire-agent         |
                          +---------------------+
```

### Key hierarchy

| Key | Generated | Stored | Used for | Plugin |
|---|---|---|---|---|
| Root CA | Offline ceremony, from a seed backed up on paper | secenclave board, device-wrapped | Signing SPIRE's intermediate CA certificates (rare) | UpstreamAuthority |
| Issuing (intermediate) CA keys | Derived on the board per CA rotation from a ceremony master seed (paper-backed) | secenclave board, never exported | Signing every X.509-SVID and JWT-SVID | KeyManager |
| Board TLS identity | On the board | secenclave board, device-wrapped / ELS slot | mTLS server identity toward the SPIRE server | none |
| SPIRE server's client cert for the secenclave link | Ryzen box | Ryzen disk (low value, can be revoked) | Authenticating to the board | none |

**Why two plugins?** In SPIRE, the *KeyManager* holds the key that actually
signs SVIDs, and the *UpstreamAuthority* signs SPIRE's own CA certificate.
To keep both keys off the server you need both plugins. The full reasoning is
in [docs/research-findings.md](docs/research-findings.md).

## Trust levels (summary)

| Level | What | Why it is trusted (or not) |
|---|---|---|
| T0 | Offline ceremony and paper backup | Never networked |
| T1 | secenclave board | Dedicated hardware, device-wrapped keys, single-purpose firmware |
| T2 | SPIRE server host (Ryzen) | Holds no CA keys, but it **decides who gets which identity** |
| T3 | Hardware nodes (Pi 5) | Separate kernel and machine |
| T4 | Namespace nodes | **Share one kernel with each other and with the SPIRE server.** Useful for scale and topology, not for isolation |
| none | Home LAN | No VLAN isolation. Assume an attacker can reach it |

Details: [docs/trust-levels.md](docs/trust-levels.md).

## Milestones (Phase 1)

Each milestone stops for review before the next one starts.

- [x] **1. Repo skeleton.** README, license, `.gitignore`, threat model, trust levels
- [x] **2. Namespace lab.** Scripts to create and destroy N namespace nodes on a bridge
- [x] **3. Software-only SPIRE baseline.** Test-only software keys; two namespace nodes talk over mTLS using SVIDs
- [ ] **4. Board firmware.** Cold-boot recovery from replicated flash and [digest signing over MCU-Link](docs/board-proof.md#sign-a-digest-over-mcu-link) passed. The mTLS listener, caller authorization and signature log remain.
- [ ] **5. SPIRE plugins (Go).** All CA signing goes to the board; board list and failover
- [ ] **6. Key ceremony.** Offline root and issuing seed generation, paper backup, import, wipe
- [ ] **7. Pi 5 joins** as a physical node

### Later (not Phase 1)

- TPM node attestation using the Ryzen fTPM, documenting the
  [faulTPM](https://arxiv.org/abs/2304.14717) caveat (AMD fTPM state can be
  extracted with voltage fault injection, given physical access)
- Anti-tamper hardening, and moving the board into a locked lifecycle state
- Post-quantum signing (ML-DSA)
- A second secenclave board with mirrored keys, active-active

## Repository layout

```
scripts/
  board-lab              build and check the hardware proof and flash storage
  labctl                 create/grow/destroy namespace nodes (Milestone 2)
  test-lab.sh            integration test for labctl (needs root, isolated names)
  spire-lab              fetch/start/stop SPIRE, register nodes (Milestone 3)
  spire-demo.sh          mTLS and rejection checks on loopback or in namespaces
  lib/common.sh          shared naming/config helpers
  lib/spire.sh           SPIRE paths, version and identity helpers
spire/
  server.conf            SPIRE server config (TEST-ONLY disk KeyManager for now)
  agent.conf             host agent config (unix workload attestor)
cmd/
  board-proof/           Go challenge generator and P-256 verifier
  mtls-demo/             go-spiffe mTLS client/server that checks exact peer IDs
firmware/
  key-proof/             FRDM-MCXN947 ELS firmware and MCU-Link RAM loader
docs/
  board-proof.md         hardware test results, safety limits and cold-boot steps
  spire-baseline.md      Milestone 3 design, security decisions, findings
  namespace-lab.md       how namespace nodes work, firewall notes, limits
  threat-model.md        assets, adversaries, what is and is not defended
  trust-levels.md        hardware nodes vs. namespace nodes, and why it matters
  research-findings.md   verified facts behind the design (SPIRE, MCXN947, TLS)
  images/                board photos (no serial-number stickers!)
LICENSE                  Apache-2.0
```

## Secrets policy

This repo is public. Private keys, seeds, join tokens, PINs, PUF activation
codes or key codes, wrapped keys and device serial numbers are **never** committed.
[.gitignore](.gitignore) blocks common patterns, but it is only a safety net.
Review `git diff --cached` before every commit. Crop serial-number stickers
out of board photos.

## License

[Apache License 2.0](LICENSE). This matches the SPIFFE/SPIRE ecosystem, and the
plugin code will be built against SPIRE's Apache-2.0 plugin SDK.
