# Recovering a signing identity on the FRDM-MCXN947

The first Milestone 4 experiment checks whether a board can sign fresh
challenges after losing its working keys. It uses ELS for all private-key
operations and Go for independent P-256 verification. SPIRE still uses the
[software baseline](spire-baseline.md).

## Results on one board

| Check | Result on 2026-12-18 |
|---|---|
| Create a fresh master, wrap it, delete it, restore it, sign two challenges | Passed |
| Recover both original public keys and sign fresh challenges after a system reset | Passed |
| Create a second master, then restore the first | Passed. The second master produced two different keys and the first recovered its original pair |
| Reject a modified digest and a signature checked with the other generation's key | Passed for both generations |
| Reject a warm reset as proof of power removal | Passed. The probe read `CMC_SRS=0x4010` and `verify --cold` exited with failure |
| Restore after disconnecting all power | Passed. The probe read `CMC_SRS=0x6` and both pinned keys verified fresh signatures |
| Recover on a second device | Untested. The wrapped object is intentionally bound to this chip |

After reconnecting power, the first probe command was
`scripts/board-lab verify --cold`. It read the power-on bit before the
RAM loader took over. The host supplied the original encrypted master.
Both public points matched the pins saved before power loss. Go verified
both fresh signatures and rejected changed digests and swapped keys.
ECDSA signatures can differ between runs.

This demonstrates recovery on the same chip. The experiment still depends
on the host for the encrypted record and the RAM image. It did not write
either to board flash.

## Scope and recovery

Use a dedicated FRDM-MCXN947 development board with debug open, the standard
boot ROM and a recoverable, idle application in flash. The loader expects
the standard RAM map, the vector table at zero, normal SDK clock setup and
core 1 held in reset. Stop other debug sessions and any active workloads.
Avoid running on an application using DMA or a watchdog. The probe interrupts
core 0 and replaces volatile application state. A RAM executable has the
same peripheral access as code in flash. Use a trusted build and host.

The test runs from SRAMX. It uses the ROM's PUF-backed device key in ELS
slots 0 and 1 solely as a derivation source. It checks that the temporary
general-purpose slots are free before use and releases its own keys. It
never enrolls the PUF, reads out its activation code, writes flash, changes
the device lifecycle, provisions secure boot or locks debug. Reset returns
control to the existing flash image. If the probe disconnects during a
run, remove all board power, then reconnect to restart the existing image.

Only the encrypted master, two public keys and file metadata persist on the
host. Keep this state private and out of Git. Removing the file discards the
local test identity. Any copies remain usable on this board.

## Run the proof

Use Linux, Bash, Go 1.25.6 or later, and an initialized NXP MCUXpresso SDK
workspace with ELS/PKC installed. The tested environment used SDK 26.06.00
LTS, Arm GNU 14.2.1, west 1.5.0, CMake 3.30, Ninja, Python 3.12, pyOCD 0.45.1
and pyelftools. Activate the SDK environment so `west`, `arm-none-eabi-gcc`
and `python3` are on PATH. Use a Python environment with both `pyocd` and
`elftools`. Set `MCUX_SDK_ROOT` if the SDK root containing `MCUX_VERSION`
is somewhere other than `~/mcuxpresso-sdk/mcuxsdk`.

From the repository root, build and check the host tools and the RAM image
without attaching a board.

```bash
scripts/board-lab build
scripts/board-lab test
```

Connect exactly one FRDM-MCXN947 through its on-board MCU-Link with USB
debug access for your user. The following steps interrupt the board.

1. Create a **disposable** identity once.

   ```bash
   scripts/board-lab create
   ```

   Creation fails if the state already exists. Keep the original record.
   To make a second independent test identity, give both commands the same
   new `--state .data/board/other.wrapped` path.

2. After the installed application restarts, test recovery across a reset.

   ```bash
   scripts/board-lab verify
   ```

3. Disconnect **all** power sources, including any secondary USB or external
   supply. Wait ten seconds and reconnect MCU-Link. Let the flash application
   start. The first probe command after reconnecting must be the cold check.

   ```bash
   scripts/board-lab verify --cold
   ```

   Look for `power-on=true`, the same two SHA-256 fingerprints and `PASS`.
   The probe reads the latest reset cause from `CMC0->SRS` before changing
   core state. A software reset, reset button press or USB re-enumeration
   alone is insufficient. Each transaction ends with a system reset, so
   running the cold check again requires another power cycle. The reset
   register provides a local observation. Remote attestation remains out of scope.

If verification fails, keep the original record. Check for the correct
board, probe access, idle flash firmware and the same derivation labels.
An error with a line number refers to the `main.c` used for that build.
The host refuses bad file lengths, checksums, permissions or public points
before opening the probe. The checksum detects accidental corruption.
Anyone able to replace the entire state file can also replace its pins.

## How it works

The direct PUF import proposed in [the research notes](research-findings.md)
cannot be the signing seed. The boot ROM has already used the PUF input.
ELS marks this device key for CKDF, without the `ukgsrc` permission needed
for deterministic ECC key generation. The firmware checks these properties.

1. The board derives a privileged, device-bound wrapping key with ELS
   SP 800-108 CKDF and the dedicated `lab-wrap-v1` label.
2. On creation only, two ephemeral P-256 pairs inside ELS produce a random
   master by ECDH. This follows the NXP opaque PSA driver's shared-secret
   pattern. Only the public points enter ordinary SRAM. ELS wraps the master
   in a 48-byte RFC 3394 container and deletes the working copy.
3. Both commands import the wrapped master into ELS. CKDF derives a
   256-bit ECC input for each generation using the eight bytes `lab-sign`
   followed by a big-endian 32-bit generation number, 1 or 2. Deterministic
   ELS key generation consumes that input in place. A signing key signs one
   SHA-256 digest, then its slot pair is released. The test uses pairs 8–9,
   10–11 and 12–13 and checks cleanup before reporting success.
4. Go draws fresh random challenges, hashes them with a lab-specific prefix
   and verifies raw `r || s` signatures against P-256 public points. Creation
   stores `.data/board/proof.wrapped` with mode 0600 only after both proofs
   pass. Verification checks the exact pinned public points and leaves the
   file unchanged.

The [probe loader](../firmware/key-proof/probe.py) validates each ELF load
address against SRAMX, checks the mailbox in data SRAM and verifies writes
by reading them back. An emulated core reset starts the image from SRAMX
while preserving the ROM-initialized key. A system reset returns the board
to the installed image. The loader disables automatic debug unlock. See
[pyOCD session options](https://pyocd.io/docs/options.html).

## What this leaves open

The probe transfers the encrypted object over SWD. The host currently
provides storage and pins. The test has no general-purpose signing endpoint,
network listener or permanent provisioning step. A running debugger has full
control in this development lifecycle. Do not use any real CA or ceremony
material with it.

The next storage step is to put the opaque record in an explicitly reserved
board region with interruption-safe updates. The future signing protocol
also needs mutual TLS, caller authorization, rotation metadata, rate limits
and an audit trail. A separate import method for a portable master must be
proved before relying on paper recovery or mirroring. Copying this board's
wrapped file cannot establish cross-device recovery.
