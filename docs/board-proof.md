# Recovering a signing identity on the FRDM-MCXN947

These Milestone 4 experiments check whether a board can sign fresh
challenges after losing its working keys. ELS handles private-key operations
and Go verifies P-256 signatures. The first experiment restores an encrypted
master supplied by the host. The [second experiment](#store-the-encrypted-master-on-the-board)
restores it from the board's own flash. SPIRE still uses the
[software baseline](spire-baseline.md).

## Results on one board

| Check | Result |
|---|---|
| Create a fresh master, wrap it, delete it, restore it, sign two challenges | Passed |
| Recover both original public keys and sign fresh challenges after a system reset | Passed |
| Create a second master, then restore the first | Passed. The second master produced two different keys and the first recovered its original pair |
| Reject a modified digest and a signature checked with the other generation's key | Passed for both generations |
| Reject a warm reset as proof of power removal | Passed. The probe read `CMC_SRS=0x4010` and `verify --cold` exited with failure |
| Restore after disconnecting all power | Passed. The probe read `CMC_SRS=0x6` and both pinned keys verified fresh signatures |
| Check the flash layout and program two copies of the original encrypted master | Passed. Both 8 KiB sectors were blank, then both 128-byte records passed readback |
| Recover directly from flash after a software reset | Passed. Both records matched, `CMC_SRS=0x4010` and both signatures verified with only the public pins |
| Recover directly from flash after disconnecting all power | Passed. Both flash records matched, `CMC_SRS=0x6` and both pinned keys verified fresh signatures |
| Sign a supplied digest with each generation over MCU-Link | Passed. Python verified both DER signatures and rejected a changed digest and the other key |
| Request a signature with the wrong public pin | Passed. Firmware rejected the request before signing. Both keys recovered on the next verification |
| Recover on a second device | Untested. The wrapped object is intentionally bound to this chip |

For the host-backed experiment, the first probe command after reconnecting power was
`scripts/board-lab verify --cold`. It read the power-on bit before the
RAM loader took over. The host supplied the original encrypted master.
Both public points matched the pins saved before power loss. Go verified
both fresh signatures and rejected changed digests and swapped keys.
ECDSA signatures can differ between runs.

For the flash experiment, `store` programmed the same wrapped master in two
locations. After a second power cycle, the first probe command was
`scripts/board-lab verify-flash --cold`. It sent two fresh digests
and received public points and signatures. The encrypted object field was
empty in both directions. Both experiments require the host to load the
executable into SRAM and verify the results.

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
never enrolls the PUF, reads out its activation code, changes the device
lifecycle, provisions secure boot or locks debug. Only `store` programs
flash. No command erases flash or installs an executable. A system reset
returns control to the existing flash image. If the probe disconnects,
let any programming finish before restarting the board. After a failed
`store`, use the [recovery table](#interpreting-flash-status) below.

Keep all state private and out of Git. Removing a host file leaves any
on-board copies intact. The original backup remains usable on this chip.

## Run the proof

Use Linux, Bash, a native C11 compiler (`cc`), Go 1.25.6 or later and an initialized NXP MCUXpresso SDK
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

## Store the encrypted master on the board

This step makes a **persistent change**. The existing application must leave
the entire range `[0x001e0000, 0x001e4000)` available for this lab on the
2 MiB MCXN947. Check the installed application's linker map, data stores,
update slots and erase policy. Blank space can still belong to an application.
On the tested board the installed vectors and executable matched the local
application build, and its three reserved sectors at the end of flash were
outside this range. Reserve the lab sectors in future firmware and update
tools before depending on their contents.

1. Stop active workloads. With the same board and the original
   `.data/board/proof.wrapped`, inspect the sectors and check the backup.
   Both commands reset the board without programming flash.

   ```bash
   scripts/board-lab flash-status
   scripts/board-lab verify
   ```

   For first use, look for `0x001e0000=blank  0x001e2000=blank` and a
   successful proof. Stop if the layout is uncertain or either sector is in use.

2. Keep power connected and store the existing disposable identity.

   ```bash
   scripts/board-lab store
   ```

   The host saves the two public points in `.data/board/proof.pins` before
   the probe starts. Existing pins must match. The board re-imports the
   backup, signs both challenges, checks the derived public points against
   the expected keys and releases its temporary ELS slots before writing.
   It inspects both sectors, checks each destination again, then programs
   and verifies one page at a time. A successful first run reports two
   programmed pages. Repeating the same command with two matching records
   skips programming. Keep the original host backup.

3. After the application restarts, verify from flash.

   ```bash
   scripts/board-lab verify-flash
   ```

   This command opens only the public pins file for identity state. It
   cannot accept `--state`. Compare the fingerprints with the original
   proof. For custom paths, use `store --state FILE.wrapped --pins FILE.pins`
   and `verify-flash --pins FILE.pins`.

   If the public file is lost, `scripts/board-lab export-pins` recreates it
   from the trusted host backup without accessing the board. This command
   accepts the same file options as `store` and refuses to overwrite
   different pins. It cannot verify a signature on its own.

4. Disconnect all power for ten seconds, reconnect MCU-Link and let the
   flash application start. Run this **before any other probe command**.

   ```bash
   scripts/board-lab verify-flash --cold
   ```

   Require `power-on=true`, both original fingerprints and `PASS`. A warm
   reset can verify the keys but fails the cold check.

### Interpreting flash status

| Observation | Action |
|---|---|
| Both sectors are blank | Confirm ownership of both sectors before first use. Restore from the host backup with `verify` if needed. |
| Both show `record` | Use `verify-flash` to authenticate the identity. Status alone checks the record format and CRC. |
| One record, one blank sector | Verify from flash. Retry `store` with the same backup to complete the second copy. |
| One record and an occupied or unreadable peer | Verify using the surviving record. Expect a warning. Keep the host backup and investigate the other sector. |
| Different valid records, no intact record, or unknown contents | Stop. Neither recovery nor programming will choose between conflicting identities. Use the original host backup for `verify`. |

The tool cannot replace or erase an occupied page. A power cut during the
first write can leave no valid copy. During the second write the first
verified copy remains available. Neither sector is automatically reclaimed.
If a command fails after programming starts, inspect both sectors before
deciding whether a retry is safe. An image update or debugger mass erase
can destroy both copies.

### Record layout and local tests

Each sector holds one 128-byte page at its start. The remaining 8064 bytes
must be blank. The page contains `M4FLASH1`, the 48-byte ELS container,
64 zero bytes, a little-endian IEEE CRC-32 of the first 120 bytes and the
four bytes `END!`. The firmware checks the entire canonical page. The
168-byte host pins file holds `M4PUB001`, two 64-byte public points and
a SHA-256 checksum. Neither checksum authenticates an identity. ELS import
and the two pinned signing proofs provide that check.

The [storage code](../firmware/key-proof/storage.c) uses the
[MCXN947 ROM driver](https://docs.mcuxpresso.nxp.com/mcuxsdk/latest/api/devices/MCXN947/index.html).
The tested ROM exposed one contiguous block, 2 MiB total, 8 KiB sectors and
128-byte pages. It returned status 154 when checking the installed vector
page for blankness. The code checks a known programmed page and sector
before accepting a blank result. It requires successful blank checks over
the whole destination sector, its first page and its tail. A nonzero
status never grants write permission. Reads use the ROM path with AHB
reads disabled.

`scripts/board-lab test` runs the same storage code against a native flash
test double. It tries every incomplete page length and every single-bit
change in either copy. It also tests conflicting identities, a nonblank
tail, failed writes, read errors, idempotent retries and recovery from a
single copy. Go tests remove a temporary backup before verifying with
public pins. These fault injections run on the host. The physical board
was kept powered throughout programming.

## Sign a digest over MCU-Link

After `verify-flash` passes, select generation 1 or 2 and supply exactly
32 raw SHA-256 bytes on standard input. This example signs a disposable
message and saves the binary ECDSA signature under the ignored board directory.

```bash
printf '%s' 'board signing demo' | openssl dgst -sha256 -binary |
  scripts/board-lab sign-digest --generation 1 > .data/board/demo.der
```

Each call interrupts and restarts the installed application. The host
sends the digest and the selected public point from `.data/board/proof.pins`
(override with `--pins FILE.pins`). The board restores the master from flash,
derives only the requested generation and compares its public point with
the pin before signing. Go encodes the ELS signature as ASN.1 DER and
verifies it against the original digest and pin before writing it to
standard output. Diagnostics go to standard error. Check the exit status
before using the output file.

The board sees only a digest. A trusted operator with debug access chooses
the message. The public pin identifies the signing key and provides no
caller authentication.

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
3. Each signing command imports the wrapped master into ELS. CKDF derives a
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

Creation, host-backed verification and storage transfer the encrypted
object over SWD. Flash verification needs only host-held public pins.
Digest signing currently requires the local debug probe. A running debugger has full
control in this development lifecycle. Do not use any real CA or ceremony
material with it.

The two copies protect a single immutable test identity. Updating a master
and preventing rollback remain open. The future signing protocol needs
mutual TLS, caller authorization, rotation metadata, rate limits
and an audit trail. A separate import method for a portable master must be
proved before relying on paper recovery or mirroring. Copying this board's
wrapped file cannot establish cross-device recovery.
