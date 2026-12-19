#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""One FRDM-MCXN947 SRAM transaction. stdin/stdout are binary, never log them."""

import struct
import sys
import time

from elftools.elf.elffile import ELFFile
from pyocd.core.helpers import ConnectHelper
from pyocd.core.session import Session
from pyocd.core.target import Target

SRAMX = 0x04000000
SRAMX_END = SRAMX + 0x18000
RAM = 0x20000000
RAM_END = RAM + 0x4E000
CMC_SRS = 0x40048080  # Latest reset cause, not the sticky SSRS register.
READY, GO, DONE = 0x52445931, 0x474F3031, 0x444F4E31
CREATE, RESTORE, FLASH_STATUS, VERIFY_FLASH, STORE = 1, 2, 3, 4, 0x57524954
SIGN_1, SIGN_2 = 0x53494731, 0x53494732
MAILBOX_SIZE = 524
REQUEST_SIZE = 244
RESULT_OFFSET = 12 + REQUEST_SIZE
STORAGE_ERRORS = {
    0xF100: "unexpected internal flash geometry",
    0xF101: "no usable flash copy",
    0xF102: "different wrapped masters, refusing replacement",
    0xF103: "both sectors must be blank or contain the same record",
    0xF104: "flash program failed, check flash-status before retrying",
    0xF105: "flash readback failed, check flash-status before retrying",
    0xF106: "derived public key does not match the requested pin",
}


def validate_request(request, allow_store):
    if len(request) != REQUEST_SIZE:
        raise ValueError("invalid proof request size")
    command = struct.unpack_from("<I", request)[0]
    if command not in (CREATE, RESTORE, FLASH_STATUS, VERIFY_FLASH, STORE, SIGN_1, SIGN_2):
        raise ValueError("unknown proof command")
    if (command == STORE) != allow_store:
        raise ValueError("flash write permission mismatch")
    if any(request[4:52]) != (command in (RESTORE, STORE)):
        raise ValueError("wrapped master does not match command")
    for i, sign in enumerate((SIGN_1, SIGN_2)):
        pin = request[116 + 64*i:180 + 64*i]
        if any(pin) != (command in (STORE, sign)):
            raise ValueError("public key does not match command")
        if command in (SIGN_1, SIGN_2) and command != sign and any(request[52 + 32*i:84 + 32*i]):
            raise ValueError("unexpected digest for unselected generation")
    if command == FLASH_STATUS and any(request[4:]):
        raise ValueError("status must have an empty payload")


def read_image(stream):
    elf = ELFFile(stream)
    if (elf["e_machine"] != "EM_ARM" or elf["e_type"] != "ET_EXEC"
            or elf.elfclass != 32 or not elf.little_endian):
        raise ValueError("expected an Arm little-endian executable")
    segments = []
    for segment in elf.iter_segments(type="PT_LOAD"):
        if not segment["p_filesz"]:
            continue
        address, size = segment["p_paddr"], segment["p_filesz"]
        if address < SRAMX or address + size > SRAMX_END:
            raise ValueError("refusing to load outside SRAMX")
        if segments and address < segments[-1][0] + len(segments[-1][1]):
            raise ValueError("overlapping or unordered load segments")
        data = segment.data()
        if len(data) != size:
            raise ValueError("truncated load segment")
        segments.append((address, data))
    if not segments or segments[0][0] != SRAMX or len(segments[0][1]) < 8:
        raise ValueError("no SRAMX vector table")
    stack, entry = struct.unpack_from("<II", segments[0][1])
    if not (RAM < stack <= RAM_END and stack % 8 == 0 and entry & 1
            and entry == elf["e_entry"]
            and any(addr <= entry - 1 < addr + len(data) for addr, data in segments[1:])):
        raise ValueError("invalid RAM reset vectors")
    symbols = elf.get_section_by_name(".symtab")
    boxes = symbols.get_symbol_by_name("mailbox") if symbols else None
    if not boxes or len(boxes) != 1 or boxes[0]["st_size"] != MAILBOX_SIZE:
        raise ValueError("missing or incompatible proof mailbox")
    box = boxes[0]["st_value"]
    if box % 4 or not RAM <= box <= RAM_END - MAILBOX_SIZE:
        raise ValueError("proof mailbox outside data RAM")
    return segments, box


def wait_for(condition, description):
    end = time.monotonic() + 5
    while not condition():
        if time.monotonic() >= end:
            raise RuntimeError(f"timed out waiting for {description}")
        time.sleep(0.005)


def transact(core, image, request):
    segments, box = image
    for address, data in segments:
        core.write_memory_block8(address, data)
        if bytes(core.read_memory_block8(address, len(data))) != data:
            raise RuntimeError("SRAMX readback mismatch")
    core.write32(box, 0)
    # Keep the boot ROM's keys. For generic cortex_m, pyOCD's emulated
    # reset loads SP/PC from VTOR and resets the NVIC and SysTick.
    core.write32(core.VTOR, SRAMX)
    core.reset(Target.ResetType.EMULATED)
    wait_for(lambda: core.read32(box) == READY, "proof firmware")
    core.write_memory_block8(box + 12, request)
    core.flush()
    if bytes(core.read_memory_block8(box + 12, REQUEST_SIZE)) != request:
        raise RuntimeError("request readback mismatch before execution")
    core.write32(box, GO)
    wait_for(lambda: core.read32(box) == DONE, "firmware result")
    core.halt()
    reply = bytes(core.read_memory_block8(box, MAILBOX_SIZE))
    if len(reply) != MAILBOX_SIZE or struct.unpack_from("<I", reply)[0] != DONE:
        raise RuntimeError("incomplete proof response")
    line, code = struct.unpack_from("<II", reply, 4)
    if line:
        reason = STORAGE_ERRORS.get(code, f"status {code:#010x}")
        raise RuntimeError(f"firmware main.c line {line}, {reason}")
    if reply[12:16] != request[:4] or reply[64:RESULT_OFFSET] != request[52:]:
        raise RuntimeError("proof request readback mismatch")
    if struct.unpack_from("<I", request)[0] != CREATE and reply[16:64] != request[4:52]:
        raise RuntimeError("unexpected wrapped master in reply")
    return reply[16:64] + reply[RESULT_OFFSET:]


def run(image, request):
    boards = [p for p in ConnectHelper.get_all_connected_probes(blocking=False)
              if "FRDM-MCXN947" in (p.product_name or "").split()]
    if len(boards) != 1:
        raise RuntimeError("connect exactly one FRDM-MCXN947 MCU-Link")
    with Session(boards[0], target_override="cortex_m", no_config=True, auto_unlock=False,
                 connect_mode="attach", resume_on_disconnect=False, frequency=2000000) as session:
        core = session.target.cores[0]
        if core.memory_map.get_boot_memory() is not None:
            raise RuntimeError("expected a generic Cortex-M memory map")
        if len(session.target.cores) != 2 or session.target.cores[1].get_state() != Target.State.RESET:
            raise RuntimeError("expected the second core to be in reset")
        running = (Target.State.RUNNING, Target.State.SLEEPING)
        if core.get_state() not in running or core.read32(0xE000ED00) & 0xFFF0 != 0xD210:
            raise RuntimeError("expected a live Cortex-M33 on core 0")
        flash_entry = core.read32(4)
        if not (flash_entry & 1 and 0x400 <= flash_entry < 0x200000):
            raise RuntimeError("expected an application reset vector in internal flash")
        if core.read32(core.VTOR) != 0:
            raise RuntimeError("expected flash application vectors at zero")
        cause = core.read32(CMC_SRS)
        # Let an interrupt handler finish before taking over the core.
        started = False
        try:
            for _ in range(5):
                core.halt()
                if core.read_core_register("ipsr") == 0:
                    break
                core.resume()
                time.sleep(0.005)
            else:
                raise RuntimeError("expected application thread mode")
            started = True
            reply = transact(core, image, request)
        finally:
            if started:
                core.reset(Target.ResetType.SYSRESETREQ)
                wait_for(lambda: core.get_state() in running and core.read32(core.VTOR) == 0,
                         "flash app restart")
            elif core.get_state() == Target.State.HALTED:
                core.resume()
        return struct.pack("<I", cause) + reply


def main():
    if len(sys.argv) < 2 or sys.argv[2:] not in ([], ["--allow-store"]):
        raise ValueError("expected ELF path and optional --allow-store")
    request = sys.stdin.buffer.read(REQUEST_SIZE + 1)
    validate_request(request, sys.argv[2:] == ["--allow-store"])
    with open(sys.argv[1], "rb") as stream:
        image = read_image(stream)
    sys.stdout.buffer.write(run(image, request))


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, OSError) as error:
        sys.exit(f"board probe: {error}")
