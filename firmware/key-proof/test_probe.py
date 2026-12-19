# SPDX-License-Identifier: Apache-2.0
"""Local tests for the SRAM guard and reset path. No USB access."""

import io
from pathlib import Path
import struct
import unittest
from unittest.mock import Mock, patch

import probe
from pyocd.core.target import Target

IMAGE = Path(__file__).resolve().parents[2] / ".cache/board-proof/key_proof_cm33_core0.elf"


def request(command, blob=False, keys=False):
    return struct.pack("<I48s64s128s", command, bytes([int(blob)]) * 48,
                       b"" if command == probe.FLASH_STATUS else bytes(range(64)),
                       bytes([int(keys)]) * 128)


class ProtocolTests(unittest.TestCase):
    def test_single_signature_requires_one_matching_pin_and_digest_slot(self):
        for i, command in enumerate((probe.SIGN_1, probe.SIGN_2)):
            data = bytearray(struct.pack("<I240x", command))
            data[52 + i * 32] = 1
            with self.assertRaises(ValueError):
                probe.validate_request(data, False)
            data[116 + i * 64] = 1
            probe.validate_request(data, False)
            with self.assertRaises(ValueError):
                probe.validate_request(data, True)
            for offset in (4, 52 + (1 - i) * 32, 116 + (1 - i) * 64):
                bad = data.copy()
                bad[offset] = 1
                with self.assertRaises(ValueError):
                    probe.validate_request(bad, False)

    def test_store_needs_explicit_permission_and_both_inputs(self):
        for command in (probe.CREATE, probe.RESTORE, probe.FLASH_STATUS, probe.VERIFY_FLASH,
                        probe.STORE, 5):
            for allow in (False, True):
                for blob in (False, True):
                    for keys in (False, True):
                        data = request(command, blob, keys)
                        if (command, allow, blob, keys) in [
                            (probe.CREATE, False, False, False),
                            (probe.RESTORE, False, True, False),
                            (probe.FLASH_STATUS, False, False, False),
                            (probe.VERIFY_FLASH, False, False, False),
                            (probe.STORE, True, True, True),
                        ]:
                            probe.validate_request(data, allow)
                        else:
                            with self.assertRaises(ValueError):
                                probe.validate_request(data, allow)

    def test_status_is_empty(self):
        data = request(probe.FLASH_STATUS)
        for bad in [data[:-1], data + b"x", data[:52] + b"x" + data[53:]]:
            with self.assertRaises(ValueError):
                probe.validate_request(bad, False)


@unittest.skipUnless(IMAGE.is_file(), "run scripts/board-lab build for ELF checks")
class ImageTests(unittest.TestCase):
    def test_image(self):
        with IMAGE.open("rb") as stream:
            segments, box = probe.read_image(stream)
        self.assertTrue(all(probe.SRAMX <= a < a + len(d) <= probe.SRAMX_END
                            for a, d in segments))
        self.assertTrue(probe.RAM <= box <= probe.RAM_END - probe.MAILBOX_SIZE)

    def test_bad_loads_and_vectors(self):
        data = IMAGE.read_bytes()
        # ELF32 program header table and first PT_LOAD file offset.
        table = struct.unpack_from("<I", data, 28)[0]
        vectors = struct.unpack_from("<I", data, table + 4)[0]
        for description, offset, value in [
            ("flash destination", table + 12, 0),
            ("SRAMX overrun", table + 12, probe.SRAMX_END - 4),
            ("non-RAM stack", vectors, 0),
            ("flash entry", vectors + 4, 0x401),
        ]:
            with self.subTest(description=description):
                bad = bytearray(data)
                struct.pack_into("<I", bad, offset, value)
                with self.assertRaises(ValueError):
                    probe.read_image(io.BytesIO(bad))


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.board = Mock(product_name="MCU-LINK FRDM-MCXN947 CMSIS-DAP")
        self.core = Mock(VTOR=0xE000ED08)
        self.core.get_state.return_value = Target.State.RUNNING
        self.registers = {
            0xE000ED00: 0x410FD214, 4: 0x47D, self.core.VTOR: 0, probe.CMC_SRS: 0x6,
        }
        self.core.read32.side_effect = self.registers.__getitem__
        self.core.read_core_register.return_value = 0
        self.core.memory_map.get_boot_memory.return_value = None
        secondary = Mock()
        secondary.get_state.return_value = Target.State.RESET
        self.session = self.enterContext(patch.object(probe, "Session"))
        self.session.return_value.__enter__.return_value.target.cores = [self.core, secondary]
        self.probes = self.enterContext(patch.object(probe.ConnectHelper, "get_all_connected_probes"))
        self.probes.return_value = [self.board]

    def test_ambiguous_or_wrong_board(self):
        for boards in [[], [self.board, self.board], [Mock(product_name="FRDM-MCXN947T")]]:
            self.probes.return_value = boards
            with self.assertRaisesRegex(RuntimeError, "exactly one"):
                probe.run(None, None)
        self.session.assert_not_called()

    def test_reset_after_error(self):
        with patch.object(probe, "transact", side_effect=RuntimeError("proof failed")):
            with self.assertRaisesRegex(RuntimeError, "proof failed"):
                probe.run(None, None)
        self.assertIs(self.session.call_args.kwargs["auto_unlock"], False)
        self.core.reset.assert_called_once_with(Target.ResetType.SYSRESETREQ)

    def test_resume_after_interrupted_preflight(self):
        self.core.get_state.side_effect = [Target.State.RUNNING, Target.State.HALTED]
        self.core.read_core_register.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            probe.run(None, None)
        self.core.resume.assert_called_once()
        self.core.reset.assert_not_called()

    def test_preserves_initial_reset_cause(self):
        # The final system reset replaces the evidence of power-on.
        def reset(_kind):
            self.registers[probe.CMC_SRS] = 0x4010

        self.core.reset.side_effect = reset
        with patch.object(probe, "transact", return_value=b"proof"):
            self.assertEqual(probe.run(None, None), struct.pack("<I", 0x6) + b"proof")
        self.core.reset.assert_called_once_with(Target.ResetType.SYSRESETREQ)

    def test_readback_error_prevents_execution(self):
        self.core.read_memory_block8.return_value = b"wrong"
        with self.assertRaisesRegex(RuntimeError, "readback"):
            probe.transact(self.core, ([(probe.SRAMX, b"image")], probe.RAM), b"")
        self.core.reset.assert_not_called()
        self.core.write32.assert_not_called()

    def test_corrupt_store_request_stops_before_go(self):
        data = request(probe.STORE, blob=True, keys=True)
        self.core.read32.return_value = probe.READY
        self.core.read32.side_effect = None
        self.core.read_memory_block8.return_value = data[:-1] + b"x"
        with self.assertRaisesRegex(RuntimeError, "before execution"):
            probe.transact(self.core, ([], probe.RAM), data)
        self.assertNotIn(unittest.mock.call(probe.RAM, probe.GO),
                         self.core.write32.call_args_list)

    def test_flash_reply_cannot_return_wrapped_key(self):
        data = request(probe.VERIFY_FLASH)
        done = struct.pack("<III", probe.DONE, 0, 0)
        result = bytes(256) + struct.pack("<III", 2, 2, 0)
        for wrapped in (False, True):
            reply = done + request(probe.VERIFY_FLASH, blob=wrapped) + result
            self.core.read32.side_effect = [probe.READY, probe.DONE]
            self.core.read_memory_block8.side_effect = [data, reply]
            if wrapped:
                with self.assertRaisesRegex(RuntimeError, "unexpected wrapped"):
                    probe.transact(self.core, ([], probe.RAM), data)
            else:
                self.assertEqual(probe.transact(self.core, ([], probe.RAM), data),
                                 bytes(48) + result)
