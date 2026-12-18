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
