"""A failed volatile boot leaves one useful, private diagnosis file."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import echo_plus2 as cli


class HandoffReportTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.private = self.root / "device"
        self.private.mkdir()
        self.build = self.root / "build"
        self.build.mkdir()
        (self.private / "preloader-from-sram.bin").write_bytes(b"private preloader")
        (self.build / "lk_bridge.bin").write_bytes(b"private LK")
        (self.build / "firmware-profile.txt").write_text("NS6575-8888N b\n")
        (self.private / "capture-report.json").write_text(json.dumps({
            "user_bytes": 7650410496,
            "firmware_profile": "NS6575-8888N",
            "cid": "raw-device-id",
            "meid_sha256": "secret-device-hash",
        }))
        self.state = {"capture_ready": "yes", "meid_sha256": "a" * 64,
                      "firmware_profile": "NS6575-8888N b"}

    def test_shareable_report_contains_hashes_but_no_raw_firmware_or_ids(self):
        path = cli.handoff_report(self.private, self.state,
                                  [{"seconds": 3.0, "devices": ["0e8d:2008"]}],
                                  "recovery absent", self.build)
        report = json.loads(path.read_text())
        self.assertEqual(report["capture"]["user_bytes"], 7650410496)
        self.assertEqual(report["built_profile"], "NS6575-8888N b")
        self.assertEqual(report["artifacts"]["lk_bridge"]["bytes"], 10)
        self.assertEqual(report["usb_timeline"][0]["devices"], ["0e8d:2008"])
        self.assertNotIn("raw-device-id", path.read_text())
        self.assertNotIn("secret-device-hash", path.read_text())
        self.assertNotIn("private LK", path.read_text())

    def test_boot_failure_writes_report_automatically(self):
        with (patch.object(cli, "BOOT_BUILD", self.build),
              patch.object(cli, "read_state", return_value=self.state),
              patch.object(cli, "call"),
              patch.object(cli, "detect_sdk", return_value=Path("/unused")),
              patch.object(cli, "use_sdk_platform_tools"),
              patch.object(cli, "prompt_cycle"),
              patch.object(cli, "mtk_usb_snapshot", return_value=("0e8d:2008",)),
              patch.object(cli, "wait_recovery", side_effect=RuntimeError("recovery absent"))):
            with self.assertRaisesRegex(RuntimeError, "recovery absent"):
                cli.boot(self.private, {"python": "python", "mtk": Path("/mtk"),
                                        "stage1": Path("/stage1")})
        report = json.loads((self.private / "handoff-report.json").read_text())
        self.assertEqual(report["failure"], "recovery absent")
        self.assertEqual(report["selected_profile"], "NS6575-8888N b")


if __name__ == "__main__":
    unittest.main()
