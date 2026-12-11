import json
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from bms import provision_gateway as tool
from bms.local_pki import pem
from bms.rvd125_certificate_policy import create_site_ca


class GatewayToolTest(unittest.TestCase):
    def test_usb_provision_then_resume_without_regenerating_identity(self):
        ca = pem(create_site_ca("Test CA", datetime.now(timezone.utc))[0])
        leaf = pem(create_site_ca("Test leaf stand-in", datetime.now(timezone.utc))[0])
        events = []
        active = None
        staged = None

        def cloud_operation(operation, **fields):
            events.append(operation)
            if operation == "enroll":
                return 200, {"profile": tool.PROFILE, "state": "issued",
                             "request_id": fields["request_id"], "hostname": "heating.site.test",
                             "leaf_pem": leaf, "ca_pem": ca, "leaf_sha256": tool.fingerprint(leaf),
                             "ca_sha256": tool.fingerprint(ca)}
            self.assertEqual(fields["leaf_sha256"], active)
            return 200, {"accepted": True}

        def usb_operation(operation, **fields):
            nonlocal staged
            events.append(operation)
            if operation == "status":
                return {"leaf_sha256": active}
            if operation == "csr":
                self.assertEqual(fields["hostname"], "heating.site.test")
                return {"csr_pem": "public CSR"}
            if operation == "install":
                staged = tool.fingerprint(fields["leaf_pem"])
                return {"state": "staged_reboot_required"}
            if operation == "export-token":
                return {"token": "b" * 64}
            self.fail(operation)

        def open_window(reboot=False):
            nonlocal active
            events.append("reboot" if reboot else "window")
            if reboot:
                active = staged

        usb = SimpleNamespace(open_window=open_window, exchange=usb_operation, require=usb_operation,
                              pair=lambda cloud: events.append("pair"))
        cloud = SimpleNamespace(url="https://bms.test/device/exchange", device="device", hostname="heating.site.test",
                                pki=cloud_operation)
        with TemporaryDirectory() as tmp:
            args = SimpleNamespace(output=Path(tmp) / "panel", resume=False, local_port=8443, replace_local_identity=False)
            tool.provision(args, cloud, usb)
            self.assertEqual(events, ["window", "status", "pair", "csr", "enroll", "status", "install",
                                      "reboot", "status", "export-token", "ack"])
            self.assertEqual((args.output / "gateway-ca.pem").read_text(), ca)
            local_file = args.output / "gateway.txt"
            self.assertEqual(local_file.stat().st_mode & 0o777, 0o600)
            self.assertEqual(local_file.read_text(), "gateway=heating.site.test\nport=8443\ntoken=" + "b" * 64 + "\n")
            self.assertNotIn("b" * 64, (args.output / "provisioning.json").read_text())
            self.assertEqual(json.loads((args.output / "provisioning.json").read_text())["csr"], "public CSR")
            args.resume = True
            events.clear()
            tool.provision(args, cloud, usb)
            self.assertEqual(events, ["window", "enroll", "status", "export-token", "ack"])
