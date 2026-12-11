#!/usr/bin/env python3
"""Pair an RVD125 v1.10 gateway over USB and prepare Indoor GUI microSD files."""
import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

PROFILE = "rvd125-local-pki-v1"
PREFIX = b"RVD125-PKI "
TOKEN = re.compile(r"[0-9a-f]{64}")
DNS = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
PATH = re.compile(r"/[a-zA-Z0-9_./-]+")


class ProvisionError(Exception):
    pass


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Cloud:
    def __init__(self, url, token):
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or
                parsed.password is not None or parsed.query or parsed.fragment or parsed.path != "/device/exchange"
                or url != f"https://{parsed.netloc}/device/exchange"):
            raise ProvisionError("Use the HTTPS /device/exchange URL shown in BMS.")
        self.url, self.origin, self.token = url, "https://" + parsed.netloc, token
        self.opener = build_opener(NoRedirects())

    def post(self, url, body):
        data = json.dumps(body, separators=(",", ":")).encode()
        request = Request(url, data=data, headers={"Content-Type": "application/json",
                                                   "Authorization": "Bearer " + self.token})
        try:
            with self.opener.open(request, timeout=12) as response:
                packet = response.read(16385)
                if len(packet) > 16384:
                    raise ProvisionError("The BMS certificate response was too large.")
                result = json.loads(packet)
                if not isinstance(result, dict):
                    raise ProvisionError("BMS returned an unexpected response.")
                return response.status, result
        except HTTPError as exc:
            if 300 <= exc.code < 400:
                raise ProvisionError("BMS redirected the request. Use the exact HTTPS URL from the Admin Portal.") from None
            try:
                error = json.loads(exc.read(16384)).get("error")
            except (AttributeError, ValueError):
                error = None
            raise ProvisionError(f"BMS returned HTTP {exc.code}." + (f" {error}" if isinstance(error, str) else "")) from None
        except (URLError, TimeoutError) as exc:
            raise ProvisionError("Could not reach BMS over verified HTTPS. Check network, DNS and certificate trust.") from exc

    def discover(self):
        _, reply = self.post(self.url, {"probe": True, "service": "rvd125-gateway-v3", "protocol_version": 3})
        capability = reply.get("local_pki")
        if not isinstance(capability, dict) or capability.get("profile") != PROFILE:
            raise ProvisionError("This token does not identify a BMS district heating gateway with certificate support.")
        self.hostname = capability.get("hostname")
        path = capability.get("path")
        self.device = reply.get("device_id")
        if (not isinstance(path, str) or not PATH.fullmatch(path) or "//" in path or
                any(part in (".", "..") for part in path.split("/"))):
            raise ProvisionError("BMS advertised an invalid certificate path.")
        if not isinstance(self.hostname, str) or not DNS.fullmatch(self.hostname) or not isinstance(self.device, str):
            raise ProvisionError("Prepare this gateway and assign its LAN hostname in BMS first.")
        self.pki_url = self.origin + path

    def pki(self, operation, **fields):
        return self.post(self.pki_url, {"profile": PROFILE, "operation": operation, **fields})


class USB:
    def __init__(self, serial, port, board):
        self.serial = serial.Serial(baudrate=115200, timeout=0.4, write_timeout=3)
        self.serial.port = port
        self.serial.dtr = self.serial.rts = False
        self.board = board

    def __enter__(self):
        self.serial.open()
        return self

    def __exit__(self, *_):
        self.serial.close()

    def open_window(self, reboot=False):
        if self.board == "olimex":
            action = "Hold USER while tapping RESET, then release USER after boot."
        elif reboot:
            action = "Tap EN/RESET, wait for Wi-Fi, then press BOOT for about one second and release it."
        else:
            action = "Press BOOT for about one second, then release it. Leave EN/RESET alone."
        print(action, flush=True)
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            if b"commissioning open for five minutes" in self.serial.readline(8192):
                return
        raise ProvisionError("No commissioning banner received. Check the USB port and close Serial Monitor.")

    def exchange(self, operation, **fields):
        wire = PREFIX + json.dumps({"operation": operation, **fields}, separators=(",", ":")).encode()
        if len(wire) > 8191:
            raise ProvisionError("USB request exceeded the gateway commissioning limit.")
        self.serial.write(wire + b"\n")
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            line = self.serial.readline(16384)
            if line.startswith(PREFIX):
                result = json.loads(line[len(PREFIX):])
                if not isinstance(result, dict):
                    break
                return result
        raise ProvisionError("No USB reply. Reopen commissioning while the tool has the port open.")

    def require(self, operation, **fields):
        reply = self.exchange(operation, **fields)
        if reply.get("ok") is not True:
            raise ProvisionError(str(reply.get("error") or "Gateway rejected " + operation))
        return reply

    def pair(self, cloud):
        print("Checking Wi-Fi, clock and cloud pairing on the gateway.", flush=True)
        deadline = time.monotonic() + 65
        while time.monotonic() < deadline:
            reply = self.exchange("cloud-pair", endpoint=cloud.url, token=cloud.token)
            status = str(reply.get("error", ""))
            if reply.get("ok") is True:
                queued_until = min(deadline, time.monotonic() + 20)
                while time.monotonic() < queued_until:
                    status = str(self.require("cloud-status").get("state", ""))
                    if "verified and saved" in status.lower():
                        print(status, flush=True)
                        return
                    if not any(word in status.lower() for word in ("pending", "verifying", "queued", "testing")):
                        break
                    time.sleep(1)
            if "clock" not in status.lower() or "synchronized" not in status.lower():
                raise ProvisionError(status or "The gateway did not confirm cloud pairing.")
            print("Waiting for the gateway clock…", flush=True)
            time.sleep(5)
        raise ProvisionError("Gateway clock did not synchronize. Check DNS and access to the configured NTP server (UDP port 123).")


def private_write(path, contents):
    data = contents.encode("ascii")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if not path.is_symlink() and path.read_bytes() == data:
            return
        raise ProvisionError(f"Refusing to replace {path.name}. Use a new output directory.") from None
    with os.fdopen(fd, "wb") as output:
        output.write(data)


def fingerprint(pem):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def validate_bundle(bundle, cloud):
    if (bundle.get("profile") != PROFILE or bundle.get("hostname") != cloud.hostname
            or bundle.get("state") != "issued" or not re.fullmatch(r"[0-9a-f]{32}", bundle.get("request_id", ""))
            or fingerprint(bundle["leaf_pem"]) != bundle.get("leaf_sha256")
            or fingerprint(bundle["ca_pem"]) != bundle.get("ca_sha256")):
        raise ProvisionError("BMS returned a mismatched certificate bundle.")


def provision(args, cloud, usb):
    output = args.output
    checkpoint = output / "provisioning.json"
    if args.resume:
        saved = json.loads(checkpoint.read_text())
        if saved["endpoint"] != cloud.url or saved["device"] != cloud.device or saved["hostname"] != cloud.hostname:
            raise ProvisionError("This work directory belongs to a different BMS gateway assignment.")
        request_id, csr = saved["request_id"], saved["csr"]
    else:
        if output.exists():
            raise ProvisionError("Choose a new output directory, or use --resume for an interrupted setup.")
        request_id = csr = None

    usb.open_window()
    if not args.resume:
        current = usb.exchange("status").get("leaf_sha256")
        if current and not args.replace_local_identity:
            raise ProvisionError("This gateway already has a certificate. Use --replace-local-identity only if you intend "
                                 "to replace its certificate and local token, then re-pair all Indoor GUI units.")
        usb.pair(cloud)
        csr = usb.require("csr", hostname=cloud.hostname)["csr_pem"]
        request_id = secrets.token_hex(16)
        output.mkdir(mode=0o700)
        private_write(checkpoint, json.dumps({"endpoint": cloud.url, "device": cloud.device, "hostname": cloud.hostname,
                                              "request_id": request_id, "csr": csr}))
    status, bundle = cloud.pki("enroll", request_id=request_id, csr_pem=csr)
    if status == 202:
        raise ProvisionError("BMS is waiting for approval or a CA rollover. Check Local Certificates, then use --resume.")
    validate_bundle(bundle, cloud)
    if bundle["request_id"] != request_id:
        raise ProvisionError("BMS returned a different certificate request ID.")
    active = usb.exchange("status").get("leaf_sha256")
    if active != bundle["leaf_sha256"]:
        usb.require("install", leaf_pem=bundle["leaf_pem"], ca_pem=bundle["ca_pem"])
        print("Certificate staged. Reboot to activate it.", flush=True)
        usb.open_window(reboot=True)
        active = usb.require("status").get("leaf_sha256")
        if active != bundle["leaf_sha256"]:
            raise ProvisionError("The gateway did not activate the issued certificate. The previous identity may still be in use.")
    local = usb.require("export-token").get("token")
    if not isinstance(local, str) or not TOKEN.fullmatch(local):
        raise ProvisionError("Gateway returned an invalid local token.")
    _, result = cloud.pki("ack", request_id=bundle["request_id"], leaf_sha256=active, state="installed")
    if result.get("accepted") is not True:
        raise ProvisionError("BMS did not confirm the installation.")
    private_write(output / "gateway-ca.pem", bundle["ca_pem"])
    private_write(output / "gateway.txt", f"gateway={cloud.hostname}\nport={args.local_port}\ntoken={local}\n")
    print(f"Installed certificate verified. Copy gateway.txt and gateway-ca.pem from {output} to the Indoor GUI microSD card.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True, help="USB serial port, for example /dev/cu.usbserial-0001")
    parser.add_argument("--board", choices=("simulator", "olimex"), default="simulator")
    parser.add_argument("--url", required=True, help="BMS HTTPS exchange URL")
    parser.add_argument("--output", type=Path, required=True, help="Private output directory")
    parser.add_argument("--local-port", type=int, default=8443)
    parser.add_argument("--replace-local-identity", action="store_true", help="Replace existing LAN credentials and re-pair panels")
    parser.add_argument("--resume", action="store_true", help="Resume after the gateway has generated its CSR")
    args = parser.parse_args()
    if not 1 <= args.local_port <= 65535:
        parser.error("Local HTTPS port must be from 1 to 65535.")
    try:
        import serial
        os.umask(0o077)
        token = getpass.getpass("Gateway cloud token from BMS: ").strip()
        if not TOKEN.fullmatch(token):
            raise ProvisionError("The cloud token must be 64 lowercase hexadecimal characters.")
        cloud = Cloud(args.url, token)
        cloud.discover()
        print(f"BMS gateway assignment: {cloud.hostname}", flush=True)
        with USB(serial, args.port, args.board) as usb:
            provision(args, cloud, usb)
    except ImportError:
        parser.exit(2, "Install pyserial in the Python environment used for this tool.\n")
    except (OSError, ValueError, KeyError, ProvisionError) as exc:
        parser.exit(2, f"Setup stopped: {exc}\n")
    except KeyboardInterrupt:
        parser.exit(130, "\nSetup stopped. Use --resume if a provisioning work directory was created.\n")


if __name__ == "__main__":
    sys.exit(main())
