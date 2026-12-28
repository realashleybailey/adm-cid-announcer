#!/usr/bin/env python3
import json
import os
import re
import signal
import socketserver
import sys
import threading
import time
import urllib.request

LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "7777"))
ANNOUNCE_URL = os.environ.get("ANNOUNCE_URL", "http://172.16.0.153:8088/announce")
ZONES_FILE = os.environ.get("ZONES_FILE", "/opt/adm-cid/zones.json")
ARM_COOLDOWN_SEC = float(os.environ.get("ARM_COOLDOWN_SEC", "20"))

# SIA DC-09 frame regex after LF: <4-hex CRC><4-hex LEN>"<CMD>"<SEQ>R<rcvr>L<line>#<ACCT>[<DATA>]...
FRAME_RE = re.compile(
    r'^([0-9A-Fa-f]{4})([0-9A-Fa-f]{4})("([A-Z0-9-]+)"([0-9]{4})(R[0-9A-Fa-f]+)?(L[0-9A-Fa-f]+)?#([0-9A-Za-z]+)\[(.*)\](?:_.*)?)$'
)
# Contact ID inside [...]: #<ACCT>|<Q><EEE> <GG> <CCC> (plus optional ][S<Label>)
CID_RE = re.compile(r'(?:#[0-9A-Za-z]+\|)?([136])([0-9]{3})\s*([0-9]{2})\s*([0-9]{3})')
LABEL_RE = re.compile(r'\]\[S([^\]]+)$')

COOLDOWN_LOCK = threading.Lock()
LAST_ANNOUNCED: dict[str, float] = {}


def log(msg: str) -> None:
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)


def sia_crc16(data: bytes) -> int:
    """Standard SIA DC-09 CRC-16 (ARC / IBM 0xA001)."""
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc & 0xFFFF


def build_ack(seq: str, rcvr: str, line: str, acct: str) -> bytes:
    body = f'"ACK"{seq}{rcvr}{line}#{acct}[]'.encode("ascii")
    crc = sia_crc16(body)
    length = len(body)
    return f"\n{crc:04X}{length:04X}".encode("ascii") + body + b"\r"


def load_zones() -> dict[str, str]:
    if not ZONES_FILE or not os.path.exists(ZONES_FILE):
        return {}
    try:
        with open(ZONES_FILE, "r", encoding="utf-8") as f:
            raw = json.load(f)
        return {str(int(k)): str(v) for k, v in raw.items()}
    except Exception as exc:
        log(f"Failed loading {ZONES_FILE}: {exc}")
        return {}


def format_zone(zone_num: str, zones: dict[str, str], label: str | None) -> str:
    if label:
        return label.strip()
    z_int = str(int(zone_num))
    return zones.get(z_int, f"zone {z_int}")


def should_announce(dedup_key: str, cooldown: float) -> bool:
    now = time.monotonic()
    with COOLDOWN_LOCK:
        prev = LAST_ANNOUNCED.get(dedup_key, 0.0)
        LAST_ANNOUNCED[dedup_key] = now
        if now - prev < cooldown:
            return False
        return True


def map_cid_to_announcement(
    qual: str, code: str, part: str, zone: str, zones: dict[str, str], label: str | None
) -> tuple[str, bool, str, float] | None:
    qcode = f"{qual}{code}"
    z_label = format_zone(zone, zones, label)

    # Arm / Disarm (deduplicated across multi-area panels)
    if qcode in ("3401", "3403", "3407", "3408"):
        return ("Alarm armed.", True, "arm_state", ARM_COOLDOWN_SEC)
    if qcode == "3441":
        return ("Stay alarm armed.", True, "arm_state", ARM_COOLDOWN_SEC)
    if qcode in ("1401", "1403", "1407"):
        return ("Alarm disarmed.", True, "disarm_state", ARM_COOLDOWN_SEC)

    # Alarms
    if qcode in ("1130", "1131", "1132", "1134", "1135"):
        return (f"Intrusion alarm triggered in {z_label}.", True, f"alarm_{z_label}", 10.0)
    if qcode == "1110":
        return (f"Fire alarm triggered in {z_label}.", True, f"fire_{z_label}", 10.0)
    if qcode in ("1120", "1121", "1122"):
        return ("Panic alarm triggered.", True, "panic", 10.0)
    if qcode == "1137":
        return (f"Tamper alert on {z_label}.", True, f"tamper_{z_label}", 10.0)

    # Power / Battery / Faults
    if qcode == "1301":
        return ("Warning: Alarm panel AC power lost.", True, "ac_power", 30.0)
    if qcode == "3301":
        return ("Alarm panel AC power restored.", False, "ac_power_ok", 30.0)
    if qcode == "1302":
        return ("Warning: Alarm panel battery low.", True, "sys_batt", 30.0)
    if qcode == "3302":
        return ("Alarm panel battery restored.", False, "sys_batt_ok", 30.0)
    if qcode == "1384":
        return (f"Warning: Sensor battery low on {z_label}.", True, f"sens_batt_{z_label}", 60.0)

    # Periodic test / heartbeat status
    if qcode == "1602":
        return None

    return None


def send_announce(text: str, chime: bool = True) -> None:
    if not ANNOUNCE_URL:
        return
    try:
        data = json.dumps({"text": text, "chime": chime}).encode("utf-8")
        req = urllib.request.Request(
            ANNOUNCE_URL, data=data, headers={"Content-Type": "application/json"}, method="POST"
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            resp.read()
        log(f"Announced: {text!r}")
    except Exception as exc:
        log(f"Announce error: {exc}")


class SIATCPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        peer = f"{self.client_address[0]}:{self.client_address[1]}"
        buf = b""
        while True:
            chunk = self.request.recv(4096)
            if not chunk:
                break
            buf += chunk
            while b"\r" in buf:
                line_bytes, buf = buf.split(b"\r", 1)
                raw = line_bytes.lstrip(b"\n\r ").decode("ascii", errors="replace").strip()
                if not raw:
                    continue
                self.process_frame(raw, peer)

    def process_frame(self, raw: str, peer: str) -> None:
        m = FRAME_RE.match(raw)
        if not m:
            log(f"[{peer}] Unrecognized frame: {raw!r}")
            return

        crc_hex, len_hex, body, cmd, seq, rcvr, line, acct, data = m.groups()
        rcvr = rcvr or ""
        line = line or ""

        expected_crc = sia_crc16(body.encode("ascii"))
        if int(crc_hex, 16) != expected_crc:
            log(f"[{peer}] CRC mismatch (got={crc_hex}, expected={expected_crc:04X}) for {raw!r}")

        ack = build_ack(seq, rcvr, line, acct)
        self.request.sendall(ack)

        if cmd == "NULL":
            return

        log(f"[{peer}] {cmd} seq={seq} acct={acct} data={data!r}")
        if cmd == "ADM-CID":
            cm = CID_RE.search(data)
            if not cm:
                log(f"[{peer}] Could not parse Contact ID payload: {data!r}")
                return
            lm = LABEL_RE.search(data)
            label = lm.group(1) if lm else None
            qual, code, part, zone = cm.groups()
            zones = load_zones()
            res = map_cid_to_announcement(qual, code, part, zone, zones, label)
            if res is not None:
                text, chime, dedup_key, cooldown = res
                if should_announce(dedup_key, cooldown):
                    threading.Thread(target=send_announce, args=(text, chime), daemon=True).start()
                else:
                    log(f"[{peer}] Deduplicated {dedup_key} ({text!r})")
            else:
                log(f"[{peer}] Ignored Contact ID {qual}{code} part={part} zone={zone} label={label!r}")


class ReusableThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    server = ReusableThreadingTCPServer((LISTEN_HOST, LISTEN_PORT), SIATCPHandler)

    def on_sig(signum, frame):
        log(f"Received signal {signum}, shutting down...")
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, on_sig)
    signal.signal(signal.SIGINT, on_sig)

    log(f"ADM-CID (SIA DC-09) receiver listening on {LISTEN_HOST}:{LISTEN_PORT} -> {ANNOUNCE_URL}")
    server.serve_forever()
    server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
