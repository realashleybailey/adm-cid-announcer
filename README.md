# ADM-CID (SIA DC-09) Voice Announcer

Lightweight zero-dependency Python SIA DC-09 / ADM-CID (Ademco Contact ID over IP) receiver for **Hikvision AX PRO** (and any SIA DC-09 alarm panel) that sends valid CRC-16 `ACK` replies and forwards arm, disarm, alarm, tamper, and power/battery events to [`rtsp-voice-announcer`](https://github.com/realashleybailey/rtsp-voice-announcer).

## Setup (Debian / Proxmox LXC)

```bash
mkdir -p /opt/adm-cid
cp adm_cid_server.py /opt/adm-cid/adm_cid_server.py
chmod +x /opt/adm-cid/adm_cid_server.py
# Optional: customize zone names
cp zones.example.json /opt/adm-cid/zones.json

cp adm-cid-announcer.service /etc/systemd/system/adm-cid-announcer.service
systemctl daemon-reload
systemctl enable --now adm-cid-announcer.service
```

## AX PRO ARC Configuration
In your AX PRO (**Communication → Alarm Receiving Center**):
- **Protocol**: `ADM-CID`
- **IP Address**: `<container-ip>` (e.g. `172.16.0.154`)
- **Port**: `7777` (`TCP`)
- **Encryption**: Disabled
