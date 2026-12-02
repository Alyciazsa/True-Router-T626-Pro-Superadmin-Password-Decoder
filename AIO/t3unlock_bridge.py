#!/usr/bin/env python3
"""
T3Unlock Local AIO Bridge (Private Local-Only Prototype)
Binds strictly to 127.0.0.1:8765 using Python 3 stdlib only.
Provides:
  - GET /                -> local index.html
  - GET /api/health      -> health check + PID
  - GET /api/gateway     -> detects Windows default gateway IP
  - GET /api/probe       -> checks Web UI (:80/:443), Telnet (:23/custom), and login
  - POST /api/unlock-telnet -> logs into router Web UI & enables/probes Telnet
  - POST /api/shutdown   -> gracefully stops the local bridge server
  - WS  /ws/telnet       -> RFC 6455 WebSocket <-> Telnet TCP relay
"""

import argparse
import asyncio
import base64
import gzip
import hashlib
import io
import tarfile
import http.cookiejar
import json
import os
import re
import shutil
import ssl
import struct
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INDEX_PATH = os.path.join(BASE_DIR, "index.html")
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

# Telnet protocol constants
IAC = 255
DONT = 254
DO = 253
WONT = 252
WILL = 251
SB = 250
SE = 240
OPT_ECHO = 1
OPT_SGA = 3


def cors_headers(origin: str = "*") -> str:
    allow_origin = origin if origin else "*"
    return (
        f"Access-Control-Allow-Origin: {allow_origin}\r\n"
        "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        "Access-Control-Allow-Headers: Content-Type\r\n"
        "Access-Control-Allow-Private-Network: true\r\n"
    )


def _detect_unix_gateways() -> dict[str, dict[str, str]]:
    """Detect IPv4 gateways on Android Termux / Linux via ip route, getprop, and /proc/net/route."""
    found: dict[str, dict[str, str]] = {}
    try:
        out = subprocess.check_output(
            ["ip", "route", "show"],
            stderr=subprocess.DEVNULL,
            timeout=2.0,
            text=True,
            errors="replace",
        )
        for line in out.splitlines():
            m = re.search(r"default\s+via\s+(\d+\.\d+\.\d+\.\d+)(?:\s+dev\s+(\S+))?", line)
            if m and m.group(1) != "0.0.0.0":
                gw = m.group(1)
                iface = m.group(2) or "Route"
                if gw not in found:
                    found[gw] = {"ip": gw, "adapter": iface, "label": f"{gw} ({iface})"}
    except Exception:
        pass

    for prop, iface in (("dhcp.wlan0.gateway", "Wi-Fi"), ("dhcp.eth0.gateway", "Ethernet")):
        try:
            gw = subprocess.check_output(
                ["getprop", prop],
                stderr=subprocess.DEVNULL,
                timeout=1.5,
                text=True,
                errors="replace",
            ).strip()
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", gw) and gw != "0.0.0.0" and gw not in found:
                found[gw] = {"ip": gw, "adapter": iface, "label": f"{gw} ({iface})"}
        except Exception:
            pass

    try:
        with open("/proc/net/route", "r", encoding="utf-8", errors="replace") as f:
            for line in f.read().splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 3 and parts[1] == "00000000" and len(parts[2]) == 8:
                    raw = bytes.fromhex(parts[2])
                    gw = ".".join(str(b) for b in reversed(raw))
                    if gw != "0.0.0.0" and gw not in found:
                        iface = parts[0]
                        found[gw] = {"ip": gw, "adapter": iface, "label": f"{gw} ({iface})"}
    except Exception:
        pass

    return found


def detect_all_gateways() -> list[dict[str, str]]:
    """Scan network adapters for IPv4 gateways (Windows ipconfig/route or Android/Linux)."""
    found: dict[str, dict[str, str]] = {}
    if os.name == "nt":
        try:
            out = subprocess.check_output(
                ["ipconfig", "/all"],
                stderr=subprocess.DEVNULL,
                timeout=3.0,
                text=True,
                errors="replace",
            )
            cur_adapter = "Adapter"
            in_gw_block = False
            for line in out.splitlines():
                hdr_m = re.match(r"^\S.*adapter\s+(.+):\s*$", line, re.I)
                if hdr_m:
                    cur_adapter = hdr_m.group(1).strip()
                    in_gw_block = False
                    continue
                if re.search(r"Default Gateway", line, re.I):
                    in_gw_block = True
                    ip_m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if ip_m and ip_m.group(1) != "0.0.0.0":
                        ip = ip_m.group(1)
                        if ip not in found:
                            found[ip] = {"ip": ip, "adapter": cur_adapter, "label": f"{ip} ({cur_adapter})"}
                    continue
                if in_gw_block:
                    if line.startswith(("   ", "\t")) and ":" not in line:
                        ip_m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                        if ip_m and ip_m.group(1) != "0.0.0.0":
                            ip = ip_m.group(1)
                            if ip not in found:
                                found[ip] = {"ip": ip, "adapter": cur_adapter, "label": f"{ip} ({cur_adapter})"}
                    else:
                        in_gw_block = False
        except Exception:
            pass

        try:
            rout = subprocess.check_output(
                ["route", "print", "0.0.0.0"],
                stderr=subprocess.DEVNULL,
                timeout=2.0,
                text=True,
                errors="replace",
            )
            for line in rout.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gw = parts[2]
                    if re.match(r"^\d+\.\d+\.\d+\.\d+$", gw) and gw != "0.0.0.0" and gw not in found:
                        found[gw] = {"ip": gw, "adapter": "Route", "label": f"{gw} (Route)"}
        except Exception:
            pass
    else:
        found.update(_detect_unix_gateways())

    if "192.168.1.1" not in found:
        found["192.168.1.1"] = {"ip": "192.168.1.1", "adapter": "Default", "label": "192.168.1.1 (Default)"}
    return list(found.values())


def detect_default_gateway() -> str:
    """Detect the primary default gateway IPv4 address (Windows or Android/Linux)."""
    if os.name == "nt":
        try:
            out = subprocess.check_output(
                ["route", "print", "0.0.0.0"],
                stderr=subprocess.DEVNULL,
                timeout=2.0,
                text=True,
                errors="replace",
            )
            best_metric = None
            best_gw = None
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gw = parts[2]
                    if re.match(r"^\d+\.\d+\.\d+\.\d+$", gw) and gw != "0.0.0.0":
                        try:
                            metric = int(parts[4])
                        except ValueError:
                            metric = 9999
                        if best_metric is None or metric < best_metric:
                            best_metric = metric
                            best_gw = gw
            if best_gw:
                return best_gw
        except Exception:
            pass
        return "192.168.1.1"

    unix_gws = _detect_unix_gateways()
    if unix_gws:
        return next(iter(unix_gws.keys()))
    return "192.168.1.1"


def parse_telnet_iac(data: bytes) -> tuple[str, bytes]:
    """Strip Telnet IAC sequences and build appropriate IAC replies."""
    text_bytes = bytearray()
    replies = bytearray()
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b == IAC and i + 1 < n:
            cmd = data[i + 1]
            if cmd == IAC:
                text_bytes.append(IAC)
                i += 2
            elif cmd in (DO, DONT, WILL, WONT) and i + 2 < n:
                opt = data[i + 2]
                if cmd == DO:
                    if opt in (OPT_SGA,):
                        replies.extend([IAC, WILL, opt])
                    else:
                        replies.extend([IAC, WONT, opt])
                elif cmd == WILL:
                    if opt in (OPT_ECHO, OPT_SGA):
                        replies.extend([IAC, DO, opt])
                    else:
                        replies.extend([IAC, DONT, opt])
                i += 3
            elif cmd == SB:
                j = i + 2
                while j + 1 < n and not (data[j] == IAC and data[j + 1] == SE):
                    j += 1
                i = j + 2 if j + 1 < n else n
            else:
                i += 2
        else:
            text_bytes.append(b)
            i += 1
    return text_bytes.decode("utf-8", errors="replace"), bytes(replies)


async def check_tcp_open(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def probe_telnet_login(host: str, port: int, username: str, password: str) -> tuple[bool, bool, str]:
    """
    Connect to host:port and test whether Telnet is open and accepts default credentials.
    Returns (telnet_open, default_login_ok, detail).
    """
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=1.5)
    except Exception as e:
        return False, False, f"Port {port} unreachable ({type(e).__name__})"

    try:
        buf = ""
        sent_user = False
        sent_pass = False
        deadline = asyncio.get_event_loop().time() + 4.0

        while asyncio.get_event_loop().time() < deadline:
            remaining = max(0.1, deadline - asyncio.get_event_loop().time())
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=min(0.8, remaining))
            except asyncio.TimeoutError:
                if not sent_user and not buf:
                    writer.write(b"\r\n")
                    await writer.drain()
                    continue
                break

            if not chunk:
                break

            txt, replies = parse_telnet_iac(chunk)
            if replies:
                writer.write(replies)
                await writer.drain()
            if txt:
                buf += txt

            low = buf.lower()
            if not sent_user and re.search(r"(login|username|user)\s*:\s*$", low):
                writer.write((username + "\r\n").encode("utf-8"))
                await writer.drain()
                sent_user = True
                buf = ""
                continue

            if sent_user and not sent_pass and re.search(r"password\s*:\s*$", low):
                writer.write((password + "\r\n").encode("utf-8"))
                await writer.drain()
                sent_pass = True
                buf = ""
                continue

            if sent_pass:
                if any(err in low for err in ("incorrect", "failed", "refused", "denied", "invalid", "bad password")):
                    return True, False, "Default credentials rejected"
                if re.search(r"(login|username)\s*:\s*$", low):
                    return True, False, "Returned to login prompt (rejected)"
                if re.search(r"([#$>~]\s*$|busybox|openwrt|welcome)", low):
                    return True, True, f"Authenticated as {username}"

        if sent_pass:
            low = buf.lower()
            if any(err in low for err in ("incorrect", "failed", "refused", "denied", "invalid")):
                return True, False, "Default credentials rejected"
            if re.search(r"([#$>~]\s*$|busybox|openwrt|welcome)", low):
                return True, True, f"Authenticated as {username}"
            return True, False, "No shell prompt after password"

        return True, False, "Telnet open, no login prompt detected"
    except Exception as e:
        return True, False, f"Probe error: {e}"
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def _telnet_read_until_marker(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    marker: str,
    timeout: float = 25.0,
) -> str:
    buf = ""
    deadline = asyncio.get_event_loop().time() + timeout
    while asyncio.get_event_loop().time() < deadline:
        rem = max(0.1, deadline - asyncio.get_event_loop().time())
        try:
            chunk = await asyncio.wait_for(reader.read(8192), timeout=min(1.5, rem))
        except asyncio.TimeoutError:
            if marker in buf:
                break
            continue
        if not chunk:
            break
        txt_c, rep = parse_telnet_iac(chunk)
        if rep:
            writer.write(rep)
            await writer.drain()
        if txt_c:
            buf += txt_c
            if marker in buf:
                break
    return buf


async def backup_config_via_telnet(
    host: str,
    port: int,
    username: str = "",
    password: str = "",
) -> dict:
    """
    Connect to router via Telnet (trying supplied creds + default fallbacks),
    dump /var/romfile.cfg (T626) or /ptconf/* (T625), and return payload for browser download+load.
    """
    creds: list[tuple[str, str]] = []
    if username and password:
        creds.append((username, password))
    for u, p_str in (("superadmin", "t4246#5753"), ("admin", "$O(Li0_o)$!%^")):
        if (u, p_str) not in creds:
            creds.append((u, p_str))

    last_err = "Telnet unreachable"
    for u, p_str in creds:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=2.0)
        except Exception as e:
            return {"ok": False, "detail": f"Telnet port {port} unreachable ({type(e).__name__})"}

        try:
            buf = ""
            sent_user = False
            sent_pass = False
            authed = False
            deadline = asyncio.get_event_loop().time() + 4.5
            while asyncio.get_event_loop().time() < deadline:
                rem = max(0.1, deadline - asyncio.get_event_loop().time())
                try:
                    chunk = await asyncio.wait_for(reader.read(4096), timeout=min(0.8, rem))
                except asyncio.TimeoutError:
                    if not sent_user and not buf:
                        writer.write(b"\r\n")
                        await writer.drain()
                        continue
                    break
                if not chunk:
                    break
                txt_c, rep = parse_telnet_iac(chunk)
                if rep:
                    writer.write(rep)
                    await writer.drain()
                if txt_c:
                    buf += txt_c
                low = buf.lower()
                if not sent_user and re.search(r"(login|username|user)\s*:\s*$", low):
                    writer.write((u + "\r\n").encode("utf-8"))
                    await writer.drain()
                    sent_user = True
                    buf = ""
                    continue
                if sent_user and not sent_pass and re.search(r"password\s*:\s*$", low):
                    writer.write((p_str + "\r\n").encode("utf-8"))
                    await writer.drain()
                    sent_pass = True
                    buf = ""
                    continue
                if sent_pass:
                    if any(err in low for err in ("incorrect", "failed", "refused", "denied", "invalid", "bad password")):
                        last_err = "Telnet credentials rejected"
                        break
                    if re.search(r"([#$>~]\s*$|busybox|openwrt|welcome)", low):
                        authed = True
                        break

            if not authed:
                continue

            # Detect T626 vs T625
            writer.write(b"[ -f /var/romfile.cfg ] && echo __T626\"\"__ || ( [ -f /ptconf/usrconfig_conf ] && echo __T625\"\"__ || echo __NONE\"\"__ )\r\n")
            await writer.drain()
            probe_out = await _telnet_read_until_marker(reader, writer, "__", timeout=3.0)
            # Wait briefly for full marker token
            for _ in range(5):
                if any(m in probe_out for m in ("__T626__", "__T625__", "__NONE__")):
                    break
                probe_out += await _telnet_read_until_marker(reader, writer, "__", timeout=0.5)

            if "__T626__" in probe_out:
                writer.write(b"tcapi save >/dev/null 2>&1; echo __T3_START\"\"__; cat /var/romfile.cfg; echo __T3_END\"\"__\r\n")
                await writer.drain()
                raw_dump = await _telnet_read_until_marker(reader, writer, "__T3_END__", timeout=25.0)
                try:
                    writer.write(b"exit\r\n")
                    await writer.drain()
                except Exception:
                    pass

                if "__T3_START__" not in raw_dump or "__T3_END__" not in raw_dump:
                    return {"ok": False, "detail": "Timed out reading /var/romfile.cfg over Telnet"}

                section = raw_dump.split("__T3_START__", 1)[1].rsplit("__T3_END__", 1)[0]
                section = section.replace("\r\n", "\n").replace("\r", "\n")
                m_xml = re.search(r"<ROMFILE>[\s\S]*?</ROMFILE>", section)
                if not m_xml:
                    return {"ok": False, "detail": "Could not locate <ROMFILE>...</ROMFILE> in Telnet dump"}
                xml_str = m_xml.group(0) + "\n"
                return {
                    "ok": True,
                    "model": "t626",
                    "filename": "romfile_telnet_backup.cfg",
                    "format": "t626_xml",
                    "xml": xml_str,
                    "user_used": u,
                    "detail": f"Backed up /var/romfile.cfg ({len(xml_str)} bytes)",
                }

            if "__T625__" in probe_out:
                names = ["usrconfig_conf", "attrconfig_conf", "sysinfo_conf", "tr069_control_conf", "voice_digitmap_conf"]
                tar_buf = io.BytesIO()
                with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
                    for nm in names:
                        writer.write(f"echo __F_START_{nm}\"\"__; cat /ptconf/{nm} 2>/dev/null; echo __F_END_{nm}\"\"__\r\n".encode("utf-8"))
                        await writer.drain()
                        fdump = await _telnet_read_until_marker(reader, writer, f"__F_END_{nm}__", timeout=8.0)
                        s_mk = f"__F_START_{nm}__"
                        e_mk = f"__F_END_{nm}__"
                        if s_mk in fdump and e_mk in fdump:
                            content = fdump.split(s_mk, 1)[1].rsplit(e_mk, 1)[0].lstrip("\r\n").replace("\r\n", "\n")
                            data_b = content.encode("utf-8")
                            ti = tarfile.TarInfo(name=nm)
                            ti.size = len(data_b)
                            tf.addfile(ti, io.BytesIO(data_b))
                try:
                    writer.write(b"exit\r\n")
                    await writer.drain()
                except Exception:
                    pass
                tgz = tar_buf.getvalue()
                md5_bytes = hashlib.md5(tgz).hexdigest().encode("ascii")
                raw_dt = md5_bytes + tgz
                xored = bytes(b ^ 0x68 for b in raw_dt)
                return {
                    "ok": True,
                    "model": "t625",
                    "filename": "bfwcfg_telnet_backup.dt",
                    "format": "raw_b64",
                    "data_b64": base64.b64encode(xored).decode("ascii"),
                    "user_used": u,
                    "detail": f"Backed up /ptconf/* ({len(xored)} bytes)",
                }

            return {"ok": False, "detail": "No /var/romfile.cfg or /ptconf/usrconfig_conf found on router"}
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    return {"ok": False, "detail": last_err}


async def exec_telnet_commands(
    host: str,
    port: int,
    username: str,
    password: str,
    commands: list[str],
) -> tuple[bool, str, str]:
    """
    Connect to host:port over Telnet, authenticate, execute commands sequentially,
    and return (ok, detail, transcript).
    """
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=2.0)
    except Exception as e:
        return False, f"Telnet port {port} unreachable ({type(e).__name__})", ""

    transcript: list[str] = []
    try:
        buf = ""
        sent_user = False
        sent_pass = False
        authed = False
        deadline = asyncio.get_event_loop().time() + 5.0

        while asyncio.get_event_loop().time() < deadline:
            remaining = max(0.1, deadline - asyncio.get_event_loop().time())
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=min(0.8, remaining))
            except asyncio.TimeoutError:
                if not sent_user and not buf:
                    writer.write(b"\r\n")
                    await writer.drain()
                    continue
                break

            if not chunk:
                break

            txt, replies = parse_telnet_iac(chunk)
            if replies:
                writer.write(replies)
                await writer.drain()
            if txt:
                buf += txt
                transcript.append(txt)

            low = buf.lower()
            if not sent_user and re.search(r"(login|username|user)\s*:\s*$", low):
                writer.write((username + "\r\n").encode("utf-8"))
                await writer.drain()
                sent_user = True
                buf = ""
                continue

            if sent_user and not sent_pass and re.search(r"password\s*:\s*$", low):
                writer.write((password + "\r\n").encode("utf-8"))
                await writer.drain()
                sent_pass = True
                buf = ""
                continue

            if sent_pass:
                if any(err in low for err in ("incorrect", "failed", "refused", "denied", "invalid", "bad password")):
                    return False, "Telnet credentials rejected", "".join(transcript)
                if re.search(r"(login|username)\s*:\s*$", low):
                    return False, "Returned to login prompt (rejected)", "".join(transcript)
                if re.search(r"([#$>~]\s*$|busybox|openwrt|welcome)", low):
                    authed = True
                    break

        if not authed:
            return False, "Could not reach shell prompt after Telnet login", "".join(transcript)

        for cmd in commands:
            writer.write((cmd + "\r\n").encode("utf-8"))
            await writer.drain()
            cmd_deadline = asyncio.get_event_loop().time() + 0.7
            cmd_buf = ""
            while asyncio.get_event_loop().time() < cmd_deadline:
                rem = max(0.05, cmd_deadline - asyncio.get_event_loop().time())
                try:
                    c_chunk = await asyncio.wait_for(reader.read(4096), timeout=rem)
                except asyncio.TimeoutError:
                    break
                if not c_chunk:
                    break
                c_txt, c_rep = parse_telnet_iac(c_chunk)
                if c_rep:
                    writer.write(c_rep)
                    await writer.drain()
                if c_txt:
                    cmd_buf += c_txt
                    transcript.append(c_txt)
                if re.search(r"[#$>~]\s*$", cmd_buf):
                    break

        try:
            writer.write(b"exit\r\n")
            await writer.drain()
        except Exception:
            pass

        return True, f"Executed {len(commands)} command(s) via Telnet", "".join(transcript)
    except Exception as e:
        return False, f"Telnet exec error: {e}", "".join(transcript)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def build_ws_frame(opcode: int, payload: bytes) -> bytes:
    header = bytearray([0x80 | (opcode & 0x0F)])
    length = len(payload)
    if length < 126:
        header.append(length)
    elif length <= 0xFFFF:
        header.append(126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", length))
    return bytes(header) + payload


async def read_ws_frame(reader: asyncio.StreamReader) -> tuple[int, bytes] | None:
    try:
        hdr = await reader.readexactly(2)
    except asyncio.IncompleteReadError:
        return None
    b1, b2 = hdr[0], hdr[1]
    opcode = b1 & 0x0F
    masked = (b2 & 0x80) != 0
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    mask_key = await reader.readexactly(4) if masked else b""
    payload = bytearray(await reader.readexactly(length)) if length else bytearray()
    if masked:
        for i in range(length):
            payload[i] ^= mask_key[i % 4]
    return opcode, bytes(payload)


async def handle_ws_telnet(
    ws_reader: asyncio.StreamReader,
    ws_writer: asyncio.StreamWriter,
    headers: dict[str, str],
    query: dict[str, list[str]],
) -> None:
    ws_key = headers.get("sec-websocket-key", "")
    if not ws_key:
        ws_writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\nMissing Sec-WebSocket-Key")
        await ws_writer.drain()
        return

    accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
    ws_writer.write(
        (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode("ascii")
    )
    await ws_writer.drain()

    host = query.get("host", ["192.168.1.1"])[0].strip() or "192.168.1.1"
    try:
        port = int(query.get("port", ["23"])[0])
    except ValueError:
        port = 23

    try:
        t_reader, t_writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=3.0)
    except Exception as e:
        msg = f"\r\n[Bridge] Failed to connect to {host}:{port} ({e})\r\n".encode("utf-8")
        ws_writer.write(build_ws_frame(0x1, msg))
        ws_writer.write(build_ws_frame(0x8, b""))
        await ws_writer.drain()
        return

    async def telnet_to_ws():
        try:
            while True:
                data = await t_reader.read(4096)
                if not data:
                    break
                txt, replies = parse_telnet_iac(data)
                if replies:
                    t_writer.write(replies)
                    await t_writer.drain()
                if txt:
                    ws_writer.write(build_ws_frame(0x1, txt.encode("utf-8", errors="replace")))
                    await ws_writer.drain()
        except Exception:
            pass
        finally:
            try:
                ws_writer.write(build_ws_frame(0x8, b""))
                await ws_writer.drain()
            except Exception:
                pass

    async def ws_to_telnet():
        try:
            while True:
                frame = await read_ws_frame(ws_reader)
                if frame is None:
                    break
                opcode, payload = frame
                if opcode == 0x8:  # Close
                    break
                elif opcode == 0x9:  # Ping
                    ws_writer.write(build_ws_frame(0xA, payload))
                    await ws_writer.drain()
                elif opcode in (0x1, 0x2):  # Text / Binary
                    t_writer.write(payload)
                    await t_writer.drain()
        except Exception:
            pass

    tasks = [asyncio.create_task(telnet_to_ws()), asyncio.create_task(ws_to_telnet())]
    done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for task in pending:
        task.cancel()
    t_writer.close()
    try:
        await t_writer.wait_closed()
    except Exception:
        pass


def unlock_telnet_via_webui_sync(
    host: str,
    scheme: str,
    web_user: str,
    web_pass: str,
    model: str = "T626",
    telnet_port: int = 23,
) -> dict:
    """
    Attempt to log into the router Web UI using superadmin credentials,
    check LAN Firewall Telnet status, and cleanly log out. Runs in a worker thread.
    """
    steps: list[str] = []
    base = f"{scheme}://{host}"
    curl_bin = shutil.which("curl.exe") or shutil.which("curl")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except Exception:
        pass
    if hasattr(ssl, "OP_LEGACY_SERVER_CONNECT"):
        ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    )

    tmp_cookie = tempfile.NamedTemporaryFile(prefix="t3u_ck_", suffix=".txt", delete=False)
    cookie_jar_path = tmp_cookie.name
    tmp_cookie.close()

    tmp_hdr = tempfile.NamedTemporaryFile(prefix="t3u_hdr_", suffix=".txt", delete=False)
    hdr_path = tmp_hdr.name
    tmp_hdr.close()

    def fetch(url: str, data: bytes | None = None, extra_headers: dict | None = None, timeout: float = 4.0) -> tuple[int, str, str]:
        if curl_bin:
            cmd = [
                curl_bin,
                "-sS",
                "-k",
                "-L",
                "--max-time",
                str(max(1, int(round(timeout)))),
                "-D",
                hdr_path,
                "-b",
                cookie_jar_path,
                "-c",
                cookie_jar_path,
                "-H",
                "User-Agent: Mozilla/5.0",
                "-H",
                f"Referer: {base}/",
            ]
            if extra_headers:
                for hk, hv in extra_headers.items():
                    cmd.extend(["-H", f"{hk}: {hv}"])
            if data is not None:
                cmd.extend(["--data-raw", data.decode("utf-8", errors="replace")])
            cmd.extend(["-w", "\n__HTTP_CODE__:%{http_code}", url])
            try:
                res = subprocess.run(cmd, capture_output=True, timeout=timeout + 2.0)
                out = res.stdout.decode("utf-8", errors="replace")
                hdr_txt = ""
                try:
                    with open(hdr_path, "r", encoding="utf-8", errors="replace") as hf:
                        hdr_txt = hf.read()
                except Exception:
                    pass
                marker = "\n__HTTP_CODE__:"
                if marker in out:
                    body_part, code_part = out.rsplit(marker, 1)
                    try:
                        status_code = int(code_part.strip())
                    except ValueError:
                        status_code = 0
                    if status_code > 0:
                        return status_code, hdr_txt, body_part
                err_txt = res.stderr.decode("utf-8", errors="replace").strip()
                return 0, hdr_txt, err_txt or f"curl exited {res.returncode}"
            except Exception as e:
                return 0, "", str(e)

        hdrs = {
            "User-Agent": "Mozilla/5.0",
            "Referer": base + "/",
        }
        if extra_headers:
            hdrs.update(extra_headers)
        req = urllib.request.Request(url, data=data, headers=hdrs)
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(262144)
                return resp.status, str(resp.headers), raw.decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            raw = e.read(65536)
            return e.code, str(e.headers), raw.decode("utf-8", errors="replace")
        except Exception as e:
            return 0, "", str(e)

    sid = ""
    raw_cookie_base = f"UID={web_user}; PSW={web_pass}"
    try:
        form = urllib.parse.urlencode(
            {
                "Logoff": "0",
                "hLoginTimes": "1",
                "hLoginTimes_Zero": "0",
                "value_one": "1",
                "Password1": web_pass,
                "Password2": web_pass,
                "logintype": "usr",
                "LanIP": host,
                "AccessIP": host,
                "Username": web_user,
                "Password": web_pass,
            }
        ).encode("utf-8")

        st, hdr1, body = fetch(
            f"{base}/?skyLogin",
            data=form,
            extra_headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Cookie": f"{raw_cookie_base}; LoginTimes=1",
            },
        )
        steps.append(f"POST {base}/?skyLogin -> HTTP {st}")
        if st == 0:
            return {
                "login_ok": False,
                "telnet_submitted": False,
                "detail": f"Web UI unreachable: {body}",
                "steps": steps,
            }

        sid_m = re.search(r"Set-Cookie:\s*SESSIONID=([^;\r\n]+)", hdr1, re.I)
        if sid_m:
            sid = sid_m.group(1).strip()

        gotomain_ok = "gotomain_set()" in body
        session_cookie = f"SESSIONID={sid}; {raw_cookie_base}" if sid else raw_cookie_base

        st2, _, body2 = fetch(
            f"{base}/",
            extra_headers={"Cookie": session_cookie},
        )
        low2 = body2.lower()
        login_ok = (st2 == 200) and (gotomain_ok or "logout.cgi" in low2) and ("login.asp" not in low2) and ("skylogin" not in low2)
        steps.append(f"Session check (SESSIONID={'yes' if sid else 'no'}) -> {'Authenticated' if login_ok else 'Rejected'}")

        if not login_ok:
            return {
                "login_ok": False,
                "telnet_submitted": False,
                "detail": "Superadmin Web UI login was rejected (or another session is active).",
                "steps": steps,
            }

        # Check T626 Firewall Remote Access page to verify LAN Telnet ACL status
        lan_telnet_enabled = False
        telnet_submitted = False
        rst, _, rbody = fetch(
            f"{base}/cgi-bin/true-page/firewall/Remote-Access-Configuration.asp",
            extra_headers={"Cookie": session_cookie},
        )
        if rst == 200 and "lanTelnetEnable" in rbody:
            lan_telnet_enabled = bool(re.search(r'name=["\']?lanTelnetEnable["\']?[^>]*checked', rbody, re.I))
            steps.append(f"Firewall Remote-Access-Configuration.asp -> lanTelnetEnable={'checked' if lan_telnet_enabled else 'unchecked'}")

        if lan_telnet_enabled:
            detail = (
                f"Superadmin Web UI login OK (LAN Firewall Telnet already enabled). "
                f"Restore unlocked_romfile.cfg in Admin > Backup/Restore to enable TelnetEntry (port {telnet_port})."
            )
        else:
            detail = (
                f"Superadmin Web UI login OK, but TelnetEntry is disabled in firmware config. "
                f"Restore unlocked_romfile.cfg in Admin > Backup/Restore to enable Telnet (port {telnet_port})."
            )

        return {
            "login_ok": True,
            "telnet_submitted": telnet_submitted,
            "detail": detail,
            "steps": steps,
        }
    finally:
        if sid:
            try:
                fetch(f"{base}/cgi-bin/logout.cgi", extra_headers={"Cookie": f"SESSIONID={sid}; {raw_cookie_base}"}, timeout=2.0)
            except Exception:
                pass
        for p in (cookie_jar_path, hdr_path):
            try:
                os.remove(p)
            except Exception:
                pass


def restore_config_via_webui_sync(
    host: str,
    scheme: str,
    web_user: str,
    web_pass: str,
    filename: str,
    cfg_bytes: bytes,
) -> dict:
    """
    Log into T626 Web UI as superadmin and upload unlocked_romfile.cfg to
    /cgi-bin/true-page/admin/admin-backup.asp to trigger restore + reboot.
    """
    steps: list[str] = []
    base = f"{scheme}://{host}"
    curl_bin = shutil.which("curl.exe") or shutil.which("curl")
    if not curl_bin:
        return {
            "ok": False,
            "login_ok": False,
            "uploaded": False,
            "detail": "curl.exe not found on this system for multipart upload.",
            "steps": steps,
        }

    safe_name = os.path.basename(filename or "unlocked_romfile.cfg")
    if "romfile" not in safe_name.lower():
        safe_name = "unlocked_romfile.cfg"

    tmp_cookie = tempfile.NamedTemporaryFile(prefix="t3u_rck_", suffix=".txt", delete=False)
    cookie_jar_path = tmp_cookie.name
    tmp_cookie.close()

    tmp_hdr = tempfile.NamedTemporaryFile(prefix="t3u_rhdr_", suffix=".txt", delete=False)
    hdr_path = tmp_hdr.name
    tmp_hdr.close()

    tmp_cfg = tempfile.NamedTemporaryFile(prefix="unlocked_romfile_", suffix=".cfg", delete=False)
    cfg_path = tmp_cfg.name
    tmp_cfg.write(cfg_bytes)
    tmp_cfg.close()

    sid = ""
    raw_cookie_base = f"UID={web_user}; PSW={web_pass}"
    try:
        form = urllib.parse.urlencode(
            {
                "Logoff": "0",
                "hLoginTimes": "1",
                "hLoginTimes_Zero": "0",
                "value_one": "1",
                "Password1": web_pass,
                "Password2": web_pass,
                "logintype": "usr",
                "LanIP": host,
                "AccessIP": host,
                "Username": web_user,
                "Password": web_pass,
            }
        )
        login_cmd = [
            curl_bin, "-sS", "-k", "-L", "--max-time", "6",
            "-D", hdr_path,
            "-b", cookie_jar_path, "-c", cookie_jar_path,
            "-H", "User-Agent: Mozilla/5.0",
            "-H", f"Referer: {base}/",
            "-H", "Content-Type: application/x-www-form-urlencoded",
            "-H", f"Cookie: {raw_cookie_base}; LoginTimes=1",
            "--data-raw", form,
            "-w", "\n__HTTP_CODE__:%{http_code}",
            f"{base}/?skyLogin",
        ]
        res = subprocess.run(login_cmd, capture_output=True, timeout=8.0)
        out = res.stdout.decode("utf-8", errors="replace")
        hdr1 = ""
        try:
            with open(hdr_path, "r", encoding="utf-8", errors="replace") as hf:
                hdr1 = hf.read()
        except Exception:
            pass

        if "\n__HTTP_CODE__:" not in out:
            err = res.stderr.decode("utf-8", errors="replace").strip()
            return {
                "ok": False,
                "login_ok": False,
                "uploaded": False,
                "detail": f"Web UI unreachable: {err}",
                "steps": steps,
            }

        body1, code1_s = out.rsplit("\n__HTTP_CODE__:", 1)
        st1 = int(code1_s.strip() or "0")
        steps.append(f"POST {base}/?skyLogin -> HTTP {st1}")
        sid_m = re.search(r"Set-Cookie:\s*SESSIONID=([^;\r\n]+)", hdr1, re.I)
        if sid_m:
            sid = sid_m.group(1).strip()

        if st1 != 200 or "gotomain_set()" not in body1 or not sid:
            return {
                "ok": False,
                "login_ok": False,
                "uploaded": False,
                "detail": "Superadmin Web UI login was rejected (or another session is active).",
                "steps": steps,
            }

        session_cookie = f"SESSIONID={sid}; {raw_cookie_base}"
        backup_url = f"{base}/cgi-bin/true-page/admin/admin-backup.asp"
        upload_cmd = [
            curl_bin, "-sS", "-k", "--max-time", "25",
            "-b", cookie_jar_path,
            "-H", "User-Agent: Mozilla/5.0",
            "-H", f"Referer: {backup_url}",
            "-H", f"Cookie: {session_cookie}",
            "-F", "postflag=1",
            "-F", "html_header_type=2",
            "-F", "upload_type=1",
            "-F", f"FW_UploadFile=@{cfg_path};filename={safe_name}",
            "-w", "\n__HTTP_CODE__:%{http_code}",
            backup_url,
        ]
        ures = subprocess.run(upload_cmd, capture_output=True, timeout=28.0)
        uout = ures.stdout.decode("utf-8", errors="replace")
        uerr = ures.stderr.decode("utf-8", errors="replace").strip()

        st_u = 0
        if "\n__HTTP_CODE__:" in uout:
            _, code_u_s = uout.rsplit("\n__HTTP_CODE__:", 1)
            try:
                st_u = int(code_u_s.strip())
            except ValueError:
                st_u = 0

        # Router may drop connection immediately upon triggering reboot (curl exit 52/56 or HTTP 200/302)
        uploaded = (st_u in (200, 302, 307)) or (ures.returncode in (52, 56))
        steps.append(f"POST {backup_url} ({safe_name}, {len(cfg_bytes)} bytes) -> HTTP {st_u} (rc={ures.returncode})")

        if uploaded:
            return {
                "ok": True,
                "login_ok": True,
                "uploaded": True,
                "detail": f"Uploaded {safe_name}! Router is rebooting now — waiting for Web UI to come back online...",
                "steps": steps,
            }
        return {
            "ok": False,
            "login_ok": True,
            "uploaded": False,
            "detail": f"Restore upload failed (HTTP {st_u}, rc={ures.returncode}): {uerr}",
            "steps": steps,
        }
    finally:
        for p in (cookie_jar_path, hdr_path, cfg_path):
            try:
                os.remove(p)
            except Exception:
                pass


PROXY_STATE: dict = {
    "active": False,
    "host": "",
    "scheme": "https",
    "cookie": "",
    "web_user": "",
    "web_pass": "",
    "sid": "",
}


def start_router_session_sync(
    host: str,
    scheme: str,
    web_user: str,
    web_pass: str,
    model: str = "T626",
) -> dict:
    """Authenticate to router Web UI and store session cookies for local reverse proxy."""
    base = f"{scheme}://{host}"
    curl_bin = shutil.which("curl.exe") or shutil.which("curl")
    if not curl_bin:
        return {"ok": False, "detail": "curl.exe not found"}

    tmp_hdr = tempfile.NamedTemporaryFile(prefix="t3u_phdr_", suffix=".txt", delete=False)
    hdr_path = tmp_hdr.name
    tmp_hdr.close()

    raw_cookie_base = f"UID={web_user}; PSW={web_pass}"
    try:
        form = urllib.parse.urlencode(
            {
                "Logoff": "0",
                "hLoginTimes": "1",
                "hLoginTimes_Zero": "0",
                "value_one": "1",
                "Password1": web_pass,
                "Password2": web_pass,
                "logintype": "usr",
                "LanIP": host,
                "AccessIP": host,
                "Username": web_user,
                "Password": web_pass,
            }
        )
        cmd = [
            curl_bin, "-sS", "-k", "-L", "--max-time", "6",
            "-D", hdr_path,
            "-H", "User-Agent: Mozilla/5.0",
            "-H", f"Referer: {base}/",
            "-H", "Content-Type: application/x-www-form-urlencoded",
            "-H", f"Cookie: {raw_cookie_base}; LoginTimes=1",
            "--data-raw", form,
            "-w", "\n__HTTP_CODE__:%{http_code}",
            f"{base}/?skyLogin",
        ]
        res = subprocess.run(cmd, capture_output=True, timeout=8.0)
        out = res.stdout.decode("utf-8", errors="replace")
        hdr_txt = ""
        try:
            with open(hdr_path, "r", encoding="utf-8", errors="replace") as hf:
                hdr_txt = hf.read()
        except Exception:
            pass

        if "\n__HTTP_CODE__:" not in out:
            err = res.stderr.decode("utf-8", errors="replace").strip()
            return {"ok": False, "detail": f"Web UI unreachable: {err}"}

        body, code_s = out.rsplit("\n__HTTP_CODE__:", 1)
        st = int(code_s.strip() or "0")
        sid_m = re.search(r"Set-Cookie:\s*SESSIONID=([^;\r\n]+)", hdr_txt, re.I)
        sid = sid_m.group(1).strip() if sid_m else ""

        if st != 200 or "gotomain_set()" not in body or not sid:
            return {"ok": False, "detail": "Superadmin Web UI login rejected (or another session is active)."}

        PROXY_STATE.update(
            {
                "active": True,
                "host": host,
                "scheme": scheme,
                "cookie": f"SESSIONID={sid}; {raw_cookie_base}",
                "web_user": web_user,
                "web_pass": web_pass,
                "sid": sid,
            }
        )
        return {"ok": True, "detail": f"Authenticated to {host} as {web_user}"}
    finally:
        try:
            os.remove(hdr_path)
        except Exception:
            pass


def proxy_router_request_sync(
    method: str,
    full_path: str,
    req_headers: dict[str, str],
    body_bytes: bytes,
) -> tuple[str, list[tuple[str, str]], bytes]:
    """Forward an HTTP request to the authenticated router Web UI via curl.exe."""
    if not PROXY_STATE.get("active"):
        return "503 Service Unavailable", [("Content-Type", "text/plain")], b"Router proxy session not active"

    base = f"{PROXY_STATE['scheme']}://{PROXY_STATE['host']}"
    target_path = full_path
    if target_path in ("/router-ui", "/router-ui/"):
        target_path = "/"
    elif target_path.startswith("/router-ui/"):
        target_path = "/" + target_path[len("/router-ui/"):]

    curl_bin = shutil.which("curl.exe") or shutil.which("curl")
    tmp_hdr = tempfile.NamedTemporaryFile(prefix="t3u_xhdr_", suffix=".txt", delete=False)
    hdr_path = tmp_hdr.name
    tmp_hdr.close()

    try:
        cmd = [
            curl_bin, "-sS", "-k", "--max-time", "20",
            "-X", method,
            "-D", hdr_path,
            "-H", "User-Agent: Mozilla/5.0",
            "-H", f"Referer: {base}/",
            "-H", f"Cookie: {PROXY_STATE['cookie']}",
        ]
        ctype = req_headers.get("content-type", "")
        if ctype:
            cmd.extend(["-H", f"Content-Type: {ctype}"])
        if body_bytes:
            cmd.extend(["--data-binary", "@-"])
        cmd.extend(["-w", "\n__HTTP_CODE__:%{http_code}", f"{base}{target_path}"])

        res = subprocess.run(cmd, input=body_bytes if body_bytes else None, capture_output=True, timeout=22.0)
        raw_out = res.stdout
        marker = b"\n__HTTP_CODE__:"
        status_code = 502
        resp_body = raw_out
        if marker in raw_out:
            resp_body, code_b = raw_out.rsplit(marker, 1)
            try:
                status_code = int(code_b.decode("ascii", errors="ignore").strip())
            except ValueError:
                status_code = 502

        resp_headers: list[tuple[str, str]] = []
        try:
            with open(hdr_path, "r", encoding="latin-1", errors="replace") as hf:
                hdr_lines = hf.read().splitlines()
            for hl in hdr_lines[1:]:
                if ":" in hl:
                    hk, hv = hl.split(":", 1)
                    hkl = hk.strip().lower()
                    hvv = hv.strip()
                    if hkl in ("content-type", "content-disposition"):
                        resp_headers.append((hk.strip(), hvv))
                    elif hkl == "location":
                        if hvv == "/" or hvv == f"{base}/":
                            hvv = "/router-ui/"
                        elif hvv.startswith(base + "/"):
                            hvv = "/" + hvv[len(base) + 1:]
                        resp_headers.append(("Location", hvv))
        except Exception:
            pass

        if not any(k.lower() == "content-type" for k, _ in resp_headers):
            resp_headers.append(("Content-Type", "text/html; charset=utf-8"))

        if "logout.cgi" in target_path.lower():
            PROXY_STATE["active"] = False

        reason = "OK" if status_code == 200 else ("Found" if status_code in (301, 302, 307) else "Status")
        return f"{status_code} {reason}", resp_headers, resp_body
    except Exception as e:
        return "502 Bad Gateway", [("Content-Type", "text/plain")], f"Proxy error: {e}".encode("utf-8")
    finally:
        try:
            os.remove(hdr_path)
        except Exception:
            pass


async def send_http_response(
    writer: asyncio.StreamWriter,
    status: str,
    content_type: str,
    body: bytes,
    origin: str = "*",
) -> None:
    hdr = (
        f"HTTP/1.1 {status}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Cache-Control: no-store\r\n"
        + cors_headers(origin)
        + "Connection: close\r\n\r\n"
    ).encode("ascii")
    writer.write(hdr + body)
    await writer.drain()


async def handle_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    shutdown_event: asyncio.Event,
) -> None:
    try:
        raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
    except Exception:
        writer.close()
        return

    try:
        lines = raw_head.decode("iso-8859-1").split("\r\n")
        req_line = lines[0].split(" ")
        if len(req_line) < 2:
            writer.close()
            return
        method, full_path = req_line[0].upper(), req_line[1]
        headers: dict[str, str] = {}
        for l in lines[1:]:
            if ":" in l:
                k, v = l.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        body_bytes = b""
        if method == "POST":
            try:
                content_len = int(headers.get("content-length", "0"))
            except ValueError:
                content_len = 0
            if content_len > 4 * 1024 * 1024:
                await send_http_response(writer, "413 Payload Too Large", "application/json", b'{"error":"Body too large"}', headers.get("origin", "*"))
                return
            if content_len > 0:
                body_bytes = await asyncio.wait_for(reader.readexactly(content_len), timeout=15.0)

        origin = headers.get("origin", "*")
        parsed = urllib.parse.urlparse(full_path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if method == "OPTIONS":
            await send_http_response(writer, "204 No Content", "text/plain", b"", origin)
            return

        if path == "/ws/telnet" and headers.get("upgrade", "").lower() == "websocket":
            await handle_ws_telnet(reader, writer, headers, query)
            return

        if path in ("/", "/index.html"):
            if not os.path.isfile(INDEX_PATH):
                def _fetch_remote_index() -> bytes | None:
                    try:
                        req = urllib.request.Request(
                            "https://t3unlock.alyciax.top/index.html",
                            headers={"User-Agent": "T3Unlock-Bridge/1.1"},
                        )
                        with urllib.request.urlopen(req, timeout=8) as resp:
                            data = resp.read()
                        if data and b"<html" in data.lower():
                            with open(INDEX_PATH, "wb") as f:
                                f.write(data)
                            return data
                    except Exception:
                        return None
                    return None

                fetched = await asyncio.to_thread(_fetch_remote_index)
                if fetched is not None:
                    await send_http_response(writer, "200 OK", "text/html; charset=utf-8", fetched, origin)
                    return

            if os.path.isfile(INDEX_PATH):
                with open(INDEX_PATH, "rb") as f:
                    await send_http_response(writer, "200 OK", "text/html; charset=utf-8", f.read(), origin)
            else:
                await send_http_response(
                    writer,
                    "404 Not Found",
                    "text/plain",
                    b"index.html not found and could not download from https://t3unlock.alyciax.top/",
                    origin,
                )
            return

        if path == "/api/health":
            payload = json.dumps({"status": "ok", "pid": os.getpid(), "version": "1.1"}).encode("utf-8")
            await send_http_response(writer, "200 OK", "application/json", payload, origin)
            return

        if path == "/api/shutdown" and method == "POST":
            payload = json.dumps({"status": "stopping"}).encode("utf-8")
            await send_http_response(writer, "200 OK", "application/json", payload, origin)

            async def _trigger_shutdown() -> None:
                await asyncio.sleep(0.15)
                shutdown_event.set()

            asyncio.create_task(_trigger_shutdown())
            return

        if path == "/api/gateway":
            gw, gws = await asyncio.gather(
                asyncio.to_thread(detect_default_gateway),
                asyncio.to_thread(detect_all_gateways),
            )
            payload = json.dumps({"gateway": gw, "gateways": gws}).encode("utf-8")
            await send_http_response(writer, "200 OK", "application/json", payload, origin)
            return

        if path == "/api/probe":
            gw = await asyncio.to_thread(detect_default_gateway)
            host = query.get("host", [gw])[0].strip() or gw
            try:
                port = int(query.get("port", ["23"])[0])
            except ValueError:
                port = 23
            user = query.get("user", ["superadmin"])[0]
            passwd = query.get("pass", ["t4246#5753"])[0]
            auto_ports = query.get("auto_ports", ["0"])[0] == "1"

            web80, web443, (telnet_open, default_login_ok, detail) = await asyncio.gather(
                check_tcp_open(host, 80, timeout=1.0),
                check_tcp_open(host, 443, timeout=1.0),
                probe_telnet_login(host, port, user, passwd),
            )
            if not telnet_open and auto_ports:
                alt_port = 22666 if port == 23 else 23
                alt_open, alt_login_ok, alt_detail = await probe_telnet_login(host, alt_port, user, passwd)
                if alt_open:
                    if not alt_login_ok and alt_port == 22666:
                        _, alt_login_ok2, alt_detail2 = await probe_telnet_login(host, alt_port, "admin", "$O(Li0_o)$!%^")
                        if alt_login_ok2:
                            alt_login_ok, alt_detail = alt_login_ok2, alt_detail2
                    port, telnet_open, default_login_ok, detail = alt_port, True, alt_login_ok, alt_detail
            web_open = bool(web80 or web443)
            web_scheme = "https" if web443 else "http"
            payload = json.dumps(
                {
                    "host": host,
                    "gateway": gw,
                    "port": port,
                    "web_open": web_open,
                    "web_scheme": web_scheme,
                    "telnet_open": telnet_open,
                    "default_login_ok": default_login_ok,
                    "detail": detail,
                }
            ).encode("utf-8")
            await send_http_response(writer, "200 OK", "application/json", payload, origin)
            return

        if path == "/api/unlock-telnet" and method == "POST":
            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except Exception:
                req_data = {}
            host = str(req_data.get("host") or detect_default_gateway()).strip()
            web_user = str(req_data.get("web_user") or "superadmin")
            web_pass = str(req_data.get("web_pass") or "")
            telnet_user = str(req_data.get("telnet_user") or "superadmin")
            telnet_pass = str(req_data.get("telnet_pass") or "t4246#5753")
            model = str(req_data.get("model") or "T626")
            try:
                telnet_port = int(req_data.get("telnet_port") or 23)
            except (ValueError, TypeError):
                telnet_port = 23

            web443 = await check_tcp_open(host, 443, timeout=1.0)
            scheme = "https" if web443 else "http"
            ui_res = await asyncio.to_thread(
                unlock_telnet_via_webui_sync, host, scheme, web_user, web_pass, model, telnet_port
            )

            # Re-probe Telnet on configured port (and fallback 23 if different)
            telnet_open, login_ok_t, t_detail = await probe_telnet_login(host, telnet_port, telnet_user, telnet_pass)
            if not telnet_open and telnet_port != 23:
                t2_open, t2_login, t2_detail = await probe_telnet_login(host, 23, telnet_user, telnet_pass)
                if t2_open:
                    telnet_open, login_ok_t, t_detail = t2_open, t2_login, t2_detail

            final_detail = ui_res["detail"]
            if telnet_open:
                final_detail = f"Telnet is OPEN! {t_detail}"

            payload = json.dumps(
                {
                    "ok": bool(ui_res["login_ok"] and (ui_res["telnet_submitted"] or telnet_open)),
                    "login_ok": ui_res["login_ok"],
                    "telnet_open": telnet_open,
                    "default_login_ok": login_ok_t,
                    "detail": final_detail,
                    "steps": ui_res["steps"],
                }
            ).encode("utf-8")
            await send_http_response(writer, "200 OK", "application/json", payload, origin)
            return

        if path == "/api/restore-unlock" and method == "POST":
            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except Exception:
                req_data = {}
            host = str(req_data.get("host") or detect_default_gateway()).strip()
            web_user = str(req_data.get("web_user") or "superadmin")
            web_pass = str(req_data.get("web_pass") or "")
            filename = str(req_data.get("filename") or "unlocked_romfile.cfg")
            config_b64 = str(req_data.get("config_b64") or "")
            try:
                cfg_bytes = base64.b64decode(config_b64)
            except Exception:
                cfg_bytes = b""

            if not cfg_bytes or not web_pass:
                await send_http_response(
                    writer,
                    "400 Bad Request",
                    "application/json",
                    b'{"ok":false,"detail":"Missing web_pass or config_b64"}',
                    origin,
                )
                return

            web443 = await check_tcp_open(host, 443, timeout=1.0)
            scheme = "https" if web443 else "http"
            res = await asyncio.to_thread(
                restore_config_via_webui_sync, host, scheme, web_user, web_pass, filename, cfg_bytes
            )
            payload = json.dumps(res).encode("utf-8")
            await send_http_response(writer, "200 OK", "application/json", payload, origin)
            return

        if path == "/api/telnet-backup" and method == "POST":
            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except Exception:
                req_data = {}
            host = str(req_data.get("host") or detect_default_gateway()).strip()
            try:
                port = int(req_data.get("port") or 23)
            except (ValueError, TypeError):
                port = 23
            user = str(req_data.get("user") or "")
            passwd = str(req_data.get("pass") or "")
            res = await backup_config_via_telnet(host, port, user, passwd)
            payload = json.dumps(res).encode("utf-8")
            await send_http_response(writer, "200 OK", "application/json", payload, origin)
            return

        if path == "/api/telnet-exec" and method == "POST":
            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except Exception:
                req_data = {}
            host = str(req_data.get("host") or detect_default_gateway()).strip()
            try:
                port = int(req_data.get("port") or 23)
            except (ValueError, TypeError):
                port = 23
            user = str(req_data.get("user") or "superadmin")
            passwd = str(req_data.get("pass") or "t4246#5753")
            raw_cmds = req_data.get("commands")
            if not isinstance(raw_cmds, list) or not raw_cmds or len(raw_cmds) > 20:
                await send_http_response(
                    writer,
                    "400 Bad Request",
                    "application/json",
                    b'{"ok":false,"detail":"commands must be a non-empty list (max 20)"}',
                    origin,
                )
                return
            commands = []
            for c in raw_cmds:
                if not isinstance(c, str) or not c.strip() or len(c) > 256:
                    await send_http_response(
                        writer,
                        "400 Bad Request",
                        "application/json",
                        b'{"ok":false,"detail":"Invalid command entry"}',
                        origin,
                    )
                    return
                commands.append(c.strip())

            ok, detail, output = await exec_telnet_commands(host, port, user, passwd, commands)
            payload = json.dumps(
                {
                    "ok": ok,
                    "detail": detail,
                    "output": output,
                    "commands_run": len(commands) if ok else 0,
                }
            ).encode("utf-8")
            await send_http_response(writer, "200 OK", "application/json", payload, origin)
            return

        if path == "/api/router-session" and method == "POST":
            try:
                req_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except Exception:
                req_data = {}
            host = str(req_data.get("host") or detect_default_gateway()).strip()
            web_user = str(req_data.get("web_user") or "superadmin")
            web_pass = str(req_data.get("web_pass") or "")
            model = str(req_data.get("model") or "T626")
            if not web_pass:
                await send_http_response(
                    writer, "400 Bad Request", "application/json",
                    b'{"ok":false,"detail":"Missing web_pass"}', origin,
                )
                return
            web443 = await check_tcp_open(host, 443, timeout=1.0)
            scheme = "https" if web443 else "http"
            res = await asyncio.to_thread(
                start_router_session_sync, host, scheme, web_user, web_pass, model
            )
            host_hdr = headers.get("host", "127.0.0.1:8765")
            res["url"] = f"http://{host_hdr}/router-ui/"
            payload = json.dumps(res).encode("utf-8")
            await send_http_response(writer, "200 OK", "application/json", payload, origin)
            return

        if path in ("/router-ui", "/router-ui/") or (
            PROXY_STATE.get("active")
            and path not in ("/", "/index.html")
            and not path.startswith(("/api/", "/ws/"))
        ):
            status_line, resp_hdrs, resp_body = await asyncio.to_thread(
                proxy_router_request_sync, method, full_path, headers, body_bytes
            )
            hdr_out = (
                f"HTTP/1.1 {status_line}\r\n"
                f"Content-Length: {len(resp_body)}\r\n"
                "Cache-Control: no-store\r\n"
                + "".join(f"{hk}: {hv}\r\n" for hk, hv in resp_hdrs)
                + "Connection: close\r\n\r\n"
            ).encode("latin-1", errors="replace")
            writer.write(hdr_out + resp_body)
            await writer.drain()
            return

        await send_http_response(writer, "404 Not Found", "application/json", b'{"error":"Not found"}', origin)
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def run_server(host: str, port: int) -> None:
    shutdown_event = asyncio.Event()
    try:
        server = await asyncio.start_server(
            lambda r, w: handle_client(r, w, shutdown_event),
            host,
            port,
        )
    except OSError as e:
        if e.errno in (10048, 98):
            print(f"[*] T3Unlock Bridge is already running on http://{host}:{port}")
            return
        raise
    addrs = ", ".join(str(sock.getsockname()) for sock in server.sockets)
    print(f"[*] T3Unlock Local AIO Bridge listening on http://{addrs}")
    print(f"[*] Open http://127.0.0.1:{port}/ in your browser (Ctrl+C to stop)")
    try:
        await shutdown_event.wait()
    finally:
        server.close()
        try:
            await asyncio.wait_for(server.wait_closed(), timeout=1.0)
        except Exception:
            pass
        print("\n[*] Bridge stopped cleanly.")


def main() -> None:
    parser = argparse.ArgumentParser(description="T3Unlock Local AIO Bridge (127.0.0.1 only)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    try:
        asyncio.run(run_server(args.host, args.port))
    except KeyboardInterrupt:
        print("\n[*] Bridge stopped.")


if __name__ == "__main__":
    main()
