#!/usr/bin/env python3
"""
Switch-Audit (nur lesend) fuer HPE/Aruba:
  - ArubaOS-Switch (z. B. 2530-24G-PoE+)  -> typ "arubaos"
  - AOS-CX (z. B. 6000/6100)               -> typ "aoscx"

Ablauf: per SSH "show"-Befehle ausfuehren, Rohdaten speichern, auswerten,
mit dem vorherigen Lauf vergleichen und bericht.md schreiben.
Es wird NICHTS an den Switches veraendert.

Aufruf:
  py switch_audit.py                      # alle Switches aus switches.csv
  py switch_audit.py --only SW-01 SW-02   # nur bestimmte (Name oder IP)
"""
import argparse
import csv
import datetime as dt
import getpass
import json
import re
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

try:
    from netmiko import ConnectHandler
except ImportError:
    sys.exit("netmiko fehlt. Installieren mit:  py -m pip install netmiko==4.4.0")

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

NETMIKO_TYPE = {"arubaos": "hp_procurve", "aoscx": "aruba_aoscx"}

# logischer Name -> Befehl je Plattform
CMDS = {
    "version":      {"arubaos": "show version",                   "aoscx": "show version"},
    "system":       {"arubaos": "show system",                    "aoscx": "show system"},
    "resources":    {                                             "aoscx": "show system resource-utilization"},
    "if_brief":     {"arubaos": "show interfaces brief",          "aoscx": "show interface brief"},
    "if_counters":  {"arubaos": "show interfaces",                "aoscx": "show interface"},
    "stp":          {"arubaos": "show spanning-tree",             "aoscx": "show spanning-tree detail"},
    "loop_protect": {"arubaos": "show loop-protect",              "aoscx": "show loop-protect"},
    "lldp":         {"arubaos": "show lldp info remote-device",   "aoscx": "show lldp neighbor-info"},
    "log":          {"arubaos": "show logging -r",                "aoscx": "show logging -r"},
    "poe":          {"arubaos": "show power-over-ethernet brief", "aoscx": "show power-over-ethernet"},
    "mac":          {"arubaos": "show mac-address",               "aoscx": "show mac-address-table"},
    # Dokumentation
    "modules":      {"arubaos": "show modules"},
    "vlans":        {"arubaos": "show vlans",                     "aoscx": "show vlan"},
    "trunks":       {"arubaos": "show trunks",                    "aoscx": "show lacp aggregates"},
    "lacp":         {"arubaos": "show lacp"},
    "ip":           {"arubaos": "show ip",                        "aoscx": "show ip interface brief"},
}

INVALID_RE = re.compile(r"(?i)invalid input|unknown command|% ?invalid|not supported|incomplete command")
FW_RE = re.compile(r"\b[A-Z]{2}\.\d{2}\.\d{2}\.\d{4}\b")
MAC_RE = r"(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|[0-9a-f]{6}-[0-9a-f]{6}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}"

LOG_CATS = {
    "Loop/Schleifenschutz": r"loop",
    "MAC-Wanderung":        r"mac[^\n]*(mov|flap)|(mov|flap)[^\n]*mac|address[^\n]*moved",
    "Broadcast-Sturm":      r"storm|broadcast|bcast",
    "Spanning Tree":        r"spanning|\b[rm]?stp\b|topology|\btcn\b|root bridge|new root",
    "Port up/down":         r"off-line|on-line|link status|\b(port|link|interface)\b[^\n]*\b(down|up)\b",
    "Fehler/Kollisionen":   r"excessive|crc|collision|\berrors?\b|\bdrops?\b",
    "PoE/Strom":            r"\bpoe\b|power|\bpd\b",
    "Neustart/Absturz":     r"reboot|restart|cold ?start|warm ?start|crash|exception|watchdog",
}


def safe(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_")


def num(s):
    return int(s.replace(",", ""))


def norm_mac(m):
    return re.sub(r"[^0-9a-f]", "", m.lower())


# --------------------------------------------------------------------------- Abfrage
# Wartezeit nach einem fehlgeschlagenen Login, damit die Switch-Loginsperre
# (z. B. ArubaOS-Switch trennt nach wenigen Fehlversuchen) nicht anschlaegt.
LOGIN_RETRY_WAIT = 4


def enable_legacy_ssh():
    """Aeltere Switches bieten nur alte SSH-Algorithmen an. Hier bieten wir dem
    Switch ZUSAETZLICH alte Verfahren an - aber nur solche, die das installierte
    paramiko auch implementiert (sonst Absturz). Rein clientseitig, am Switch
    wird nichts geaendert.
    Hinweis: Modernes paramiko (>=3) hat die SHA-1-Schluesselaustausch-Verfahren
    und ssh-rsa/ssh-dss ganz entfernt. Geraete, die NUR solche koennen, sind
    damit nicht erreichbar - dann hilft nur ein Firmware-Update am Switch."""
    try:
        import logging
        import paramiko
        logging.getLogger("paramiko").setLevel(logging.CRITICAL)  # keine Tracebacks aus paramiko-Threads

        def extend(attr, extra, supported):
            cur = list(getattr(paramiko.Transport, attr))
            for a in extra:
                if a in supported and a not in cur:
                    cur.append(a)
            setattr(paramiko.Transport, attr, tuple(cur))

        extend("_preferred_kex", ["diffie-hellman-group14-sha1",
                                  "diffie-hellman-group-exchange-sha1",
                                  "diffie-hellman-group1-sha1"], set(paramiko.Transport._kex_info))
        extend("_preferred_keys", ["ssh-rsa", "ssh-dss"], set(paramiko.Transport._key_info))
        extend("_preferred_ciphers", ["aes128-cbc", "aes256-cbc", "3des-cbc"], set(paramiko.Transport._cipher_info))
        extend("_preferred_macs", ["hmac-sha1", "hmac-sha1-96"], set(paramiko.Transport._mac_info))
    except Exception as e:
        print(f"Hinweis: Legacy-SSH-Algorithmen konnten nicht aktiviert werden: {e}")


def is_auth_error(e):
    return "authentication" in f"{e}".lower() or "NetmikoAuthenticationException" in type(e).__name__


def connect_any(sw, creds):
    """Zugaenge der Reihe nach probieren. Gibt (conn, cred, versuche) zurueck.
    Bricht bei Nicht-Auth-Fehlern (Timeout, nicht erreichbar) sofort ab –
    dann liegt es nicht am Login, weiteres Probieren waere sinnlos."""
    import time
    last = None
    auth_fail = False
    for i, c in enumerate(creds):
        try:
            conn = ConnectHandler(device_type=NETMIKO_TYPE[sw["typ"]], host=sw["ip"],
                                  username=c["user"], password=c["pw"],
                                  conn_timeout=20, timeout=90)
            return conn, c, i + 1, None, auth_fail
        except Exception as e:
            last = f"{type(e).__name__}: {e}".splitlines()[0][:200]
            if not is_auth_error(e):
                return None, None, i + 1, last, auth_fail   # kein Login-Problem
            auth_fail = True
            if i + 1 < len(creds):
                time.sleep(LOGIN_RETRY_WAIT)
    return None, None, len(creds), last, auth_fail


def collect(sw, creds, rawdir):
    res = {**sw, "ok": False, "error": None, "outputs": {}, "unsupported": [], "cred": None}
    d = rawdir / safe(sw["name"])
    d.mkdir(parents=True, exist_ok=True)
    conn, cred, tries, err, auth_fail = connect_any(sw, creds)
    if conn is None:
        res["error"] = f"kein Zugang passte ({tries} probiert)" if auth_fail else err
        return res
    res["cred"] = cred["name"]
    try:
        for key, per_type in CMDS.items():
            cmd = per_type.get(sw["typ"])
            if not cmd:
                continue
            try:
                out = conn.send_command(cmd, read_timeout=180)
            except Exception as e:
                out = f"### FEHLER bei '{cmd}': {type(e).__name__}: {e}"
            if INVALID_RE.search(out[:400]) or out.startswith("### FEHLER"):
                res["unsupported"].append(cmd)
            res["outputs"][key] = out
            (d / f"{safe(cmd)}.txt").write_text(f"# {sw['name']} {sw['ip']} :: {cmd}\n{out}", encoding="utf-8")
        res["ok"] = True
    finally:
        try:
            conn.disconnect()
        except Exception:
            pass
    return res


# --------------------------------------------------------------------------- Auswertung
def parse_ports(typ, txt):
    ports = {}
    if typ == "arubaos":
        row = re.compile(r"(?m)^\s*([A-Za-z]*\d+(?:/\d+)*)\s*\|\s*([\d,]+)\s+([\d,]+)\s+([\d,]+)\s+([\d,]+)")
        for p, _b, _f, err, drp in row.findall(txt):
            ports[p] = {"errors": num(err), "drops": num(drp)}
    else:
        parts = re.split(r"(?m)^\s*Interface\s+(\S+)\s+is\b", txt)
        for i in range(1, len(parts) - 1, 2):
            name, body = parts[i], parts[i + 1]
            err = drp = 0
            for line in body.splitlines():
                ints = re.findall(r"\b\d+\b", line.replace(",", ""))
                if not ints:
                    continue
                l = line.strip().lower()
                if re.match(r"(errors|crc|collision|runts|giants)", l):
                    err = max(err, int(ints[-1]))
                elif re.match(r"(dropped|drops)", l):
                    drp = max(drp, int(ints[-1]))
            ports[name] = {"errors": err, "drops": drp}
    return ports


def parse_macs(typ, txt):
    macs = {}
    if typ == "arubaos":
        for mac, port, vlan in re.findall(r"(?im)^\s*([0-9a-f]{6}-[0-9a-f]{6})\s+(\S+)\s+(\d+)", txt):
            macs[f"{vlan}|{norm_mac(mac)}"] = port
    else:
        for mac, vlan, port in re.findall(r"(?im)^\s*((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\s+(\d+)\s+\S+\s+(\S+)", txt):
            macs[f"{vlan}|{norm_mac(mac)}"] = port
    return macs


def fixed_width_table(txt, header_test):
    """Spaltenbasierte Tabelle anhand der Kopfzeilen-Positionen zerlegen."""
    lines = txt.splitlines()
    for i, line in enumerate(lines):
        if header_test(line.lower()):
            cols = [(m.start(), m.group(0).lower()) for m in re.finditer(r"[^\s|]+", line)]
            rows = []
            for row in lines[i + 1:]:
                if not row.strip() or re.match(r"^[\s\-+=|]+$", row):
                    continue
                vals = {}
                for j, (start, name) in enumerate(cols):
                    end = cols[j + 1][0] if j + 1 < len(cols) else None
                    vals[name] = row[start:end].strip(" |") if len(row) > start else ""
                rows.append(vals)
            return rows
    return []


def pick(row, *keys):
    for name, val in row.items():
        if any(k in name for k in keys):
            return val
    return ""


def parse_lldp(txt):
    rows = fixed_width_table(txt, lambda l: "local" in l and "port" in l and "sys" in l)
    out = []
    for r in rows:
        lp = pick(r, "local")
        if not lp or not re.search(r"\d", lp):
            continue
        out.append({"local_port": lp,
                    "remote_port": pick(r, "portid", "port-id"),
                    "remote_desc": pick(r, "descr", "desc"),
                    "remote_name": pick(r, "sysname", "sys-name"),
                    "remote_chassis": pick(r, "chassis")})
    return out


def parse_speeds(typ, txt):
    sp = {}
    for line in txt.splitlines():
        tok = line.split()
        if not tok:
            continue
        port = tok[0]
        if typ == "arubaos":
            m = re.search(r"\b(\d+[GM]?(?:FDx|HDx))\b", line)
            if re.match(r"^[A-Z]?\d+$", port) and (m or re.search(r"\bDown\b", line)):
                sp[port] = "down" if re.search(r"\bDown\b", line) or not m else m.group(1)
        else:
            if re.match(r"^\d+/\d+/\d+$", port):
                m = re.search(r"\bup\b.*?\b(\d{2,6})\b", line)
                sp[port] = f"{m.group(1)} Mb/s" if m else ("down" if re.search(r"\bdown\b", line) else "?")
    return sp


def parse_inventory(typ, o):
    src = o.get("system", "") + "\n" + o.get("version", "") + "\n" + o.get("modules", "")
    g = lambda rx: (re.search(rx, src) or [None, None])[1]
    return {
        "hostname": g(r"(?im)^\s*(?:system name|hostname)\s*:\s*(\S+)"),
        "model": g(r"(?im)^\s*product name\s*:\s*(.+?)\s*$") or g(r"(?im)chassis\s*:\s*(.+?)(?:\s{2,}|\s+serial|$)"),
        "serial": g(r"(?im)serial\s*(?:number|nbr|no\.?)?\s*:\s*(\S+)"),
        "location": g(r"(?im)^\s*system location\s*:\s*(.*?)\s*$"),
    }


def parse_stp_ports(txt):
    """Per-Port-Zaehler aus 'show spanning-tree [detail]': die letzten vier
    Ganzzahlen einer Portzeile sind BPDU-Tx, BPDU-Rx, TCN-Tx, TCN-Rx
    (v. a. AOS-CX). Robust: Portkennung vorn, 4 Zahlen am Zeilenende."""
    ports = {}
    for line in txt.splitlines():
        m = re.match(r"^\s*(\d+/\d+/\d+|[A-Za-z]?\d+)\s+\S+\s+\S+.*?(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$", line)
        if not m:
            continue
        ports[m.group(1)] = {"bpdu_tx": int(m.group(2)), "bpdu_rx": int(m.group(3)),
                             "tcn_tx": int(m.group(4)), "tcn_rx": int(m.group(5))}
    return ports


def stp_root(txt):
    lines = txt.splitlines()
    for i, line in enumerate(lines):
        if re.search(r"(?i)root", line):
            m = re.search(MAC_RE, "\n".join(lines[i:i + 3]), re.I)
            if m:
                return norm_mac(m.group(0))
    return None


def analyze(res):
    o, typ = res["outputs"], res["typ"]
    a = {}
    m = FW_RE.search(o.get("version", "") + "\n" + o.get("system", ""))
    a["firmware"] = m.group(0) if m else None
    m = re.search(r"(?im)^\s*up\s*time\s*:\s*(.+)$", o.get("system", "") + "\n" + o.get("version", ""))
    a["uptime"] = m.group(1).strip() if m else None
    m = re.search(r"(?i)cpu\s*(?:util(?:ization)?|usage)[^\d\n]*(\d+)", o.get("system", "") + "\n" + o.get("resources", ""))
    a["cpu"] = int(m.group(1)) if m else None

    stp = o.get("stp", "")
    a["stp_disabled"] = bool(re.search(
        r"(?i)spanning tree enabled\s*:\s*no|spanning[- ]tree\s+(?:status\s*:?\s*)?(?:is\s+)?(?:disabled|not enabled)", stp))
    tcs = [int(x) for x in re.findall(r"(?i)topology change(?:s)?\s*(?:count)?\s*:?\s*(\d+)", stp)]
    a["stp_tc"] = sum(tcs) if tcs else None
    a["stp_root"] = stp_root(stp)
    a["stp_ports"] = parse_stp_ports(stp)

    a["ports"] = parse_ports(typ, o.get("if_counters", ""))
    a["half_duplex"] = [l.strip() for l in o.get("if_brief", "").splitlines()
                        if re.search(r"(?i)\b\d+HDx\b|\bhalf\b", l)]

    log = o.get("log", "")
    cats = {}
    for cat, rx in LOG_CATS.items():
        hits = [l.strip() for l in log.splitlines() if re.search(rx, l, re.I)]
        if hits:
            cats[cat] = {"count": len(hits), "examples": hits[:5]}
    a["log"] = cats

    flaps = Counter()
    for p in re.findall(r"(?i)port\s+(\S+?)\s+is\s+now\s+(?:off|on)-line", log):
        flaps[p] += 1
    for p in re.findall(r"(?i)interface\s+(\S+?)\s+is\s+(?:down|up)\b", log):
        flaps[p] += 1
    a["port_flaps"] = {p: n for p, n in flaps.most_common() if n >= 4}

    a["poe_issues"] = [l.strip() for l in o.get("poe", "").splitlines()
                       if re.search(r"(?i)fault|denied|overload|over ?current|insufficient|\berror\b", l)]
    a["macs"] = parse_macs(typ, o.get("mac", ""))
    a["inventory"] = parse_inventory(typ, o)
    a["lldp"] = parse_lldp(o.get("lldp", ""))
    a["speeds"] = parse_speeds(typ, o.get("if_brief", ""))
    return a


# --------------------------------------------------------------------------- Topologie
def build_topology(results):
    ok = [r for r in results if r["ok"]]
    known = {}
    for r in ok:
        known[r["name"].lower()] = r["name"]
        hn = r["a"]["inventory"].get("hostname")
        if hn:
            known[hn.lower()] = r["name"]
    links, seen, endpoints = [], set(), []
    for r in ok:
        for n in r["a"]["lldp"]:
            rn = (n["remote_name"] or "").strip()
            peer = known.get(rn.lower())
            spd = r["a"]["speeds"].get(n["local_port"], "")
            row = {"switch": r["name"], "port": n["local_port"], "speed": spd,
                   "neighbor": peer or rn or n["remote_chassis"], "neighbor_port": n["remote_port"],
                   "neighbor_desc": n["remote_desc"], "is_switch": bool(peer)}
            if peer:
                key = tuple(sorted([(r["name"], n["local_port"]), (peer, n["remote_port"])]))
                if key in seen:
                    continue
                seen.add(key)
                links.append(row)
            else:
                endpoints.append(row)
    return links, endpoints


def write_topology(rundir, results, links, endpoints):
    with open(rundir / "topologie.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["Switch", "Port", "Speed", "Nachbar", "Nachbar-Port", "Nachbar-Beschreibung", "Nachbar ist bekannter Switch"])
        for l in links + endpoints:
            w.writerow([l["switch"], l["port"], l["speed"], l["neighbor"], l["neighbor_port"],
                        l["neighbor_desc"], "ja" if l["is_switch"] else "nein"])
    with open(rundir / "inventar.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["Name", "IP", "Typ", "Hostname", "Modell", "Seriennummer", "Standort", "Firmware", "Uptime"])
        for r in sorted(results, key=lambda x: x["name"]):
            if r["ok"]:
                i, a = r["a"]["inventory"], r["a"]
                w.writerow([r["name"], r["ip"], r["typ"], i["hostname"], i["model"], i["serial"],
                            i["location"], a["firmware"], a["uptime"]])
            else:
                w.writerow([r["name"], r["ip"], r["typ"], "nicht erreichbar"])


def topology_md(links, endpoints):
    out = ["## Verbindungen zwischen Switches (LLDP)", ""]
    if not links:
        out.append("Keine Switch-zu-Switch-Verbindungen erkannt (LLDP aus oder Namen passen nicht).")
    else:
        out.append(md_table(["Switch", "Port", "Speed", "↔ Switch", "Port"],
                            [[l["switch"], l["port"], l["speed"], l["neighbor"], l["neighbor_port"]] for l in links]))
        out += ["", "```mermaid", "graph TD"]
        nid = lambda s: "n" + safe(s).replace("-", "_").replace(".", "_")
        for l in links:
            out.append(f'  {nid(l["switch"])}["{l["switch"]}"] ---|"{l["port"]} ↔ {l["neighbor_port"]} {l["speed"]}"| '
                       f'{nid(l["neighbor"])}["{l["neighbor"]}"]')
        out.append("```")
    out += ["", f"Weitere LLDP-Nachbarn (APs, Telefone, fremde Switches, Server): {len(endpoints)} – siehe `topologie.csv`.", ""]
    return out


# --------------------------------------------------------------------------- Bericht
def md_table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    out += ["| " + " | ".join("" if c is None else str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def build_report(ts, results, prev, prev_ts):
    find = []  # Auffaelligkeiten
    minutes = None
    if prev_ts:
        minutes = round((ts - prev_ts).total_seconds() / 60)

    down = [r for r in results if not r["ok"]]
    for r in down:
        find.append(f"**Nicht erreichbar:** {r['name']} ({r['ip']}) – {r['error']}")

    ok = [r for r in results if r["ok"]]
    roots = {r["a"]["stp_root"] for r in ok if r["a"]["stp_root"]}
    if len(roots) > 1:
        find.append(f"**Mehrere STP-Root-Bridges gemeldet** ({len(roots)}): {', '.join(sorted(roots))} – "
                    "getrennte STP-Domänen oder unterschiedliche STP-Modi/Instanzen prüfen.")

    rows_sys, rows_stp, port_rows, sections, stp_cnt_rows = [], [], [], [], []
    for r in sorted(results, key=lambda x: x["name"]):
        if not r["ok"]:
            rows_sys.append([r["name"], r["ip"], r["typ"], "FEHLER", "", "", "", ""])
            continue
        a, p = r["a"], prev.get(r["name"], {})
        rows_sys.append([r["name"], r["ip"], r["typ"], "ok", r.get("cred") or "", a["firmware"], a["uptime"], a["cpu"]])
        if a["cpu"] is not None and a["cpu"] >= 50:
            find.append(f"**Hohe CPU-Last:** {r['name']} {a['cpu']} % (bei Schleife/Broadcast-Sturm typisch)")

        tc_delta = None
        if a["stp_tc"] is not None and p.get("stp_tc") is not None:
            tc_delta = a["stp_tc"] - p["stp_tc"]
            if tc_delta > 0:
                find.append(f"**STP-Topologieänderungen:** {r['name']} +{tc_delta} in {minutes} min")
        if a["stp_disabled"]:
            find.append(f"**Spanning Tree aus:** {r['name']}")
        rows_stp.append([r["name"], "AUS" if a["stp_disabled"] else "an/unklar", a["stp_tc"],
                         tc_delta if tc_delta is not None else "–", a["stp_root"]])

        # Per-Port STP-Zaehler: TCN-Rx/BPDU-Rx absolut und als Differenz zum Vorlauf.
        # Steigendes TCN-Rx = Spanning Tree rechnet JETZT neu (aktives Flapping).
        pstp = p.get("stp_ports", {})
        for port, c in sorted(a.get("stp_ports", {}).items(),
                              key=lambda kv: kv[1]["tcn_rx"], reverse=True):
            pr = pstp.get(port)
            dtcn = c["tcn_rx"] - pr["tcn_rx"] if pr else None
            dbpdu = c["bpdu_rx"] - pr["bpdu_rx"] if pr else None
            if c["tcn_rx"] or (dtcn or 0) > 0:
                stp_cnt_rows.append([r["name"], port, c["tcn_rx"],
                                     f"+{dtcn}" if dtcn is not None else "–",
                                     c["bpdu_rx"],
                                     f"+{dbpdu}" if dbpdu is not None else "–"])
            if dtcn and dtcn > 0:
                find.append(f"**STP rechnet aktiv neu:** {r['name']} Port {port} +{dtcn} TCN-Rx in {minutes} min "
                            f"(empfangene Topologieänderungen – Flapping läuft gerade)")

        pp = p.get("ports", {})
        for port, c in a["ports"].items():
            de = c["errors"] - pp[port]["errors"] if port in pp else None
            dd = c["drops"] - pp[port]["drops"] if port in pp else None
            if c["errors"] or c["drops"]:
                port_rows.append((r["name"], port, c["errors"], de, c["drops"], dd))
            if de and de > 0:
                find.append(f"**Fehler steigen:** {r['name']} Port {port} +{de} Fehler in {minutes} min")

        for l in a["half_duplex"]:
            find.append(f"**Halbduplex:** {r['name']}: `{l}`")
        for port, n in a["port_flaps"].items():
            find.append(f"**Port-Flapping:** {r['name']} Port {port} – {n} up/down-Meldungen im Log")
        for cat in ("Loop/Schleifenschutz", "MAC-Wanderung", "Broadcast-Sturm"):
            if cat in a["log"]:
                find.append(f"**Log {cat}:** {r['name']} – {a['log'][cat]['count']} Einträge")
        for l in a["poe_issues"]:
            find.append(f"**PoE:** {r['name']}: `{l}`")

        moves = []
        pm = p.get("macs", {})
        for k, port in a["macs"].items():
            if k in pm and pm[k] != port:
                vlan, mac = k.split("|")
                moves.append(f"VLAN {vlan} {mac}: {pm[k]} → {port}")
        if moves:
            find.append(f"**MAC-Adressen haben Port gewechselt:** {r['name']} – {len(moves)} (Details unten)")

        sec = [f"### {r['name']} ({r['ip']}, {r['typ']})"]
        if r["unsupported"]:
            sec.append("Nicht unterstützt/fehlgeschlagen: " + ", ".join(f"`{c}`" for c in r["unsupported"]))
        for cat, v in a["log"].items():
            sec.append(f"- **{cat}:** {v['count']} Einträge, neueste:")
            sec += [f"    - `{e[:180]}`" for e in v["examples"]]
        if moves:
            sec.append("- **MAC-Wechsel seit letztem Lauf:**")
            sec += [f"    - {m}" for m in moves[:30]]
        sections.append("\n".join(sec))

    fws = {}
    for r in ok:
        fws.setdefault(r["typ"], set()).add(r["a"]["firmware"])
    for typ, s in fws.items():
        s.discard(None)
        if len(s) > 1:
            find.append(f"**Gemischte Firmware ({typ}):** {', '.join(sorted(s))}")

    port_rows.sort(key=lambda x: ((x[3] or 0), x[2]), reverse=True)
    out = [f"# Switch-Audit {ts:%Y-%m-%d %H:%M}", ""]
    out.append(f"Vergleichslauf: {prev_ts:%Y-%m-%d %H:%M} ({minutes} min vorher)" if prev_ts
               else "Kein Vergleichslauf – für steigende Zähler das Skript in 15–30 min erneut starten.")
    out += ["", "Auswertung ist heuristisch; Rohdaten im Ordner `raw/`.", "", "## Auffälligkeiten", ""]
    out += [f"- {f}" for f in find] or ["- keine"]
    out += ["", "## Systeme", "", md_table(["Name", "IP", "Typ", "Status", "Zugang", "Firmware", "Uptime", "CPU %"], rows_sys)]
    out += ["", "## Spanning Tree", "", md_table(["Name", "STP", "Topologieänderungen", "Δ", "Root"], rows_stp)]
    if stp_cnt_rows:
        stp_cnt_rows.sort(key=lambda x: (0 if str(x[3]).startswith("+") and x[3] != "+0" else 1, -x[2]))
        out += ["", "## STP-Zähler je Port (empfangene TCN / BPDU)", "",
                "TCN-Rx = empfangene Topologieänderungen. Eine steigende Differenz (Δ) heißt: "
                "Spanning Tree rechnet im Messzeitraum neu – ein Hinweis auf aktives Link-Flapping an/hinter diesem Port.", "",
                md_table(["Switch", "Port", "TCN-Rx", "Δ", "BPDU-Rx", "Δ"], stp_cnt_rows[:40])]
    out += ["", "## Ports mit Fehlern/Drops (Top 40)", "",
            md_table(["Switch", "Port", "Fehler", "Δ", "Drops", "Δ"],
                     [[a, b, c, "–" if d is None else d, e, "–" if f is None else f] for a, b, c, d, e, f in port_rows[:40]])]
    out += [""] + topology_md(*build_topology(results))
    out += ["", "## Details je Switch", ""] + sections
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- main
def prompt_password(prompt="                  Passwort: "):
    """Passwort-Eingabe mit * pro Zeichen (zur Tippkontrolle). Faellt auf die
    verdeckte Standardeingabe zurueck, wenn kein echtes Terminal da ist."""
    try:
        import msvcrt  # nur Windows
    except ImportError:
        msvcrt = None
    if msvcrt and sys.stdin.isatty():
        sys.stdout.write(prompt)
        sys.stdout.flush()
        buf = []
        while True:
            ch = msvcrt.getwch()
            if ch in ("\r", "\n"):
                sys.stdout.write("\n")
                break
            if ch == "\003":                      # Strg+C
                raise KeyboardInterrupt
            if ch in ("\x00", "\xe0"):            # Sondertaste (Pfeil/F-Taste) -> zweites Zeichen verwerfen
                msvcrt.getwch()
                continue
            if ch == "\b":                         # Backspace
                if buf:
                    buf.pop()
                    sys.stdout.write("\b \b")
                    sys.stdout.flush()
                continue
            buf.append(ch)
            sys.stdout.write("*")
            sys.stdout.flush()
        return "".join(buf)
    return getpass.getpass(prompt)


def read_credentials():
    """Einen oder mehrere Zugaenge abfragen. Mehrere werden pro Switch der Reihe
    nach probiert, bis einer passt (fuer Geraete mit unbekanntem Zugang).
    Nur eigene, bekannte Zugaenge verwenden – keine fremden oder geratenen.
    Werden nicht gespeichert, nur fuer diesen Lauf im Speicher gehalten."""
    creds = []
    print("Zugänge eingeben (bei leerem Benutzer Eingabe beenden).")
    while True:
        u = input(f"  Zugang {len(creds)+1} – Benutzer: ").strip()
        if not u:
            break
        p = prompt_password("                  Passwort: ")
        creds.append({"name": u, "user": u, "pw": p})
        more = input("  Weiteren Zugang hinzufügen? [j/N]: ").strip().lower()
        if more not in ("j", "y", "ja", "yes"):
            break
    if not creds:
        sys.exit("Kein Zugang eingegeben.")
    if len(creds) > 1:
        print(f"{len(creds)} Zugänge – werden pro Switch nacheinander probiert "
              f"(Pause {LOGIN_RETRY_WAIT}s nach Fehlversuch wegen Loginsperre).")
    return creds


def load_switches(path):
    rows = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        lines = [l for l in f if l.strip() and not l.lstrip().startswith("#")]
    if not lines:
        sys.exit(f"{path}: keine Switch-Zeilen gefunden.")
    # Kopfzeile optional: fehlt sie (erste Zeile ist schon eine Datenzeile), feste Spalten setzen.
    head = lines[0].lower()
    if "typ" in head and "ip" in head:
        reader = csv.DictReader(lines)
    else:
        reader = csv.DictReader(lines, fieldnames=["name", "ip", "typ"])
    # Inline-Kommentare (Wert # Notiz) und Leerzeichen je Feld abschneiden.
    clean = lambda v: (v or "").split("#")[0].strip()
    for r in reader:
        if not clean(r.get("typ")) or not clean(r.get("ip")):
            sys.exit(f"Zeile ohne ip/typ: {r} – Format ist: name,ip,typ[,modell]")
        typ = clean(r["typ"]).lower()
        if typ not in NETMIKO_TYPE:
            sys.exit(f"Unbekannter typ '{typ}' bei {clean(r['ip'])} – erlaubt: arubaos, aoscx")
        rows.append({"name": clean(r.get("name")) or clean(r["ip"]), "ip": clean(r["ip"]), "typ": typ})
    return rows


def main():
    ap = argparse.ArgumentParser(description="Read-only Switch-Audit (ArubaOS-Switch / AOS-CX)")
    ap.add_argument("--csv", default="switches.csv")
    ap.add_argument("--out", default="runs")
    ap.add_argument("--only", nargs="*", help="nur diese Namen/IPs")
    ap.add_argument("--workers", type=int, default=6)
    args = ap.parse_args()

    sws = load_switches(args.csv)
    if args.only:
        sws = [s for s in sws if s["name"] in args.only or s["ip"] in args.only]
    if not sws:
        sys.exit("Keine Switches ausgewählt.")

    enable_legacy_ssh()
    creds = read_credentials()

    ts = dt.datetime.now().replace(second=0, microsecond=0)
    outroot = Path(args.out)
    rundir = outroot / ts.strftime("%Y-%m-%d_%H%M")
    rawdir = rundir / "raw"
    rawdir.mkdir(parents=True, exist_ok=True)

    prev, prev_ts = {}, None
    older = sorted(p for p in outroot.glob("*/data.json") if p.parent != rundir)
    if older:
        data = json.loads(older[-1].read_text(encoding="utf-8"))
        prev, prev_ts = data["switches"], dt.datetime.fromisoformat(data["timestamp"])

    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(collect, s, creds, rawdir): s for s in sws}
        for f in as_completed(futs):
            r = f.result()
            print(f"  {'OK    ' if r['ok'] else 'FEHLER'} {r['name']:<20} {r['ip']:<16} {r['error'] or ''}")
            if r["ok"]:
                r["a"] = analyze(r)
            results.append(r)

    data = {"timestamp": ts.isoformat(),
            "switches": {r["name"]: r["a"] for r in results if r["ok"]}}
    (rundir / "data.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
    (rundir / "bericht.md").write_text(build_report(ts, results, prev, prev_ts), encoding="utf-8")
    write_topology(rundir, results, *build_topology(results))
    print(f"\nBericht: {rundir / 'bericht.md'}\nTopologie: {rundir / 'topologie.csv'}"
          f"\nInventar: {rundir / 'inventar.csv'}\nRohdaten: {rawdir}")


if __name__ == "__main__":
    main()
