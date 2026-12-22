#!/usr/bin/env python3
"""docker-audit: inventory and permission check for a Docker host.

  docker_audit.py permissions          can each container write to its own folders and volumes?
  docker_audit.py inventory            print containers and networks as JSON
  docker_audit.py inventory DIR        write DIR/inventory.json (latest) and append to DIR/inventory.db (history)

Run `permissions` as root, otherwise folders of other users show up as NOT READABLE.
Exit code 1 if `permissions` finds a conflict, so cron or a job runner can flag it.
"""
import datetime
import json
import os
import pathlib
import socket
import sqlite3
import subprocess
import sys

VERSION = "1.0.0"


def run(*args):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        return 127, "", args[0] + " not found"
    except subprocess.TimeoutExpired:
        return 124, "", " ".join(args) + ": timeout"
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def inspect(kind, name):
    rc, out, _ = run("docker", kind, "inspect", name)
    return json.loads(out)[0] if rc == 0 and out else {}


def containers():
    rc, out, err = run("docker", "ps", "-a", "--format", "{{.Names}}")
    if rc:
        sys.exit("ERROR: cannot query Docker: " + err)
    return out.splitlines()


# ---------- inventory ----------

def fmt_ports(ports):
    result = []
    for port, binds in sorted((ports or {}).items()):
        if not binds:
            result.append(port)
        for b in binds or []:
            result.append(b.get("HostIp", "") + ":" + b.get("HostPort", "") + "->" + port)
    return result


def inventory():
    """Machine-readable snapshot of containers and Docker networks."""
    result = {
        "version": VERSION,
        "host": socket.gethostname(),
        "stamp": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "containers": [],
        "networks": [],
    }
    for name in containers():
        d = inspect("container", name)
        result["containers"].append({
            "name": name,
            "image": d.get("Config", {}).get("Image", ""),
            "status": d.get("State", {}).get("Status", ""),
            "networks": sorted((d.get("NetworkSettings", {}).get("Networks") or {}).keys()),
            "ports": fmt_ports(d.get("NetworkSettings", {}).get("Ports")),
        })
    rc, out, _ = run("docker", "network", "ls", "--format", "{{.Name}}")
    for name in out.splitlines() if rc == 0 else []:
        d = inspect("network", name)
        result["networks"].append({
            "name": name,
            "driver": d.get("Driver", ""),
            "subnets": [x.get("Subnet", "") for x in ((d.get("IPAM") or {}).get("Config") or [])],
        })
    return result


def export(inv, folder):
    """inventory.json = latest snapshot, inventory.db = history for SQL / BI tools."""
    folder = pathlib.Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    temp = folder / "inventory.json.tmp"
    temp.write_text(json.dumps(inv, indent=2, ensure_ascii=False) + "\n")
    temp.replace(folder / "inventory.json")
    db = sqlite3.connect(folder / "inventory.db")
    with db:
        db.executescript("""
            create table if not exists snapshots(id integer primary key, stamp text, host text, version text);
            create table if not exists containers(snapshot_id integer, name text, image text,
                status text, networks text, ports text);
            create table if not exists networks(snapshot_id integer, name text, driver text, subnets text);
        """)
        sid = db.execute("insert into snapshots(stamp, host, version) values (?, ?, ?)",
                         (inv["stamp"], inv["host"], inv["version"])).lastrowid
        db.executemany("insert into containers values (?, ?, ?, ?, ?, ?)", [
            (sid, c["name"], c["image"], c["status"], ", ".join(c["networks"]), ", ".join(c["ports"]))
            for c in inv["containers"]])
        db.executemany("insert into networks values (?, ?, ?, ?)", [
            (sid, n["name"], n["driver"], ", ".join(n["subnets"])) for n in inv["networks"]])
    db.close()
    print("Inventory:", folder / "inventory.json", "+", folder / "inventory.db")


# ---------- permissions ----------

def classify(uid, gid, st, acl):
    """Can a process running as uid:gid write to a folder with stat result st?"""
    if uid == 0:
        return "ROOT"  # may write anywhere, but creates root-owned files
    if st.st_uid == uid and st.st_mode & 0o200:
        return "OK"
    if st.st_gid == gid and st.st_mode & 0o020:
        return "OK"
    if st.st_mode & 0o002:
        return "OK"
    return "ACL" if acl else "CONFLICT"


def numeric_user(user, container=None):
    """'1000:1000' -> (1000, 1000); '' or 'root' -> (0, 0); names are resolved inside the running container."""
    if user in ("", "root"):
        return 0, 0
    u, _, g = user.partition(":")
    if u.isdigit() and (not g or g.isdigit()):
        return int(u), int(g) if g else int(u)
    if container:
        rc, uid, _ = run("docker", "exec", container, "id", "-u", u)
        rc2, gid, _ = run("docker", "exec", container, "id", "-g", u)
        if rc == rc2 == 0 and uid.isdigit() and gid.isdigit():
            return int(uid), int(g) if g.isdigit() else int(gid)
    return None


def runtime_ids(container):
    """IDs the processes really run as (e.g. Postgres starts as root and works as 70 or 999)."""
    rc, out, _ = run("docker", "top", container, "-eo", "pid,uid,gid")  # docker refuses without pid
    if rc:
        return []
    ids = set()
    for line in out.splitlines()[1:]:
        parts = line.split()[-2:]
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit() and parts[0] != "0":
            ids.add((int(parts[0]), int(parts[1])))
    return sorted(ids)


def permissions():
    """One row per container and writable bind mount / volume."""
    rows = []
    for name in containers():
        d = inspect("container", name)
        user = d.get("Config", {}).get("User", "")
        ids = numeric_user(user, name)
        if ids == (0, 0):
            real = runtime_ids(name)  # starts as root, usually drops to a service user: check that one
            if len(real) == 1:
                ids = real[0]
                user = f"{user or 'root'} -> {ids[0]}"
        mounts = [m for m in d.get("Mounts") or [] if m.get("Type") in ("bind", "volume") and m.get("RW")]
        if not mounts:
            rows.append((name, user or "root", "-", "-", "no writable mounts"))
        for m in mounts:
            path = m.get("Source", "")
            shown_path = path + (f" (volume {m.get('Name', '')[:20]})" if m.get("Type") == "volume" else "")
            try:
                st = os.stat(path)
            except OSError as e:
                rows.append((name, user or "root", shown_path, "-", "NOT READABLE: " + e.strerror))
                continue
            try:
                acl = bool(os.getxattr(path, "system.posix_acl_access"))
            except OSError:
                acl = False
            owner = f"{st.st_uid}:{st.st_gid} {oct(st.st_mode & 0o777)[2:]}" + ("+" if acl else "")
            status = "UNKNOWN (container stopped?)" if ids is None else classify(*ids, st, acl)
            shown = user or "root"
            if ids and str(ids[0]) not in shown.replace(">", ":").split(":"):
                shown += f" ({ids[0]}:{ids[1]})"
            rows.append((name, shown, shown_path, owner, status))
    return rows


def print_permissions(rows):
    print("| Container | runs as | Folder | Owner and mode | Result |")
    print("|---|---|---|---|---|")
    for r in rows:
        print("| " + " | ".join(r) + " |")
    bad = [r for r in rows if r[4] == "CONFLICT" or r[4].startswith("NOT READABLE")]
    print(f"\n{len(bad)} conflict(s). ROOT = container runs as root (creates root-owned files). "
          "ACL = access is granted by an ACL, check with getfacl.")
    return 1 if bad else 0


def main(argv):
    cmd = argv[0] if argv else ""
    if cmd == "permissions":
        return print_permissions(permissions())
    if cmd == "inventory":
        inv = inventory()
        if len(argv) > 1:
            export(inv, argv[1])
        else:
            print(json.dumps(inv, indent=2, ensure_ascii=False))
        return 0
    if cmd in ("version", "--version"):
        print(VERSION)
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
