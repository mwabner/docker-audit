import json
import sqlite3

import docker_audit

CONTAINER = {
    "Name": "/n8n",
    "Config": {"Image": "n8nio/n8n:1.80"},
    "State": {"Status": "running"},
    "NetworkSettings": {
        "Networks": {"ai-network": {}, "n8n_default": {}},
        "Ports": {
            "5678/tcp": [{"HostIp": "0.0.0.0", "HostPort": "5678"}],
            "9000/tcp": None,
        },
    },
}
NETWORK = {"Name": "ai-network", "Driver": "bridge", "IPAM": {"Config": None}}


def fake_run(*args):
    if args[:2] == ("docker", "ps"):
        return 0, "n8n", ""
    if args[:3] == ("docker", "network", "ls"):
        return 0, "ai-network", ""
    if args[:3] == ("docker", "container", "inspect"):
        return 0, json.dumps([CONTAINER]), ""
    if args[:3] == ("docker", "network", "inspect"):
        return 0, json.dumps([NETWORK]), ""
    raise AssertionError(args)


def test_inventory(monkeypatch):
    monkeypatch.setattr(docker_audit, "run", fake_run)
    inv = docker_audit.inventory()
    c = inv["containers"][0]
    assert c["name"] == "n8n" and c["status"] == "running"
    assert c["networks"] == ["ai-network", "n8n_default"]
    assert c["ports"] == ["0.0.0.0:5678->5678/tcp", "9000/tcp"]
    assert inv["networks"] == [{"name": "ai-network", "driver": "bridge", "subnets": []}]


def test_export_appends_snapshots(monkeypatch, tmp_path):
    monkeypatch.setattr(docker_audit, "run", fake_run)
    inv = docker_audit.inventory()
    docker_audit.export(inv, tmp_path)
    docker_audit.export(inv, tmp_path)
    assert json.loads((tmp_path / "inventory.json").read_text())["host"]
    db = sqlite3.connect(tmp_path / "inventory.db")
    assert db.execute("select count(*) from snapshots").fetchone() == (2,)
    assert db.execute("select name, ports from containers limit 1").fetchone() == (
        "n8n", "0.0.0.0:5678->5678/tcp, 9000/tcp")


def test_docker_missing(monkeypatch):
    def boom(*a, **k):
        raise FileNotFoundError("docker")
    monkeypatch.setattr(docker_audit.subprocess, "run", boom)
    assert docker_audit.run("docker", "ps")[0] == 127
