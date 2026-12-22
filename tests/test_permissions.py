import json
import os
import types

import docker_audit


def st(uid, gid, mode):
    return types.SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=0o40000 | mode)


def test_classify():
    assert docker_audit.classify(0, 0, st(1000, 1000, 0o700), False) == "ROOT"
    assert docker_audit.classify(1000, 1000, st(1000, 1000, 0o700), False) == "OK"
    assert docker_audit.classify(1000, 1000, st(999, 1000, 0o770), False) == "OK"      # group may write
    assert docker_audit.classify(1000, 1000, st(999, 999, 0o755), False) == "CONFLICT"  # typical case: image user 1000, files owned by 999
    assert docker_audit.classify(10000, 10000, st(999, 1000, 0o755), True) == "ACL"
    assert docker_audit.classify(1000, 1000, st(999, 999, 0o777), False) == "OK"


def test_numeric_user():
    assert docker_audit.numeric_user("") == (0, 0)
    assert docker_audit.numeric_user("1000") == (1000, 1000)
    assert docker_audit.numeric_user("1000:100") == (1000, 100)
    assert docker_audit.numeric_user("root") == (0, 0)
    assert docker_audit.numeric_user("node") is None  # cannot be resolved without a container


def test_named_user_is_resolved_in_container(monkeypatch):
    answers = {"-u": "1000", "-g": "1000"}
    monkeypatch.setattr(docker_audit, "run", lambda *a: (0, answers[a[-2]], ""))
    assert docker_audit.numeric_user("node", "n8n") == (1000, 1000)


def test_permissions_finds_conflict(monkeypatch, tmp_path):
    mine, foreign = tmp_path / "mine", tmp_path / "foreign"
    mine.mkdir(); foreign.mkdir(); foreign.chmod(0o555)
    uid = os.getuid() if os.getuid() else 4242  # running as root: use a foreign id
    c = {"Config": {"User": f"{uid}:{uid}"}, "Mounts": [
        {"Type": "bind", "RW": True, "Source": str(mine)},
        {"Type": "bind", "RW": True, "Source": str(foreign)},
        {"Type": "bind", "RW": False, "Source": "/etc"},
        {"Type": "volume", "RW": True, "Name": "data", "Source": str(foreign)},
        {"Type": "tmpfs", "RW": True, "Source": ""},
    ]}
    if uid == 4242:
        os.chown(mine, uid, uid)

    def fake_run(*args):
        if args[:2] == ("docker", "ps"):
            return 0, "app", ""
        return 0, json.dumps([c]), ""

    monkeypatch.setattr(docker_audit, "run", fake_run)
    rows = docker_audit.permissions()
    assert [r[4] for r in rows] == ["OK", "CONFLICT", "CONFLICT"]
    assert "(volume data)" in rows[2][2]
    assert docker_audit.print_permissions(rows) == 1


def test_container_without_mounts_is_listed(monkeypatch):
    monkeypatch.setattr(docker_audit, "run", lambda *a: (0, "proxy", "") if a[1] == "ps"
                        else (0, json.dumps([{"Config": {"User": ""}, "Mounts": []}]), ""))
    assert docker_audit.permissions()[0][4] == "no writable mounts"


def test_root_start_uses_real_process_user(monkeypatch, tmp_path):
    data = tmp_path / "pg"; data.mkdir(); data.chmod(0o700)
    c = {"Config": {"User": ""}, "Mounts": [{"Type": "volume", "RW": True, "Name": "db", "Source": str(data)}]}

    def fake_run(*args):
        if args[:2] == ("docker", "ps"):
            return 0, "db", ""
        if args[:2] == ("docker", "top"):
            assert args[-1] == "pid,uid,gid"
            return 0, "PID UID GID\n1093106 0 0\n1093161 70 70\n1093200 70 70", ""
        return 0, json.dumps([c]), ""

    monkeypatch.setattr(docker_audit, "run", fake_run)
    row = docker_audit.permissions()[0]
    assert "-> 70" in row[1]
    # folder belongs to the test user, not to 70: a database that can no longer read its own files
    assert row[4] == ("CONFLICT" if os.getuid() != 70 else "OK")
