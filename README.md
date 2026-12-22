# docker-audit

[![tests](https://github.com/mwabner/docker-audit/actions/workflows/tests.yml/badge.svg)](https://github.com/mwabner/docker-audit/actions/workflows/tests.yml)

Find Docker permission problems **before** they take a service down – and keep a history of what runs on your host.

One Python file, standard library only. Needs the `docker` CLI.

## Why

On a small self-hosted server, containers run as many different users: `1000`, `999`, `70` (Postgres on Alpine), `10000`, root.
One careless `chown -R` or an update script with the wrong `umask`, and a database can no longer read its own files.
It keeps running for a while – until the next checkpoint, then it crashes with `PANIC: could not open file "global/pg_control": Permission denied`.

This happened on my home server: one recursive `chown` broke two Postgres databases and a third service, and nobody noticed for a day.
`docker-audit permissions` would have reported it at once. It now runs every night.

## What it checks

For every container and every **writable** bind mount or named volume:

- the user the container is configured to run as (`Config.User`, names like `node` resolved inside the container),
- the user its processes **really** run as (`docker top`) – many images start as root and drop to a service user,
- owner, group, mode and ACL of the mounted folder.

| Result | Meaning |
|---|---|
| `OK` | owner, group or "others" may write |
| `CONFLICT` | the container cannot write there – typical cause of 500/502 errors, `EACCES`, crashing databases |
| `ACL` | access depends on an ACL, check with `getfacl` |
| `ROOT` | the container runs as root: it can write, but leaves root-owned files behind |
| `NOT READABLE` | run the tool as root to check folders of other users |

Exit code `1` on any conflict, so cron, systemd or a job runner (Cronicle, Jenkins …) can raise an alarm.

## Usage

```bash
sudo python3 docker_audit.py permissions        # table, exit 1 on conflict
python3 docker_audit.py inventory               # JSON snapshot of containers and networks
python3 docker_audit.py inventory /var/lib/docker-audit   # inventory.json + appends to inventory.db (SQLite)
```

Nightly, e.g. in root's crontab:

```cron
15 3 * * * python3 /opt/docker-audit/docker_audit.py permissions >> /var/log/docker-audit.log 2>&1
```

The SQLite file keeps one snapshot per run – handy for questions like "when did this container appear?" or a small Power BI / Grafana report.

## Limits

- Checks the top folder of each mount, not every file below it.
- Files baked into the image are not checked.
- A container that is stopped cannot be asked which user its processes run as.

## Tests

```bash
pip install pytest
python3 -m pytest -q
```

## Background

Built AI-assisted with Claude Code, from a real incident on my own server; design, review and testing by me.
Part of a private tool I use to document and check my home server.

## License

MIT
