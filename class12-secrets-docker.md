# Class 12 — Change the locks, take back the keys (secrets, permissions, Docker)

Lab: `class12/secrets-permissions-docker/`. Branch `lab09-secrets-docker`,
built on `lab08-csrf`. All runs: 2026-12-01.

---

## 1. Find what Git remembers

This fork is **public**, so anything that was ever committed is public.
Deleting a file does not delete it from history:

```
$ git log --oneline --diff-filter=D -- web/config.py
aac1eb6 Move config to environment variables
$ git show 9f1e9fe:web/config.py
POSTGRES_PASSWORD = "notesapp_pg_pw_2024"
JWT_SECRET = "s3cr3t"
SECRET_KEY = "dev-session-key"
```

How to find the rest: `git log --all -p | grep -E '^\+.*(PASSWORD|SECRET|_KEY|BEGIN .*PRIVATE)'`.

| Secret in history | First committed | State before this lab | Now |
|---|---|---|---|
| DB password `notesapp_pg_pw_2024` | `9f1e9fe` config.py, `7010de7` Dockerfile, `11ef180` compose | **still live**: compose (db + web), `app.py` default, baked into image `/app/config.env` (0666) | rotated (`ALTER ROLE`), only in `.env` |
| Flask `SECRET_KEY` `dev-session-key` | `9f1e9fe`, `11ef180` | **still live**: compose, `app.py` default | rotated, only in `.env`, ≥ 32 chars enforced |
| `JWT_SECRET` `s3cr3t` | `9f1e9fe`, `7010de7`, `11ef180` | rotated in `dd29d65` (lab 05), but still written to `/app/config.env` in the image | removed from the image |
| `COMMENT_KEY`, `EXPORT_HMAC_KEY`, TLS private key | `199c66c`, `bd5050d`, `58493e5` | already rotated and moved to `.env` / git-ignored in `fe16ef8` | — |
| `admin123`, `teach123` in `/app/backups/users_backup.sql` | `7010de7` | plain text, 0777, in the image | removed |

Rewriting history would not help: the old values have already been published.
What protects you is **rotating** them, so the leaked values stop working.

## 2. Change the locks: new secrets, in `.env`

- `.env` (git-ignored, 0600) now has a fresh `POSTGRES_PASSWORD`
  (`secrets.token_urlsafe(32)`) and `SECRET_KEY` (`secrets.token_hex(32)`).
  `.env.example` documents both.
- `docker-compose.yml`: both values are `${VAR:?…}`, so Compose refuses to start
  without them. No secret is written in the file.
- `web/app.py`: no fallback defaults. `os.environ["POSTGRES_PASSWORD"]`, and
  `SECRET_KEY` must be at least 32 characters.
- The postgres image only applies `POSTGRES_PASSWORD` when it **first creates**
  the volume, so changing `.env` alone would leave the old password working.
  `db/rotate_db_password.sh` runs `ALTER ROLE notesapp PASSWORD …` on the live
  database, without putting the password on any command line, then recreates
  the containers. The data is kept: no `down -v`.

## 3. Take back the keys: no root, no open files, no socket

The course base (`upstream/main`) runs the app as root with
`/var/run/docker.sock` and the project tree mounted (flaw #13). That part was
already closed in my commit `4000222` (`USER notesapp`, no `volumes:` on web).
This lab closes the rest:

- `web/Dockerfile` (flaw #6): no more `config.env` or `backups/` and no
  `chmod 0777` / `0666`. The code in `/app` stays owned by root. Only the log is
  writable, and only by `notesapp` (`/var/log/notesapp` 0750, `app.log` 0640).
- `web/.dockerignore`: keeps `*.bak` (a local `app.py.bak` still contained the
  old secrets), `__pycache__` and `.env*` out of the image.
- `docker-compose.yml`: the db no longer publishes `5432` to the host or the LAN.
  Only `web` reaches it, on the compose network.

## 4. Prove it — and the app still works

Before (old image, old password):

```
old password ACCEPTED: 150019
world-writable: /var/log/notesapp /var/log/notesapp/app.log /app/backups
                /app/backups/users_backup.sql /app/config.env
/app/config.env: DB_PASSWORD=notesapp_pg_pw_2024  JWT_SECRET=s3cr3t
db ports: 0.0.0.0:5432->5432/tcp
```

After:

```
$ docker run --rm --network noteapp_default postgres:15 \
    psql "postgresql://notesapp:notesapp_pg_pw_2024@db/notesapp" -c 'select 1'
psql: error: connection to server at "db" (192.168.107.2), port 5432 failed: FATAL:  password authentication failed for user "notesapp"

$ docker compose exec web id
uid=999(notesapp) gid=999(notesapp) groups=999(notesapp)
CapEff: 0000000000000000

drwxr-x--- notesapp notesapp /var/log/notesapp
-rw-r----- notesapp notesapp /var/log/notesapp/app.log
gone: /app/config.env  /app/backups  /app/app.py.bak
world-writable: /run/lock only (sticky dir from the base image)
touch /app/app.py -> Permission denied
web mounts: []      /var/run/docker.sock: No such file or directory
db published ports: {}

$ docker compose --env-file /dev/null config -q
required variable POSTGRES_PASSWORD is missing a value: set POSTGRES_PASSWORD in .env
```

The app still works with the new secrets:

```
/healthz                              ok
alice / alicepw                       302 -> /   dashboard shows decrypted comment
alice / wrong                         Invalid credentials.
GET /api/notes/1 (alice)              200
admin ping 127.0.0.1 + csrf_token     1 packets transmitted, 1 received
admin ping without csrf_token         400
teacher page / export.csv             200 / 200
/var/log/notesapp/app.log             written by notesapp
```
