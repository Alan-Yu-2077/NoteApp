# NotesApp

A small grades application used throughout the Computer Security course. Teachers
record grades and comments for their classes, students read their own grades, and an
admin manages users and classes.

## Run it

You need Docker with the Compose plugin.

```
git clone git@github.com:KristenPire/NoteApp.git notesapp
cd notesapp
cp .env.example .env     # then fill in fresh keys (command is in the file)
docker compose up
```

Keys, the database password, the session key and the TLS private key are never
committed: `.env` and `nginx/certs/` are git-ignored, and Compose refuses to start
if any value is missing. For the HTTPS overlay, generate a local cert first with
`./nginx/gen-cert.sh`. To rotate `COMMENT_KEY`, put the new key in `.env` and
re-encrypt the stored comments with `web/rotate_comment_key.py` (usage in the file).
To rotate `POSTGRES_PASSWORD` on an existing database, put the new value in `.env`
and run `./db/rotate_db_password.sh` (the postgres image only reads it when it
first creates the volume).

The web container runs as the unprivileged `notesapp` user, with no host mounts
(no Docker socket) and no world-writable files; the database port is not published
to the host.

The first start builds the image, launches PostgreSQL, and loads the seed data
automatically. When it is ready, open:

```
http://localhost:8080
```

## Test accounts

| Role    | Username      | Password   |
|---------|---------------|------------|
| Student | `alice`       | `alicepw`  |
| Teacher | `prof.turing` | `teach123` |
| Admin   | `admin`       | `admin123` |

(There are ~30 students in total; each student's password is their username + `pw`,
e.g. `bob` / `bobpw`.)

## Stack

- Python 3.11 + Flask (server-rendered Jinja2 pages and a small JSON API)
- PostgreSQL 15
- Docker Compose (`web` and `db` services)

## Reset

```
docker compose down -v   # wipes the database volume
docker compose up        # reloads the seed data
```

## Updating your fork

The course repository is sometimes updated. Your fork does **not** update by itself.
To pull the latest changes into your fork:

**Easiest (GitHub website):** open your fork, and if it says *"This branch is behind
KristenPire/NoteApp"*, click **Sync fork → Update branch**. Then, in your local clone:

```
git pull
```

**Command line (keeps your own commits):**

```
git remote add upstream https://github.com/KristenPire/NoteApp.git   # once
git fetch upstream
git merge upstream/main
git push
```

Then **rebuild**, because the app code is baked into the Docker image:

```
docker compose up --build
```

A plain `docker compose up` would keep running the old image.
