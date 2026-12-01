FROM python:3.11-slim

WORKDIR /app

# iputils-ping so the admin "test the server" tool can actually ping a host.
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app

# Fix #6 (Class 12): no secrets baked into the image, no world-writable files.
# - Secrets come only from the environment (.env via docker-compose.yml). The
#   old /app/config.env (DB password + JWT secret, 0666) and the plain-text
#   /app/backups/users_backup.sql (0777) are gone: the app read neither.
# - The code in /app stays owned by root, so the app user cannot rewrite it.
# - The only writable path is the log, and only for notesapp (0750 / 0640).
RUN useradd --system --no-create-home --shell /usr/sbin/nologin notesapp \
    && install -d -o notesapp -g notesapp -m 0750 /var/log/notesapp \
    && install -o notesapp -g notesapp -m 0640 /dev/null /var/log/notesapp/app.log

# Run as an unprivileged user, so code execution in the app does not mean root.
USER notesapp

EXPOSE 5000

CMD ["python", "app.py"]
