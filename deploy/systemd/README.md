# systemd units (E1)

- `insiedr.service` runs `docker compose up -d` at boot with the agreed overlays.
- `insiedr-backup.service` and `insiedr-backup.timer` run `scripts/ops/backup.sh` nightly at 03:00.

## Install

```sh
sudo cp deploy/systemd/insiedr.service deploy/systemd/insiedr-backup.service deploy/systemd/insiedr-backup.timer /etc/systemd/system/
# WorkingDirectory must be the checkout the stack already runs from (check with: docker compose ls).
sudo systemctl edit insiedr.service          # [Service] WorkingDirectory=/path/to/InsiEDR_Server
sudo systemctl edit insiedr-backup.service   # same WorkingDirectory, plus ExecStart= / ExecStart=/bin/sh <path>/scripts/ops/backup.sh
sudo tee /etc/default/insiedr >/dev/null <<'EOF'
COMPOSE_FILE=docker-compose.yml:docker-compose.kafka.yml:docker-compose.monitoring.yml
BACKUP_DIR=/mnt/backup/insiedr
KEEP=7
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now insiedr.service insiedr-backup.timer
```

`docker.service` must be enabled (`sudo systemctl enable docker`). Containers also come back through
`restart: unless-stopped`. The unit makes the boot state explicit and starts services that were never created.
