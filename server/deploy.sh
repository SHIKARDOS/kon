#!/usr/bin/env bash
# Развёртывание KON-ретранслятора на свежем Ubuntu 24.04 (Beget).
# Запускать от root. Рядом с этим скриптом должны лежать:
#   kon_relay.py, requirements.txt, Caddyfile, kon-relay.service
set -euo pipefail
cd "$(dirname "$0")"

apt-get update
apt-get install -y python3 python3-venv python3-pip caddy

mkdir -p /opt/kon
cp kon_relay.py requirements.txt /opt/kon/

python3 -m venv /opt/kon/venv
/opt/kon/venv/bin/pip install --upgrade pip
/opt/kon/venv/bin/pip install -r /opt/kon/requirements.txt

cp kon-relay.service /etc/systemd/system/kon-relay.service
cp Caddyfile /etc/caddy/Caddyfile

systemctl daemon-reload
systemctl enable --now kon-relay
systemctl restart caddy

sleep 1
systemctl --no-pager --lines=0 status kon-relay || true
echo "--- health ---"
curl -fsS http://127.0.0.1:8000/health && echo
