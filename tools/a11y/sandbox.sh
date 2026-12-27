#!/bin/sh
# Starts a throwaway Tessera on 127.0.0.1 with synthetic data for the
# accessibility audit (tools/a11y/audit.mjs).
#
#   tools/a11y/sandbox.sh [-trouble] <work-dir> [port]
#
# Every collector, the sweep, alerts and webhooks are off in the config, and
# the database is new, so no settings stored in it can turn them back on.
# The devices come from `tessera demo -full` (documentation MACs, private
# addresses, invented names). The script adds an administrator (ada), an
# operator (otto) and a viewer (vera), two exclusions, an accepted finding
# and a few changes, and leaves admin.jar and viewer.jar in the work
# directory. Stop the server with the PID it prints.
#
# Two-step sign-in is required for administrators, so ada sets up an
# authenticator as the first-run setup asks; otto turns it on as an
# operator may, and vera leaves it off. The synthetic TOTP secrets are kept
# in ada.totp and otto.totp in the work directory; `node tools/a11y/totp.mjs
# "$(cat ada.totp)"` prints a current code for signing in by hand.
#
# -trouble also starts tools/a11y/fakecontroller on 127.0.0.1 (port + 1) and
# points the UniFi collector at it, so the sources and coverage screens show
# a source in trouble: the controller is read, but its honeypot list is not.
# The fake controller answers with synthetic data and makes no requests; it
# is the only collector turned on. Stop it with the second PID printed.
set -eu

trouble=0
if [ "${1:-}" = "-trouble" ]; then
  trouble=1
  shift
fi
dir=${1:?usage: sandbox.sh [-trouble] <work-dir> [port]}
port=${2:-18484}
base="http://127.0.0.1:$port"
repo=$(cd "$(dirname "$0")/../.." && pwd)

mkdir -p "$dir/data"
if [ -e "$dir/data/tessera.db" ]; then
  echo "sandbox: $dir/data/tessera.db exists; use an empty work directory" >&2
  exit 1
fi

cat > "$dir/config.yaml" <<EOF
api:
  enabled: true
  listen_addr: 127.0.0.1:$port
  require_setup_token: false
storage:
  driver: sqlite
  dsn: $dir/data/tessera.db
sensor: {enabled: false}
active_probe: {enabled: false}
unifi: {enabled: false}
fingerbank: {enabled: false}
proxmox: {enabled: false}
dhcp: {enabled: false}
dns: {enabled: false}
alerts: {enabled: false}
EOF

(cd "$repo" && go build -o "$dir/tessera" ./cmd/tessera)
# The demo seeds its own data directory; -data points it at this one.
"$dir/tessera" demo -full -data "$dir/data" -config "$dir/config.yaml" > "$dir/demo.log" 2>&1

# A few changes, so the changes view and the top-bar sentence have content.
now=$(date -u +%Y-%m-%dT%H:%M:%S.000Z)
sqlite3 "$dir/data/tessera.db" <<EOF
insert into events(at, kind, stable_id, message, old_value, new_value, recorded_at)
values ('$now', 'new_device', 'mac:00:00:5e:00:53:0e', 'New device', '', '', '$now'),
       ('$now', 'kind_changed', 'mac:00:00:5e:00:53:05', 'Kind changed', 'server', 'nas', '$now'),
       ('$now', 'ip_changed', 'mac:00:00:5e:00:53:10', 'Address changed', '10.10.20.31', '10.10.20.13', '$now'),
       ('$now', 'device_offline', 'mac:00:00:5e:00:53:11', 'Offline', 'online', 'offline', '$now');
EOF

if curl -fs "$base/api/setup/status" > /dev/null 2>&1; then
  echo "sandbox: something already answers on $base; stop it or pick another port" >&2
  exit 1
fi
fake=""
if [ $trouble = 1 ]; then
  cport=$((port + 1))
  if curl -fs "http://127.0.0.1:$cport/" > /dev/null 2>&1; then
    echo "sandbox: something already answers on port $cport; pick another port" >&2
    exit 1
  fi
  (cd "$repo" && go build -o "$dir/fakecontroller" ./tools/a11y/fakecontroller)
  "$dir/fakecontroller" -port "$cport" > "$dir/fakecontroller.log" 2>&1 &
  fake=$!
  i=0
  until curl -fs "http://127.0.0.1:$cport/api/s/default/stat/sta" > /dev/null 2>&1; do
    i=$((i + 1)); [ $i -gt 50 ] && { echo "sandbox: fake controller did not start; see $dir/fakecontroller.log" >&2; kill $fake; exit 1; }
    sleep 0.2
  done
  # Only the UniFi line changes; device_list stays off, so nothing is
  # downloaded.
  sed -i.bak "s|^unifi: {enabled: false}|unifi: {enabled: true, base_url: \"http://127.0.0.1:$cport\", path_prefix: \"\", site: default, poll_interval: 1m, device_list: false}|" "$dir/config.yaml"
  rm -f "$dir/config.yaml.bak"
  grep -q '^unifi: {enabled: true' "$dir/config.yaml" || { echo "sandbox: could not turn on the fake controller" >&2; kill $fake; exit 1; }
fi
TESSERA_UNIFI_API_KEY=synthetic-sandbox-key "$dir/tessera" run -config "$dir/config.yaml" > "$dir/run.log" 2>&1 &
pid=$!
i=0
until curl -fs "$base/api/setup/status" > /dev/null 2>&1; do
  i=$((i + 1)); [ $i -gt 50 ] && { echo "sandbox: server did not start; see $dir/run.log" >&2; kill $pid $fake; exit 1; }
  sleep 0.2
done

json='Content-Type: application/json'
secret_of() { node -e 'let s="";process.stdin.on("data",(d)=>{s+=d}).on("end",()=>{process.stdout.write(JSON.parse(s).secret||"")})'; }
code_of() { node "$repo/tools/a11y/totp.mjs" "$1"; }
# Setup creates ada and goes on to the enrollment step; the jar carries the
# sign-in between the steps.
curl -fs -c "$dir/admin.jar" -H "$json" -d '{"username":"ada","password":"synthetic-pass-123"}' "$base/api/setup" > /dev/null
curl -fs -b "$dir/admin.jar" -c "$dir/admin.jar" -H "$json" -d '{}' "$base/api/login/enroll" | secret_of > "$dir/ada.totp"
curl -fs -b "$dir/admin.jar" -c "$dir/admin.jar" -H "$json" -d "{\"code\":\"$(code_of "$(cat "$dir/ada.totp")")\"}" "$base/api/login/enroll/confirm" > /dev/null
grep -q tessera_session "$dir/admin.jar" || { echo "sandbox: ada did not finish two-step setup" >&2; kill $pid $fake; exit 1; }
curl -fs -b "$dir/admin.jar" -H "$json" -d '{"username":"vera","password":"synthetic-pass-456","role":"viewer"}' "$base/api/users" > /dev/null
curl -fs -b "$dir/admin.jar" -H "$json" -d '{"username":"otto","password":"synthetic-pass-789","role":"operator"}' "$base/api/users" > /dev/null
curl -fs -c "$dir/viewer.jar" -H "$json" -d '{"username":"vera","password":"synthetic-pass-456"}' "$base/api/login" > /dev/null
curl -fs -c "$dir/otto.jar" -H "$json" -d '{"username":"otto","password":"synthetic-pass-789"}' "$base/api/login" > /dev/null
curl -fs -b "$dir/otto.jar" -H "$json" -d '{"password":"synthetic-pass-789"}' "$base/api/me/two-step/setup" | secret_of > "$dir/otto.totp"
curl -fs -b "$dir/otto.jar" -H "$json" -d "{\"code\":\"$(code_of "$(cat "$dir/otto.totp")")\"}" "$base/api/me/two-step/confirm" > /dev/null
curl -fs -b "$dir/admin.jar" -H "$json" -d '{"target":"10.10.20.0/28","reach":"no-probe","reason":"Fragile sensors","expires_in_days":30}' "$base/api/exclusions" > /dev/null
curl -fs -b "$dir/admin.jar" -H "$json" -d '{"target":"00:00:5e:00:53:05","reach":"no-alert","reason":"Lab storage"}' "$base/api/exclusions" > /dev/null
curl -fs -b "$dir/admin.jar" -H "$json" -d '{"stable_id":"mac:00:00:5e:00:53:05","proto":"tcp","port":2049,"note":"Read-only export for backups"}' "$base/api/security/suppress" > /dev/null

if [ -n "$fake" ]; then
  echo "sandbox: $base (pid $pid), fake controller pid $fake; jars in $dir"
else
  echo "sandbox: $base (pid $pid); jars in $dir"
fi
