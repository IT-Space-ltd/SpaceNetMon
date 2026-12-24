#!/usr/bin/env bash
# Sequential PF10 idle-memory harness for the already-built release GUI.
# It uses isolated throwaway data, never the user's real data directory.  The
# two measured variants differ only in renderer selection; GeoIP fixture input
# is local and no network access is required by this script.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BINARY=${1:-$ROOT/target/release/spacenetmon}
OUT=${2:-$ROOT/.devin/verification/pf10-memory}
GEO_INPUT=${3:-$ROOT/.devin/verification/pf10-geo-input}
cd "$ROOT"

if [ ! -x "$BINARY" ]; then
    echo "pf10-memory: binary is missing or not executable: $BINARY" >&2
    exit 66
fi
for tool in xvfb-run python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "pf10-memory: missing required tool: $tool" >&2
        exit 97
    fi
done
for fixture in dbip-country-lite.mmdb dbip-asn-lite.mmdb; do
    if [ ! -s "$GEO_INPUT/$fixture" ]; then
        echo "pf10-memory: missing local GeoIP fixture: $GEO_INPUT/$fixture" >&2
        echo "pf10-memory: copy the ordinary app-downloaded DB-IP Lite files there; the harness must not download them" >&2
        exit 66
    fi
done

mkdir -p "$OUT"
tmp=$(mktemp -d /tmp/snm-pf10-memory.XXXXXX)
wrapper_pid=""
app_pid=""
cleanup() {
    if [ -n "$app_pid" ] && kill -0 "$app_pid" 2>/dev/null; then
        kill "$app_pid" 2>/dev/null || true
    fi
    if [ -n "$wrapper_pid" ]; then
        for _ in $(seq 1 50); do
            kill -0 "$wrapper_pid" 2>/dev/null || break
            sleep 0.1
        done
        if kill -0 "$wrapper_pid" 2>/dev/null; then
            kill "$wrapper_pid" 2>/dev/null || true
        fi
        wait "$wrapper_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

cp "$BINARY" "$tmp/spacenetmon-pf10"
chmod +x "$tmp/spacenetmon-pf10"
mkdir -p "$tmp/warm-data" "$tmp/seed-data"
printf 'variant,second,rss_kib,anon_kib,file_kib,hwm_kib\n' >"$OUT/results.csv"

python3 - "$tmp/warm-data" <<'PY'
import sqlite3, sys
from pathlib import Path
path = Path(sys.argv[1]) / "spacenetmon.db"
conn = sqlite3.connect(path)
conn.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)")
conn.execute("INSERT OR REPLACE INTO settings (key,value) VALUES ('geo_auto_downloaded','1')")
conn.commit()
conn.close()
PY

cat >"$tmp/warm-launch.sh" <<EOF_WARM
#!/usr/bin/env bash
printf '%s' "\$DISPLAY" >"$tmp/warm-display"
exec env -u WAYLAND_DISPLAY -u SLINT_BACKEND -u LIBGL_ALWAYS_SOFTWARE -u GALLIUM_DRIVER -u MESA_LOADER_DRIVER_OVERRIDE SPACENETMON_DATA_DIR="$tmp/warm-data" "$tmp/spacenetmon-pf10" >"$tmp/warm-gui.log" 2>&1
EOF_WARM
chmod +x "$tmp/warm-launch.sh"

xvfb-run -a -s '-screen 0 1280x760x24' "$tmp/warm-launch.sh" >"$OUT/warm-xvfb.stdout" 2>"$OUT/warm-xvfb.stderr" &
wrapper_pid=$!
warm_done=0
for _ in $(seq 1 180); do
    if python3 - "$tmp/warm-data/spacenetmon.db" <<'PY' >/dev/null 2>&1
import sqlite3, sys
try:
    db = sqlite3.connect(sys.argv[1], timeout=0.05)
    row = db.execute("select value from settings where key='seeded_default_feeds_version'").fetchone()
    db.close()
    raise SystemExit(0 if row and row[0] != '0' else 1)
except sqlite3.Error:
    raise SystemExit(1)
PY
    then
        warm_done=1
        break
    fi
    if ! kill -0 "$wrapper_pid" 2>/dev/null; then break; fi
    sleep 1
done
for pid in $(pgrep -f "$tmp/spacenetmon-pf10" 2>/dev/null || true); do
    if [ "$(readlink "/proc/$pid/exe" 2>/dev/null || true)" = "$tmp/spacenetmon-pf10" ]; then
        kill "$pid" 2>/dev/null || true
    fi
done
for _ in $(seq 1 80); do
    kill -0 "$wrapper_pid" 2>/dev/null || break
    sleep 0.1
done
if kill -0 "$wrapper_pid" 2>/dev/null; then
    kill "$wrapper_pid" 2>/dev/null || true
fi
wait "$wrapper_pid" 2>/dev/null || true
wrapper_pid=""
cp "$tmp/warm-gui.log" "$OUT/warm-gui.log" 2>/dev/null || true
if [ "$warm_done" != 1 ]; then
    echo "pf10-memory: warm-up feed seeding did not complete" >&2
    cat "$OUT/warm-gui.log" >&2 2>/dev/null || true
    exit 1
fi

cp -a "$tmp/warm-data/." "$tmp/seed-data/"
python3 - "$tmp/seed-data/spacenetmon.db" <<'PY'
import sqlite3, sys, time
now = int(time.time())
db = sqlite3.connect(sys.argv[1], timeout=10)
rows = []
for index in range(1000):
    host = f"fixture-{index % 100}.example"
    ip = f"198.51.100.{index % 250 + 1}"
    key = f"pf10-fixture-{index}"
    app = f"fixture-app-{index % 20}"
    rows.append((key, now - 86400 + index, now - index, app, f"/opt/{app}", 4000 + index,
                 "tcp", "10.20.30.40", 50000 + index, ip, 443 if index % 2 else 80,
                 host, "ESTABLISHED", 0, "https" if index % 2 else "http", "web"))
db.executemany(
    "insert or replace into connection_activity (key,first_seen,last_seen,app,exe,pid,proto,local_ip,local_port,remote_ip,remote_port,remote_host,state,is_local,service,service_category) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    rows,
)
db.commit()
db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
db.close()
PY

wait_for_process() {
    app_pid=""
    for _ in $(seq 1 200); do
        for pid in $(pgrep -f "$tmp/spacenetmon-pf10" 2>/dev/null || true); do
            if [ "$(readlink "/proc/$pid/exe" 2>/dev/null || true)" = "$tmp/spacenetmon-pf10" ]; then
                app_pid=$pid
                printf '%s' "$app_pid"
                return 0
            fi
        done
        if ! kill -0 "$wrapper_pid" 2>/dev/null; then return 1; fi
        sleep 0.1
    done
    return 1
}

run_variant() {
    local name=$1
    local backend=$2
    local variant_tmp="$tmp/variant-$name"
    local variant_out="$OUT/$name"
    mkdir -p "$variant_tmp/data" "$variant_out"
    cp -a "$tmp/seed-data/." "$variant_tmp/data/"
    cp "$GEO_INPUT/dbip-country-lite.mmdb" "$variant_tmp/data/dbip-country-lite.mmdb"
    cp "$GEO_INPUT/dbip-asn-lite.mmdb" "$variant_tmp/data/dbip-asn-lite.mmdb"

    local backend_env=""
    if [ "$backend" != automatic ]; then
        backend_env="SLINT_BACKEND=$backend"
    fi
    cat >"$variant_tmp/launch.sh" <<EOF_VARIANT
#!/usr/bin/env bash
printf '%s' "\$DISPLAY" >"$variant_tmp/display"
exec env -u WAYLAND_DISPLAY -u SLINT_BACKEND -u LIBGL_ALWAYS_SOFTWARE -u GALLIUM_DRIVER -u MESA_LOADER_DRIVER_OVERRIDE $backend_env SPACENETMON_DATA_DIR="$variant_tmp/data" "$tmp/spacenetmon-pf10" >"$variant_tmp/gui.log" 2>&1
EOF_VARIANT
    chmod +x "$variant_tmp/launch.sh"

    xvfb-run -a -s '-screen 0 1280x760x24' "$variant_tmp/launch.sh" >"$variant_out/xvfb.stdout" 2>"$variant_out/xvfb.stderr" &
    wrapper_pid=$!
    if ! app_pid=$(wait_for_process); then
        echo "pf10-memory: $name GUI process did not start" >&2
        cat "$variant_out/xvfb.stderr" >&2 2>/dev/null || true
        return 1
    fi
    printf '%s\n' "$app_pid" >"$variant_out/pid"

    for second in $(seq 0 20); do
        if ! kill -0 "$app_pid" 2>/dev/null; then
            echo "pf10-memory: $name GUI process exited during sampling" >&2
            return 1
        fi
        local rss anon file hwm
        rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$app_pid/status" 2>/dev/null || echo 0)
        anon=$(awk '/^RssAnon:/ {print $2}' "/proc/$app_pid/status" 2>/dev/null || echo 0)
        file=$(awk '/^RssFile:/ {print $2}' "/proc/$app_pid/status" 2>/dev/null || echo 0)
        hwm=$(awk '/^VmHWM:/ {print $2}' "/proc/$app_pid/status" 2>/dev/null || echo 0)
        printf '%s,%s,%s,%s,%s,%s\n' "$name" "$second" "${rss:-0}" "${anon:-0}" "${file:-0}" "${hwm:-0}" >>"$OUT/results.csv"
        if [ "$second" -lt 20 ]; then sleep 1; fi
    done
    cp "/proc/$app_pid/smaps" "$variant_out/smaps-final" 2>/dev/null || true
    cp "/proc/$app_pid/smaps_rollup" "$variant_out/smaps-rollup-final" 2>/dev/null || true
    kill "$app_pid" 2>/dev/null || true
    for _ in $(seq 1 80); do
        kill -0 "$app_pid" 2>/dev/null || break
        sleep 0.1
    done
    app_pid=""
    for _ in $(seq 1 80); do
        kill -0 "$wrapper_pid" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$wrapper_pid" 2>/dev/null; then
        kill "$wrapper_pid" 2>/dev/null || true
    fi
    wait "$wrapper_pid" 2>/dev/null || true
    wrapper_pid=""
    cp "$variant_tmp/gui.log" "$variant_out/gui.log" 2>/dev/null || true
    if grep -Eiq 'thread .*panicked|panic!|fatal error' "$variant_out/gui.log" 2>/dev/null; then
        echo "pf10-memory: $name GUI log contains panic/fatal text" >&2
        cat "$variant_out/gui.log" >&2
        return 1
    fi
    rm -rf "$variant_tmp/data"
}

run_variant forced-femtovg-geo winit-femtovg
run_variant automatic-xvfb-geo automatic

sha256sum "$GEO_INPUT/dbip-country-lite.mmdb" "$GEO_INPUT/dbip-asn-lite.mmdb" >"$OUT/geo-fixture-sha256.txt"
stat -c '%n %s bytes' "$GEO_INPUT/dbip-country-lite.mmdb" "$GEO_INPUT/dbip-asn-lite.mmdb" >"$OUT/geo-fixture-sizes.txt"
printf 'binary_size_bytes=%s\noutput=%s\n' "$(stat -c %s "$BINARY")" "$OUT" | tee "$OUT/run-metadata.txt"
echo "pf10-memory: PASS"
