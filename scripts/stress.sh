#!/usr/bin/env bash
# Throughput under attack, profiled. Linux only. Needs h2load (nghttp2-client) and, for profiles, perf (linux-perf)
# with kernel.perf_event_paranoid <= 1 (-1 to see kernel symbols too).
#
#   scripts/stress.sh [seconds=10] [scenario-filter] [--no-attack] [--no-perf] [--no-build]
#
# STRESS_BIN=dir uses the server binary in dir (e.g. a baseline built from another commit) instead of building one.
# ATTACKS=slowloris,h2-rapid-reset,... runs only those attacks (names in tests/Httpgrl.Tests/Stress.cs).
# HTTP/3 scenarios need an h2load built with HTTP/3 (Debian's isn't); set H2LOAD to one, or they're skipped.
#
# Builds an unstripped native AOT server into artifacts/stress, pins it to two physical cores and the load to the
# others, and runs each scenario twice: clean, then with tests/Httpgrl.Tests --attack running from 127.0.1.0/26
# (slow-loris, churn, garbage, oversized heads, half bodies, resets, TLS handshakes, HTTP/2 floods). perf records the
# server during every run. Results land in artifacts/stress/<timestamp>/: summary.txt, and per run the h2load output,
# the attack counters, perf.data and a top-symbols report.
set -euo pipefail
cd "$(dirname "$0")/.."

secs=10 filter="" attack=1 perf=1 build=1
for a in "$@"; do
  case "$a" in
    --no-attack) attack=0 ;; --no-perf) perf=0 ;; --no-build) build=0 ;;
    *) if [[ "$a" =~ ^[0-9]+$ ]]; then secs=$a; else filter=$a; fi ;;
  esac
done
H2LOAD=${H2LOAD:-$(command -v h2load || true)}
[ -n "$H2LOAD" ] || { echo "stress: needs h2load (apt install nghttp2-client)"; exit 2; }
h3=0; ldd "$H2LOAD" 2>/dev/null | grep -q ngtcp2 && h3=1
if [ "$perf" = 1 ] && ! command -v perf >/dev/null; then echo "stress: perf not found (apt install linux-perf), or pass --no-perf"; exit 2; fi

# CPU split: server on the first half of the physical cores (with their hyperthread siblings), load on the rest.
mapfile -t pairs < <(cat /sys/devices/system/cpu/cpu*/topology/thread_siblings_list | sort -u -t, -k1,1n)
half=$(( (${#pairs[@]} + 1) / 2 ))
srv_cpus=$(IFS=,; echo "${pairs[*]:0:half}")
load_cpus=$(IFS=,; echo "${pairs[*]:half}")
[ -n "$load_cpus" ] || load_cpus=$srv_cpus
load_threads=$(( $(echo "$load_cpus" | tr ',' '\n' | wc -l) ))

bin=${STRESS_BIN:-artifacts/stress/bin}  # STRESS_BIN: another server build (e.g. a baseline), implies --no-build
[ -n "${STRESS_BIN:-}" ] && build=0
if [ "$build" = 1 ]; then
  echo "stress: building (native AOT, unstripped)"
  log=$(mktemp)
  if ! { dotnet publish src/Httpgrl -c Release -r linux-x64 -p:StripSymbols=false -o "$bin" -nologo &&
         dotnet build tests/Httpgrl.Tests -c Release -nologo; } >"$log" 2>&1; then
    grep -E ' error |error :' "$log" | sort -u | head -20; rm -f "$log"; exit 1
  fi
  rm -f "$log"
fi
attacker=(dotnet tests/Httpgrl.Tests/bin/Release/net10.0/Httpgrl.Tests.dll --attack)
attacks=${ATTACKS:-all}

out=artifacts/stress/$(date +%Y%m%d-%H%M%S)
work=$(mktemp -d)
mkdir -p "$out" "$work/www" "$work/up"
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

head -c 1024 /dev/urandom | base64 -w 76 | head -c 1024 >"$work/www/1k.html"
head -c 40960 /dev/urandom >"$work/www/40k.bin"
# Compressible, roughly like a real page: markup with varying links and text.
for i in $(seq 0 600); do printf '<li class="item-%d"><a href="/p/%d">entry %d: the quick brown fox</a></li>\n' $((i % 17)) $((i * 7919 % 10007)) "$i"; done >"$work/www/40k.html"
truncate -s 40960 "$work/www/40k.html"
head -c $((1 << 20)) /dev/urandom >"$work/www/big.bin"
cp "$work/www/1k.html" "$work/up/1k.html"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=h2.test \
  -addext subjectAltName=DNS:h2.test -keyout "$work/k.pem" -out "$work/c.pem" 2>/dev/null

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
P=$(free_port) T=$(free_port) U=$(free_port)

cat >"$work/up.conf" <<EOF
events { worker_connections 20000; connections_per_client 0; }
http { access_log off; server { listen 127.0.0.1:$U; root $work/up; keepalive_requests 1000000; } }
EOF
cat >"$work/httpgrl.conf" <<EOF
error_log stderr warn;
events { worker_connections 20000; connections_per_client 1024; }
http {
  access_log off;
  upstream up { server 127.0.0.1:$U; keepalive 256; }
  server {
    listen 127.0.0.1:$P default_server;
    root $work/www;
    keepalive_requests 1000000;
    client_header_timeout 5s; client_body_timeout 5s; send_timeout 5s;
    gzip on; gzip_types *;
    location / { }
    location /proxy/ { proxy_pass http://up/; }
  }
  server {
    listen 127.0.0.1:$T ssl default_server; listen 127.0.0.1:$T quic;
    server_name h2.test; http2 on; http3 on;
    ssl_certificate $work/c.pem; ssl_certificate_key $work/k.pem;
    root $work/www;
    keepalive_requests 1000000;
    location / { }
    location /proxy/ { proxy_pass http://up/; }
  }
}
EOF
"$bin/httpgrl" -t -c "$work/httpgrl.conf" >/dev/null

taskset -c "$load_cpus" "$bin/httpgrl" -c "$work/up.conf" >"$work/up.log" 2>&1 & pids+=($!)
taskset -c "$srv_cpus" "$bin/httpgrl" -c "$work/httpgrl.conf" >"$work/server.log" 2>&1 & srv=$!; pids+=($srv)
for _ in $(seq 50); do curl -sf "http://127.0.0.1:$P/1k.html" -o /dev/null && break; sleep 0.1; done

# name | h2load arguments (the URL last)
scenarios=(
  "h1-1k|--h1 -c 128 -m 1 http://127.0.0.1:$P/1k.html"
  "h1-1k-gzip|--h1 -c 128 -m 1 -H accept-encoding:gzip http://127.0.0.1:$P/1k.html"
  "h1-40k-gzip|--h1 -c 128 -m 1 -H accept-encoding:gzip http://127.0.0.1:$P/40k.html"
  "h1-40k|--h1 -c 128 -m 1 http://127.0.0.1:$P/40k.bin"
  "h1-proxy-1k|--h1 -c 128 -m 1 http://127.0.0.1:$P/proxy/1k.html"
  "h1-tls-1k|--h1 -c 128 -m 1 https://127.0.0.1:$T/1k.html"
  "h2-1k|-c 32 -m 32 https://127.0.0.1:$T/1k.html"
  "h2-40k|-c 32 -m 32 https://127.0.0.1:$T/40k.bin"
  "h2-proxy-1k|-c 32 -m 32 https://127.0.0.1:$T/proxy/1k.html"
  "h3-1k|--alpn-list=h3 -c 32 -m 32 https://127.0.0.1:$T/1k.html"
  "h3-40k|--alpn-list=h3 -c 32 -m 32 https://127.0.0.1:$T/40k.bin"
)

summary="$out/summary.txt"
printf 'server cpus %s, load cpus %s, %ss per run, attacks: %s, %s\n\n' "$srv_cpus" "$load_cpus" "$secs" "$attacks" "$(git describe --always --dirty)" | tee "$summary"
printf '%-14s %-7s %10s %11s %9s %9s %8s %9s %7s\n' scenario run req/s MB/s mean max/p99 failed srv-cores req/core | tee -a "$summary"

# The server's user+system CPU time, in clock ticks.
cpu_ticks() { awk '{print $14 + $15}' "/proc/$srv/stat"; }

run() {
  local name=$1 args=$2 mode=$3 dir="$out/$name-$3"
  mkdir -p "$dir"
  local apid="" ppid=""
  if [ "$mode" = attack ]; then
    taskset -c "$load_cpus" "${attacker[@]}" "$P" "$T" $((secs + 4)) 1 ${ATTACKS:+"$ATTACKS"} >"$dir/attack.txt" 2>&1 & apid=$!
    sleep 2 # let the slow-loris pool fill up
  fi
  if [ "$perf" = 1 ]; then
    perf record -q -F 1999 -g -p "$srv" -o "$dir/perf.data" -- sleep "$secs" 2>/dev/null & ppid=$!
  fi
  local t0 t1
  t0=$(cpu_ticks)
  # shellcheck disable=SC2086
  taskset -c "$load_cpus" "$H2LOAD" -D "$secs" -t "$load_threads" $args >"$dir/h2load.txt" 2>&1 || true
  t1=$(cpu_ticks)
  [ -n "$ppid" ] && wait "$ppid" || true
  [ -n "$apid" ] && wait "$apid" || true
  local rps mbs mean max errs cores
  rps=$(awk '/^finished in/ {printf "%.0f", $4}' "$dir/h2load.txt")
  mbs=$(awk '/^finished in/ {print $6}' "$dir/h2load.txt" | tr -d ,)
  # h2load < 1.66: "time for request: min max mean sd"; newer: "request : min max median p95 p99 mean sd".
  read -r max mean < <(awk '/^time for request:/ {print $5, $6; exit} /^request +:/ {print $7, $8; exit}' "$dir/h2load.txt") || true
  errs=$(awk '/^requests:/ {print $10 + $12 + $14}' "$dir/h2load.txt")
  cores=$(awk -v t="$((t1 - t0))" -v hz="$(getconf CLK_TCK)" -v s="$secs" 'BEGIN {printf "%.2f", t / hz / s}')
  local per=$(awk -v r="${rps:-0}" -v c="$cores" 'BEGIN {printf "%.0f", (c > 0) ? r / c : 0}')
  printf '%-14s %-7s %10s %11s %9s %9s %8s %9s %7s\n' "$name" "$mode" "${rps:-?}" "${mbs:-?}" "${mean:-?}" "${max:-?}" "${errs:-?}" "$cores" "$per" | tee -a "$summary"
  if [ "$perf" = 1 ] && [ -s "$dir/perf.data" ]; then
    perf report -i "$dir/perf.data" --no-children --sort dso,symbol --percent-limit 0.3 --stdio -g none 2>/dev/null \
      | grep -v '^$' | grep -v '^#' | cut -c1-200 | head -60 >"$dir/top-self.txt" || true
    perf report -i "$dir/perf.data" --children --sort symbol --percent-limit 2 --stdio -g none 2>/dev/null \
      | grep -v '^$' | grep -v '^#' | cut -c1-200 | head -60 >"$dir/top-inclusive.txt" || true
  fi
  if ! kill -0 "$srv" 2>/dev/null; then echo "stress: the server died"; tail -20 "$work/server.log"; exit 1; fi
}

for s in "${scenarios[@]}"; do
  name=${s%%|*} args=${s#*|}
  [[ -z "$filter" || "$name" == *$filter* ]] || continue
  [[ "$name" != h3-* || "$h3" = 1 ]] || { echo "stress: skipping $name ($H2LOAD has no HTTP/3)"; continue; }
  run "$name" "$args" clean
  [ "$attack" = 1 ] && run "$name" "$args" attack
done

grep -c '"level":"error"' "$work/server.log" >/dev/null 2>&1 && grep '"level":"error"' "$work/server.log" | head -5 >"$out/server-errors.txt" || true
rss=$(awk '/VmHWM/ {print $2}' /proc/$srv/status)
echo | tee -a "$summary"
echo "server peak RSS $((rss / 1024)) MB; results in $out" | tee -a "$summary"
