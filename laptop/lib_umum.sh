#!/usr/bin/env bash
# lib_umum.sh - fungsi bersama untuk skrip laptop. Tidak dijalankan langsung.
set -euo pipefail

DIR_SKRIP="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KONFIG="$DIR_SKRIP/../config.env"
[[ -f "$KONFIG" ]] || { echo "[x] config.env tidak ditemukan di $KONFIG"; exit 1; }
# shellcheck source=/dev/null
source "$KONFIG"

merah()  { printf '\033[31m%s\033[0m\n' "$*"; }
hijau()  { printf '\033[32m%s\033[0m\n' "$*"; }
kuning() { printf '\033[33m%s\033[0m\n' "$*"; }
gagal()  { merah "[x] $*"; exit 1; }
info()   { echo "[i] $*"; }

SSH_OPSI=(-p "$VM_SSH_PORT" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15)
ssh_vm()  { ssh -n "${SSH_OPSI[@]}" "$VM_USER@127.0.0.1" "$@"; }   # -n: jangan membaca stdin
ke_vm()   { scp -q -P "$VM_SSH_PORT" -o BatchMode=yes "$1" "$VM_USER@127.0.0.1:$2"; }
dari_vm() { scp -q -r -P "$VM_SSH_PORT" -o BatchMode=yes "$VM_USER@127.0.0.1:$1" "$2"; }

# suhu paket CPU (derajat C, bilangan bulat) dari driver coretemp, sama dengan "Package id 0" di sensors
suhu_cpu() {
  local h
  for h in /sys/class/hwmon/hwmon*; do
    if [[ "$(cat "$h/name" 2>/dev/null)" == "coretemp" ]]; then
      echo $(( $(cat "$h/temp1_input") / 1000 ))
      return 0
    fi
  done
  local t
  t="$(sensors 2>/dev/null | awk '/Package id 0/ {gsub(/[^0-9.]/,"",$4); printf "%d\n",$4; exit}' || true)"
  echo "${t:-0}"
}

status_turbo() { cat /sys/devices/system/cpu/intel_pstate/no_turbo 2>/dev/null || echo "?"; }

wajib_turbo_mati() {
  if [[ "$(status_turbo)" != "1" ]]; then
    merah "[x] Turbo Boost masih AKTIF (no_turbo=$(status_turbo))."
    echo "    Matikan dulu, lalu ulangi:"
    echo "    echo 1 | sudo tee /sys/devices/system/cpu/intel_pstate/no_turbo"
    exit 1
  fi
}

wajib_ada() {   # wajib_ada <program> ...
  local p
  for p in "$@"; do command -v "$p" >/dev/null 2>&1 || gagal "program '$p' belum terpasang"; done
}

wajib_isi() {   # wajib_isi NAMA_VARIABEL  -> berhenti jika masih 0/kosong/ISI_
  local v="${!1:-}"
  if [[ -z "$v" || "$v" == "0" || "$v" == *ISI_* ]]; then
    gagal "nilai $1 di config.env belum diisi (sekarang: '$v')"
  fi
}

json_tulis() {  # json_tulis <berkas> kunci=nilai ...  (angka ditulis sebagai angka)
  python3 - "$@" <<'PY'
import json, sys
berkas = sys.argv[1]
d = {}
for kv in sys.argv[2:]:
    k, v = kv.split("=", 1)
    try:
        v = int(v)
    except ValueError:
        try:
            v = float(v)
        except ValueError:
            pass
    d[k] = v
json.dump(d, open(berkas, "w"), indent=2)
PY
}
