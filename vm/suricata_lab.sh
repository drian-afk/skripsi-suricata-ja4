#!/usr/bin/env bash
# =====================================================================
# suricata_lab.sh - pembungkus Suricata di [VM]. Biasanya dipanggil otomatis
# oleh skrip di laptop lewat SSH, tetapi bisa juga dipakai manual.
#
#   bash suricata_lab.sh cek <thread>                 -> uji konfigurasi (suricata -T)
#   bash suricata_lab.sh mulai <thread> <folder>      -> jalankan Suricata live (daemon)
#   bash suricata_lab.sh pidstat_mulai <folder>       -> catat CPU per thread tiap 1 detik
#   bash suricata_lab.sh berhenti <folder>            -> hentikan pidstat lalu Suricata
#   bash suricata_lab.sh offline <pcap> <folder> [rules]  -> baca PCAP secara offline
#   bash suricata_lab.sh ja4 <folder>                  -> daftar flow TLS dan JA4 hasil offline
#
# Konfigurasi bawaan /etc/suricata/suricata.yaml TIDAK diubah. Semua
# pengaturan penelitian diberikan lewat opsi --set agar mudah dicek ulang.
# =====================================================================
set -euo pipefail

YAML=/etc/suricata/suricata.yaml
RULES=/etc/suricata/rules/ja4.rules
KOSONG=/etc/suricata/rules/kosong.rules
IFACE="$(cat "$HOME/lab/antarmuka.txt" 2>/dev/null || echo enp0s8)"
# Batas memori penyusunan ulang stream TCP. Nilai bawaan suricata.yaml (256 MiB) habis pada laju
# tinggi sehingga Client Hello tidak terbaca walaupun tidak ada packet drop. Nilai ini sama
# untuk semua skenario (variabel kontrol). VM memakai RAM 6 GB.
MEMCAP_REASSEMBLY="${MEMCAP_REASSEMBLY:-3gb}"

# --- cari nomor urut (indeks) bagian outputs di suricata.yaml (hanya membaca; sudo karena berkas bisa hanya terbaca root)
indeks() {
  sudo python3 - "$YAML" <<'PY'
import sys, yaml
c = yaml.safe_load(open(sys.argv[1]))
idx = {}
for i, o in enumerate(c.get("outputs", [])):
    idx[list(o.keys())[0]] = i
print(idx.get("fast", -1), idx.get("eve-log", -1), idx.get("stats", -1))
PY
}
read -r I_FAST I_EVE I_STATS < <(indeks)
if [[ "$I_FAST" -lt 0 || "$I_EVE" -lt 0 || "$I_STATS" -lt 0 ]]; then
  echo "[x] bagian outputs fast/eve-log/stats tidak ditemukan di $YAML"; exit 1
fi

opsi_umum() {   # pengaturan yang sama untuk semua mode
  echo "--set app-layer.protocols.tls.ja4-fingerprints=yes"
  echo "--set stream.checksum-validation=no"
  echo "--set stream.reassembly.memcap=${MEMCAP_REASSEMBLY}"
  echo "--set stats.enabled=yes"
  echo "--set stats.interval=1"
  echo "--set outputs.${I_FAST}.fast.enabled=yes"
  echo "--set outputs.${I_STATS}.stats.enabled=yes"
  echo "--set outputs.${I_STATS}.stats.totals=yes"
  echo "--set outputs.${I_STATS}.stats.threads=no"
  echo "--set outputs.${I_STATS}.stats.null-values=yes"
}

opsi_live() {   # $1 = jumlah worker thread
  opsi_umum
  echo "--set runmode=workers"
  echo "--set af-packet.0.interface=${IFACE}"
  echo "--set af-packet.0.threads=$1"
  echo "--set af-packet.0.cluster-id=99"
  echo "--set af-packet.0.cluster-type=cluster_flow"
  echo "--set af-packet.0.defrag=yes"
  echo "--set af-packet.0.checksum-checks=no"
  echo "--set outputs.${I_EVE}.eve-log.enabled=no"   # log hanya fast.log + stats.log
}

perintah="${1:-}"
case "$perintah" in
  cek)
    T="${2:?jumlah thread}"
    # shellcheck disable=SC2046
    sudo suricata -T -v -c "$YAML" -S "$RULES" -k none $(opsi_live "$T")
    ;;

  mulai)
    T="${2:?jumlah thread}"; DIR="${3:?folder log}"
    mkdir -p "$DIR"
    # shellcheck disable=SC2046
    sudo suricata -c "$YAML" --af-packet="$IFACE" -S "$RULES" -k none \
         -l "$DIR" --pidfile "$DIR/suricata.pid" -D $(opsi_live "$T")
    for _ in $(seq 1 90); do
      if sudo grep -qi "engine started" "$DIR/suricata.log" 2>/dev/null; then
        sleep 2
        sudo grep -iE "creating [0-9]+ threads?" "$DIR/suricata.log" | tail -1 || true
        echo "SIAP pid=$(sudo cat "$DIR/suricata.pid")"
        exit 0
      fi
      sleep 1
    done
    echo "[x] Suricata tidak siap dalam 90 detik. Isi suricata.log:"; sudo tail -30 "$DIR/suricata.log" || true
    exit 1
    ;;

  pidstat_mulai)
    DIR="${2:?folder log}"
    PID="$(sudo cat "$DIR/suricata.pid")"
    sudo bash -c "LC_ALL=C nohup pidstat -t -p $PID 1 < /dev/null > '$DIR/pidstat.txt' 2>&1 & echo \$! > '$DIR/pidstat.pid'"
    echo "pidstat berjalan"
    ;;

  berhenti)
    DIR="${2:?folder log}"
    if [[ -f "$DIR/pidstat.pid" ]]; then
      sudo kill -INT "$(sudo cat "$DIR/pidstat.pid")" 2>/dev/null || true
      sleep 1
    fi
    if [[ -f "$DIR/suricata.pid" ]]; then
      PID="$(sudo cat "$DIR/suricata.pid")"
      sudo kill -INT "$PID" 2>/dev/null || true
      for _ in $(seq 1 60); do
        sudo kill -0 "$PID" 2>/dev/null || break
        sleep 1
      done
    fi
    sudo chown -R "$(id -un):$(id -gn)" "$DIR"
    echo "BERHENTI"
    ;;

  offline)
    PCAP="${2:?berkas pcap}"; DIR="${3:?folder log}"; R="${4:-$RULES}"
    [[ -f "$KOSONG" ]] || sudo touch "$KOSONG"
    [[ "$R" == "kosong" ]] && R="$KOSONG"
    rm -rf "$DIR"; mkdir -p "$DIR"
    # shellcheck disable=SC2046
    sudo suricata -c "$YAML" -r "$PCAP" -S "$R" -k none -l "$DIR" $(opsi_umum) \
         --set "outputs.${I_EVE}.eve-log.enabled=yes"
    sudo chown -R "$(id -un):$(id -gn)" "$DIR"
    NA="$(grep -c '"event_type":"alert"' "$DIR/eve.json" 2>/dev/null || true)"
    NT="$(grep -c '"event_type":"tls"' "$DIR/eve.json" 2>/dev/null || true)"
    echo "Selesai. Alert: ${NA:-0}, rekaman TLS: ${NT:-0}"
    ;;

  ja4)   # daftar flow TLS + JA4 dari eve.json hasil mode offline (TSV)
    DIR="${2:?folder log}"
    jq -r 'select(.event_type=="tls") | [.src_ip, (.src_port|tostring), .dest_ip, (.dest_port|tostring), (.tls.sni // "-"), (.tls.ja4 // "-")] | @tsv' "$DIR/eve.json"
    ;;

  *)
    sed -n '2,16p' "$0"; exit 1 ;;
esac
