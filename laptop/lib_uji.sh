#!/usr/bin/env bash
# lib_uji.sh - satu kali pengujian (dipakai oleh 20_ukur_k, 21_uji_coba, 30_jalankan_pengujian).
# Tidak dijalankan langsung.

# Thread = 0 berarti TANPA Suricata (dipakai 20_ukur_k.sh untuk mengukur K jaringan virtual).
# jalankan_satu_uji <folder_hasil> <kode> <ulang> <urutan> <thread> <beban_persen> <laju_latar_mbps> <durasi_detik> <berlabel:ya|tidak>
jalankan_satu_uji() {
  local OUT="$1" KODE="$2" ULANG="$3" URUT="$4" T="$5" BEBAN="$6" LAJU="$7" DURASI="$8" BERLABEL="$9"
  local NAMA; NAMA="$(basename "$OUT")"
  local VMDIR="/home/$VM_USER/lab/uji/$NAMA"

  wajib_turbo_mati
  rm -rf "$OUT"; mkdir -p "$OUT"
  local SUHU_AWAL MULAI
  SUHU_AWAL="$(suhu_cpu)"
  MULAI="$(date '+%Y-%m-%d %H:%M:%S')"

  # 1) jalankan Suricata dengan jumlah worker thread sesuai skenario (tidak untuk T=0)
  ssh_vm "rm -rf '$VMDIR'; mkdir -p '$VMDIR'"
  if [[ "$T" -gt 0 ]]; then
    if ! ssh_vm "bash ~/lab/suricata_lab.sh mulai $T '$VMDIR'" > "$OUT/vm_mulai.txt" 2>&1; then
      cat "$OUT/vm_mulai.txt"; gagal "Suricata gagal dijalankan di VM ($NAMA)"
    fi
    grep -q "^SIAP" "$OUT/vm_mulai.txt" || { cat "$OUT/vm_mulai.txt"; gagal "Suricata tidak siap ($NAMA)"; }
    # Suricata membatasi jumlah worker AF_PACKET sebanyak CPU yang terlihat di VM.
    # Pastikan jumlah thread yang benar-benar dibuat sama dengan skenario.
    if ! grep -qE "creating $T threads?\b" "$OUT/vm_mulai.txt"; then
      cat "$OUT/vm_mulai.txt"
      ssh_vm "bash ~/lab/suricata_lab.sh berhenti '$VMDIR'" > /dev/null 2>&1 || true
      gagal "Suricata tidak membuat $T worker thread ($NAMA). Cek jumlah vCPU VM (harus 5): ssh ke VM lalu nproc"
    fi
  fi

  # 2) penghitung adapter 2 VM sebelum trafik (N, Persamaan 3), CPU VM, CPU host, suhu
  local RX_AWAL DROP_AWAL
  RX_AWAL="$(ssh_vm "cat /sys/class/net/$VM_IF/statistics/rx_packets")"
  DROP_AWAL="$(ssh_vm "cat /sys/class/net/$VM_IF/statistics/rx_dropped")"
  [[ "$T" -gt 0 ]] && ssh_vm "bash ~/lab/suricata_lab.sh pidstat_mulai '$VMDIR'" > /dev/null
  LC_ALL=C mpstat -P ALL 1 "$((DURASI + 2))" > "$OUT/mpstat.txt" 2>&1 &
  local PID_MPSTAT=$!
  ( while true; do echo "$(date +%s),$(suhu_cpu)"; sleep 1; done ) > "$OUT/suhu.csv" &
  local PID_SUHU=$!

  # 3) trafik beban latar selama DURASI detik
  sudo -n tcpreplay -i "$HOST_IF" --mbps="$LAJU" --loop=0 --duration="$DURASI" --unique-ip -K \
            "$PCAP_LATAR" > "$OUT/tcpreplay_latar.txt" 2>&1 &
  local PID_LATAR=$!

  # 4) PCAP uji berlabel, JEDA_BERLABEL detik setelah trafik latar mulai
  if [[ "$BERLABEL" == "ya" ]]; then
    sleep "$JEDA_BERLABEL"
    sudo -n tcpreplay -i "$HOST_IF" --mbps="$LAJU_BERLABEL_MBPS" -K \
              "$PCAP_BERLABEL" > "$OUT/tcpreplay_berlabel.txt" 2>&1 || true
  fi
  wait "$PID_LATAR" || true

  # 5) beri waktu antrean kosong dan Suricata menulis statistik terakhir, lalu hentikan semuanya
  sleep 5
  local RX_AKHIR DROP_AKHIR
  RX_AKHIR="$(ssh_vm "cat /sys/class/net/$VM_IF/statistics/rx_packets")"
  DROP_AKHIR="$(ssh_vm "cat /sys/class/net/$VM_IF/statistics/rx_dropped")"
  json_tulis "$OUT/vm_rx.json" rx_awal="$RX_AWAL" rx_akhir="$RX_AKHIR" drop_awal="$DROP_AWAL" drop_akhir="$DROP_AKHIR"
  if [[ "$T" -gt 0 ]]; then
    ssh_vm "bash ~/lab/suricata_lab.sh berhenti '$VMDIR'" > "$OUT/vm_berhenti.txt" 2>&1 || true
  fi
  kill "$PID_SUHU" 2>/dev/null || true
  wait "$PID_MPSTAT" 2>/dev/null || true

  # 6) salin log dari VM
  [[ "$T" -gt 0 ]] && { dari_vm "$VMDIR" "$OUT/vm_log" || kuning "[!] gagal menyalin log dari VM"; }
  local f
  for f in fast.log stats.log suricata.log pidstat.txt; do
    [[ -f "$OUT/vm_log/$f" ]] && mv "$OUT/vm_log/$f" "$OUT/$f"
  done
  rm -rf "$OUT/vm_log"

  # 7) catat metadata
  json_tulis "$OUT/meta.json" kode="$KODE" ulang="$ULANG" urutan="$URUT" thread="$T" \
    beban_persen="$BEBAN" laju_latar_mbps="$LAJU" durasi_latar_detik="$DURASI" \
    laju_berlabel_mbps="$LAJU_BERLABEL_MBPS" paket_pcap_berlabel="$PAKET_BERLABEL" \
    k_mbps="$K_MBPS" berlabel="$BERLABEL" mulai="$MULAI" suhu_awal="$SUHU_AWAL" \
    no_turbo="$(status_turbo)" suhu_akhir="$(suhu_cpu)" selesai=1
}

# ringkasan cepat satu folder (PHV, PPH, PDR, laju aktual, CPU host) memakai fungsi di analisis.py
ringkas_satu() {
  python3 - "$1" "$DIR_SKRIP" <<'PY'
import sys, json, os
sys.path.insert(0, sys.argv[2])
import analisis as A
d = sys.argv[1]
st = A.baca_stats(d)
bg = A.baca_tcpreplay(os.path.join(d, "tcpreplay_latar.txt"))
lb = A.baca_tcpreplay(os.path.join(d, "tcpreplay_berlabel.txt"))
def kirim(t):
    return t.get("sukses", t.get("paket", 0) - t.get("gagal", 0)) if t.get("ada") else 0
P = kirim(bg) + kirim(lb)
R = st.get("capture.kernel_packets"); D = st.get("capture.kernel_drops", 0)
meta = json.load(open(os.path.join(d, "meta.json")))
N, _ = A.baca_rx(os.path.join(d, "vm_rx.json"))
host = A.baca_mpstat(os.path.join(d, "mpstat.txt"))
phv = 100.0 * (P - N) / P if (P and N is not None) else float("nan")
pph = 100.0 * (P - R) / P if (P and R is not None) else float("nan")
pdr = 100.0 * D / R if R else float("nan")
target = meta["laju_latar_mbps"]; aktual = bg.get("mbps", float("nan"))
selisih = abs(aktual - target) / target * 100 if target else float("nan")
print(json.dumps({"laju_target": target, "laju_aktual": aktual, "selisih_laju_persen": round(selisih, 2),
                  "P": P, "N": N, "R": R, "D": D, "PHV_persen": round(phv, 4), "PPH_persen": round(pph, 4),
                  "PDR_persen": round(pdr, 4), "cpu_host_maks": round(max(host.values()), 1) if host else None,
                  "gagal_kirim": bg.get("gagal", 0) + lb.get("gagal", 0)}))
PY
}

# periksa_sah <folder> -> mencetak "ya|tidak<TAB>hanya_phv<TAB>alasan" memakai aturan yang sama dengan analisis.py
periksa_sah() {
  python3 - "$1" "$DIR_SKRIP" "$LABEL_CSV" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
import analisis as A
b = A.olah_pengujian(sys.argv[1], A.baca_label(sys.argv[3]))
print(f"{b['valid']}\t{b['hanya_phv']}\t{b['catatan'] or '-'}")
PY
}
