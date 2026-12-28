#!/usr/bin/env bash
# =====================================================================
# 30_jalankan_pengujian.sh - [LAPTOP] menjalankan 60 pengujian utama
# (12 skenario x 5 pengulangan) dalam urutan acak dengan benih tetap.
#
#   bash 30_jalankan_pengujian.sh              -> jalankan semua yang belum selesai
#   bash 30_jalankan_pengujian.sh --maks 20    -> jalankan paling banyak 20 pengujian lalu berhenti
#   bash 30_jalankan_pengujian.sh --ulang S3 2 -> ulangi skenario S3 pengulangan ke-2 secara manual
# Pengujian yang tidak valid (lima syarat pada BAB II 2.3.7) otomatis diulang paling banyak ULANG_MAKS_TIDAK_SAH kali;
# folder lamanya diberi akhiran _tidaksah_N dan dilaporkan terpisah oleh analisis.py.
#
# Aman dihentikan dengan Ctrl+C di sela pengujian; jalankan lagi untuk melanjutkan.
# =====================================================================
source "$(dirname "$0")/lib_umum.sh"
source "$(dirname "$0")/lib_uji.sh"
wajib_ada tcpreplay ssh scp python3 mpstat
wajib_isi K_MBPS; wajib_isi LAJU_BERLABEL_MBPS; wajib_isi PAKET_BERLABEL
[[ -f "$PCAP_BERLABEL" && -f "$PCAP_LATAR" && -f "$LABEL_CSV" ]] || gagal "bahan uji belum lengkap"
mkdir -p "$HASIL"
JADWAL="$HASIL/jadwal_acak.csv"
LOG="$HASIL/log_pengujian.txt"

if [[ ! -f "$JADWAL" ]]; then
  python3 - "$JADWAL" "$BENIH_ACAK" "$DAFTAR_THREAD" "$DAFTAR_BEBAN" "$JUMLAH_ULANG" "$K_MBPS" <<'PY'
import csv, random, sys
out, benih = sys.argv[1], int(sys.argv[2])
threads = [int(x) for x in sys.argv[3].split()]; beban = [int(x) for x in sys.argv[4].split()]
ulang, K = int(sys.argv[5]), float(sys.argv[6])
baris, no = [], 0
for t in threads:
    for b in beban:
        no += 1
        for u in range(1, ulang + 1):
            baris.append([f"S{no}", u, t, b, round(K * b / 100, 3)])
random.Random(benih).shuffle(baris)
with open(out, "w", newline="") as f:
    w = csv.writer(f); w.writerow(["urutan", "kode", "ulang", "thread", "beban_persen", "laju_mbps"])
    for i, r in enumerate(baris, 1): w.writerow([i] + r)
print(f"[i] jadwal acak dibuat (benih {benih}): {len(baris)} pengujian -> {out}")
PY
fi

MAKS=999; ULANG_KODE=""; ULANG_NO=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --maks) MAKS="$2"; shift 2 ;;
    --ulang) ULANG_KODE="$2"; ULANG_NO="$3"; shift 3 ;;
    *) gagal "opsi tidak dikenal: $1" ;;
  esac
done

tunggu_dingin() {
  local acuan="$HASIL/suhu_acuan.txt" s target t0
  if [[ ! -f "$acuan" ]]; then suhu_cpu > "$acuan"; info "suhu acuan ditetapkan: $(cat "$acuan") °C"; fi
  target=$(( $(cat "$acuan") + TOLERANSI_SUHU )); t0=$(date +%s)
  while true; do
    s="$(suhu_cpu)"
    [[ "$s" -le "$target" ]] && break
    if (( $(date +%s) - t0 > 900 )); then kuning "[!] 15 menit belum turun ke $target °C (sekarang $s). Lanjut dan dicatat."; break; fi
    printf "\r    menunggu suhu turun: %s °C -> target <= %s °C   " "$s" "$target"; sleep 10
  done
  echo
}

jumlah=0
TOTAL=$(( $(wc -l < "$JADWAL") - 1 ))
# jadwal dibaca lewat deskriptor 3 agar ssh di dalam pengujian tidak "memakan" baris jadwal
while IFS=, read -r URUT KODE ULANG T BEBAN LAJU <&3; do
  [[ "$URUT" == "urutan" ]] && continue
  if [[ -n "$ULANG_KODE" ]]; then
    [[ "$KODE" == "$ULANG_KODE" && "$ULANG" == "$ULANG_NO" ]] || continue
  fi
  OUT="$HASIL/${KODE}_u${ULANG}"
  if [[ -z "$ULANG_KODE" && -f "$OUT/meta.json" ]] && grep -q '"selesai": 1' "$OUT/meta.json"; then continue; fi
  (( jumlah >= MAKS )) && { info "batas --maks $MAKS tercapai"; break; }
  tunggu_dingin
  echo "================================================================"
  info "[$URUT/$TOTAL] $KODE ulangan $ULANG : $T thread, beban $BEBAN% = $LAJU Mbps  ($(date '+%H:%M:%S'))"
  if [[ -n "$ULANG_KODE" && -d "$OUT" ]]; then mv "$OUT" "${OUT}_lama_$(date +%H%M%S)"; fi
  coba=0
  while true; do
    jalankan_satu_uji "$OUT" "$KODE" "$ULANG" "$URUT" "$T" "$BEBAN" "$LAJU" "$DURASI_LATAR" ya
    R="$(ringkas_satu "$OUT")"; echo "    $R"
    echo "$(date '+%F %T') $KODE u$ULANG T=$T beban=$BEBAN coba=$coba $R" >> "$LOG"
    IFS=$'\t' read -r SAH HANYA_PHV ALASAN < <(periksa_sah "$OUT")
    [[ "$SAH" == "ya" ]] && break
    if (( coba >= ULANG_MAKS_TIDAK_SAH )); then
      if [[ "$HANYA_PHV" == "ya" ]]; then
        kuning "[!] $KODE u$ULANG tetap PHV > $BATAS_PHV% setelah $coba kali diulang."
        kuning "    Data disimpan dan dilaporkan sebagai skenario yang dibatasi jaringan virtual (BAB II 2.3.7)."
        echo "$(date '+%F %T') $KODE u$ULANG DIBATASI_JARINGAN_VIRTUAL" >> "$LOG"
      else
        merah "[!] $KODE u$ULANG tetap tidak valid setelah $coba kali diulang: $ALASAN"
        merah "    Periksa penyebabnya (panduan Bab 12), lalu ulangi: bash 30_jalankan_pengujian.sh --ulang $KODE $ULANG"
        echo "$(date '+%F %T') $KODE u$ULANG TETAP_TIDAK_VALID $ALASAN" >> "$LOG"
      fi
      break
    fi
    coba=$((coba + 1))
    kuning "[!] pengujian tidak valid ($ALASAN), diulang (ke-$coba dari maks $ULANG_MAKS_TIDAK_SAH)"
    mv "$OUT" "${OUT}_tidaksah_$coba"
    tunggu_dingin
  done
  jumlah=$((jumlah + 1))
done 3< "$JADWAL"

SELESAI=$(grep -l '"selesai": 1' "$HASIL"/S*_u*/meta.json 2>/dev/null | grep -v _lama_ | grep -vc _tidaksah_ || true)
hijau "[✓] sesi ini: $jumlah pengujian. Total selesai: $SELESAI/$TOTAL"
if [[ "$SELESAI" -ge "$TOTAL" ]]; then hijau "    Semua selesai. Lanjut: bash 40_analisis.sh"; fi
