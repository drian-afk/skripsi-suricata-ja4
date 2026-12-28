#!/usr/bin/env bash
# =====================================================================
# 21_uji_coba.sh - [LAPTOP] satu pengujian percobaan lengkap (4 thread, beban 100% K)
# untuk memastikan seluruh rangkaian siap SEBELUM 60 pengujian utama.
# Hasil percobaan TIDAK dipakai sebagai data skripsi.
# =====================================================================
source "$(dirname "$0")/lib_umum.sh"
source "$(dirname "$0")/lib_uji.sh"
wajib_ada mpstat
wajib_isi K_MBPS; wajib_isi LAJU_BERLABEL_MBPS; wajib_isi PAKET_BERLABEL
[[ -f "$LABEL_CSV" ]] || gagal "label belum ada ($LABEL_CSV)"

# laju PCAP berlabel sebaiknya kecil dibanding beban latar terendah (25% K) agar tidak mengubah tingkat beban
python3 - "$LAJU_BERLABEL_MBPS" "$K_MBPS" <<'PY'
import sys
lb, k = float(sys.argv[1]), float(sys.argv[2])
bagian = 100 * lb / (0.25 * k)
print(f"[i] laju PCAP berlabel {lb:g} Mbps = {bagian:.1f}% dari beban latar terendah ({0.25*k:g} Mbps)")
if bagian > 10:
    print("[!] lebih dari 10%. Sebaiknya kecilkan PCAP berlabel: ubah MAKS_PAKET_PER_FLOW di config.env menjadi 20,")
    print("    lalu ulangi 12_siapkan_bahan_uji.sh, 13_rule_ja4.sh, dan 14_nilai_dasar.sh.")
PY
OUT="$LAB/uji_coba/coba_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$(dirname "$OUT")"
info "Uji coba: 4 thread, beban 100% K = $K_MBPS Mbps, durasi $DURASI_LATAR detik"
jalankan_satu_uji "$OUT" "COBA" 1 0 4 100 "$K_MBPS" "$DURASI_LATAR" ya
echo; info "Ringkasan:"; ringkas_satu "$OUT"
echo
grep -E "Actual|Rated|Failed" "$OUT/tcpreplay_berlabel.txt" || true
DETIK=$(grep -oP 'sent in \K[0-9.]+' "$OUT/tcpreplay_berlabel.txt" || echo 0)
python3 -c "
import sys; d=float(sys.argv[1]); j=float(sys.argv[2]); t=float(sys.argv[3])
print(f'[i] PCAP berlabel selesai dalam {d:.1f} detik (mulai detik ke-{j:.0f}, trafik latar {t:.0f} detik)')
print('[✓] waktu aman' if j+d <= t-5 else '[x] PCAP berlabel terlalu lambat: naikkan LAJU_BERLABEL_MBPS')" "$DETIK" "$JEDA_BERLABEL" "$DURASI_LATAR"
IFS=$'\t' read -r SAH HANYA_PHV ALASAN < <(periksa_sah "$OUT")
if [[ "$SAH" == "ya" ]]; then
  hijau "[✓] uji coba VALID: kelima syarat pada BAB II 2.3.7 terpenuhi pada beban 100% K."
elif [[ "$HANYA_PHV" == "ya" ]]; then
  merah "[x] uji coba TIDAK valid: $ALASAN"
  merah "    Jaringan virtual tidak sanggup pada K = $K_MBPS Mbps bila PCAP berlabel ikut dikirim."
  merah "    Turunkan K satu tingkat: jalankan 20_ukur_k.sh dengan daftar laju di bawah $K_MBPS, isi K_MBPS, lalu ulangi uji coba."
else
  merah "[x] uji coba TIDAK valid: $ALASAN  (lihat panduan Bab 12)"
fi
GAGAL_MEM="$(awk -F'|' '/tcp.insert_data_normal_fail/{gsub(/ /,"",$3); v=$3} END{print v+0}' "$OUT/stats.log")"
TEKANAN="$(awk -F'|' '/memcap.pressure_max/{gsub(/ /,"",$3); v=$3} END{print v+0}' "$OUT/stats.log")"
if [[ "$GAGAL_MEM" -gt 0 ]]; then
  merah "[x] memori stream Suricata habis (tcp.insert_data_normal_fail = $GAGAL_MEM, tekanan $TEKANAN%)."
  merah "    Deteksi bisa hilang tanpa packet drop. Jangan lanjut ke pengujian utama; lihat panduan Bab 12 dan laporkan ke Claude."
else
  hijau "[✓] memori stream Suricata cukup (tekanan memcap tertinggi $TEKANAN%)."
fi
mkdir -p "$OUT/analisis_coba"
python3 "$DIR_SKRIP/analisis.py" --hasil "$(dirname "$OUT")" --label "$LABEL_CSV" --keluaran "$OUT/analisis_coba" | tail -5
echo "Periksa juga: $OUT/fast.log dan $OUT/stats.log"
