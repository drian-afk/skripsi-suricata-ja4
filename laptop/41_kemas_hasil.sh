#!/usr/bin/env bash
# =====================================================================
# 41_kemas_hasil.sh - [LAPTOP] mengemas semua data (tanpa PCAP; folder hasil memang tidak berisi PCAP) menjadi satu berkas
# ~/lab/data_skripsi_<tanggal>.tar.gz untuk diunggah ke Claude.
# PCAP malware TIDAK ikut dikemas.
# =====================================================================
source "$(dirname "$0")/lib_umum.sh"
NAMA="data_skripsi_$(date +%Y%m%d_%H%M)"
TMP="$(mktemp -d)"; D="$TMP/$NAMA"; mkdir -p "$D"
bash "$DIR_SKRIP/00_cek_laptop.sh" > "$D/cek_laptop.txt" 2>&1 || true
ssh_vm "suricata --build-info; echo; lsb_release -a; uname -r; nproc; free -h" > "$D/info_vm.txt" 2>&1 || true
cp "$KIT/config.env" "$D/" 2>/dev/null || true
for f in ringkasan_bahan.txt label_flow.csv ja4.rules ja4_acuan_cobaltstrike.tsv ja4_acuan_asyncrat.tsv \
         ja4_acuan_cobaltstrike_tshark.tsv ja4_acuan_asyncrat_tshark.tsv versi_windows.txt; do
  [[ -f "$BAHAN/$f" ]] && cp "$BAHAN/$f" "$D/"
done
for f in "$BAHAN"/ringkasan_rekaman*.txt "$BAHAN"/ringkasan_windows*.txt; do [[ -f "$f" ]] && cp "$f" "$D/"; done   # ringkasan rekaman normal (Bab 5)
for f in "$BAHAN"/flow_*.txt; do [[ -f "$f" ]] && cp "$f" "$D/"; done   # keluaran 11_lihat_flow.sh (Tabel 3.2)
[[ -d "$LAB/baseline" ]]       && cp -r "$LAB/baseline" "$D/"
[[ -d "$LAB/ukur_k" ]]         && cp -r "$LAB/ukur_k" "$D/"
[[ -d "$LAB/uji_coba" ]]       && cp -r "$LAB/uji_coba" "$D/"
[[ -d "$HASIL" ]]              && cp -r "$HASIL" "$D/"
[[ -d "$LAB/analisis_final" ]] && cp -r "$LAB/analisis_final" "$D/"
[[ -d "$LAB/screenshot" ]]     && cp -r "$LAB/screenshot" "$D/"
[[ -d "$LAB/log" ]]            && cp -r "$LAB/log" "$D/"            # log terminal setiap langkah (panduan Bab 6-10)
tar -czf "$LAB/$NAMA.tar.gz" -C "$TMP" "$NAMA"
rm -rf "$TMP"
hijau "[✓] Berkas siap diunggah: $LAB/$NAMA.tar.gz ($(du -h "$LAB/$NAMA.tar.gz" | cut -f1))"
