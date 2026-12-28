#!/usr/bin/env bash
# =====================================================================
# 40_analisis.sh - [LAPTOP] analisis akhir 60 pengujian: tabel dan grafik untuk BAB III.
# Hasil di ~/lab/analisis_final/
# =====================================================================
source "$(dirname "$0")/lib_umum.sh"
[[ -d "$HASIL" ]] || gagal "folder hasil belum ada ($HASIL)"
[[ -d "$LAB/baseline" ]] || gagal "nilai dasar belum ada. Jalankan 14_nilai_dasar.sh"
OUTA="$LAB/analisis_final"
python3 "$DIR_SKRIP/analisis.py" --hasil "$HASIL" --label "$LABEL_CSV" --baseline "$LAB/baseline" --keluaran "$OUTA"
echo
ls -1 "$OUTA"
hijau "[✓] Analisis selesai. Buka $OUTA/tabel_untuk_skripsi.txt dan grafik_*.png"
