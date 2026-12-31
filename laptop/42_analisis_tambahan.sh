#!/usr/bin/env bash
# =====================================================================
# 42_analisis_tambahan.sh - [LAPTOP] analisis tambahan Bab III (repositori v1.2).
#   bash 42_analisis_tambahan.sh
# Menjalankan analisis_tambahan.py: uji Fisher, Kruskal-Wallis per beban, ANOVA ART,
# korelasi Spearman, waktu packet drop, CPU host, ringkasan 9 pengujian verifikasi,
# dan ukuran buffer AF_PACKET. Butuh hasil 40_analisis.sh (analisis_final) dan SciPy.
# =====================================================================
source "$(dirname "$0")/lib_umum.sh"
python3 -c "import scipy" 2>/dev/null || gagal "SciPy belum terpasang: sudo pacman -S python-scipy"
[[ -f "$LAB/analisis_final/hasil_per_pengujian.csv" ]] || gagal "jalankan 40_analisis.sh terlebih dahulu"
ARG_VERIF=()
[[ -d "$LAB/verifikasi" ]] && ARG_VERIF=(--verifikasi "$LAB/verifikasi")
python3 "$DIR_SKRIP/analisis_tambahan.py" --hasil "$HASIL" "${ARG_VERIF[@]}" --label "$LABEL_CSV" \
  --csv "$LAB/analisis_final/hasil_per_pengujian.csv" --keluaran "$LAB/analisis_tambahan"
