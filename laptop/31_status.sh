#!/usr/bin/env bash
# 31_status.sh - [LAPTOP] melihat kemajuan pengujian dan pengujian yang perlu diulang.
source "$(dirname "$0")/lib_umum.sh"
[[ -d "$HASIL" ]] || gagal "belum ada hasil"
python3 "$DIR_SKRIP/analisis.py" --hasil "$HASIL" --label "$LABEL_CSV" --baseline "$LAB/baseline" \
        --keluaran "$LAB/analisis_sementara" | head -30
echo "Pengujian tidak valid diulang dengan: bash 30_jalankan_pengujian.sh --ulang <KODE> <ULANGAN>"
