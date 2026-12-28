#!/usr/bin/env bash
# =====================================================================
# 11_lihat_flow.sh - [LAPTOP] membantu mencocokkan IP:port C2 dari catatan IOC
# di halaman Malware-Traffic-Analysis.net dengan isi PCAP.
#   bash 11_lihat_flow.sh <berkas.pcap> [port_tls_tambahan ...]
# Contoh: bash 11_lihat_flow.sh ~/lab/bahan/mta/2024-01-09-AsyncRAT-infection-traffic.pcap 8808
# =====================================================================
source "$(dirname "$0")/lib_umum.sh"
wajib_ada tshark
P="${1:?berkas pcap}"; shift || true
DA=(); for port in "$@"; do DA+=(-d "tcp.port==$port,tls"); done
echo "== 15 percakapan TCP terbesar (cari IP:port C2 dari catatan IOC) =="
tshark -r "$P" -q -z conv,tcp 2>/dev/null | head -22
echo
echo "== Tujuan TLS Client Hello: jumlah | IP tujuan | port | SNI | JA4 =="
tshark -r "$P" "${DA[@]}" -Y "tls.handshake.type == 1" -T fields -E separator='|' \
  -e ip.dst -e tcp.dstport -e tls.handshake.extensions_server_name -e tls.handshake.ja4 2>/dev/null \
  | sort | uniq -c | sort -rn | head -30
