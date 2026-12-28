#!/usr/bin/env bash
# =====================================================================
# 10_rekam_normal.sh - [LAPTOP] merekam trafik HTTPS normal dari laptop sendiri.
#   bash 10_rekam_normal.sh 1 <antarmuka_internet> <menit>   -> rekaman pertama (kelas negatif)
#   bash 10_rekam_normal.sh 2 <antarmuka_internet> <menit>   -> rekaman kedua (beban latar)
# Contoh: bash 10_rekam_normal.sh 1 wlan0 10
# Selama merekam: buka situs dari Daftar A (rekaman 1) atau Daftar B (rekaman 2) panduan Bab 5
# di Brave dan Chromium (jendela privat), dan jalankan 10b_curl_normal.sh di terminal lain.
# JANGAN login ke akun pribadi.
# =====================================================================
source "$(dirname "$0")/lib_umum.sh"
wajib_ada dumpcap capinfos tshark
NO="${1:?nomor rekaman 1 atau 2}"; IF="${2:?antarmuka internet, cek: ip -br link}"; MENIT="${3:?lama dalam menit}"
mkdir -p "$BAHAN"
OUT="$BAHAN/normal_rekaman${NO}.pcap"
# dumpcap baru (4.4+) memakai -F pcap; versi lama memakai -P. Pilih otomatis.
if dumpcap -h 2>&1 | grep -q -- '-F <'; then FORMAT=(-F pcap); else FORMAT=(-P); fi

# Offloading (TSO/GSO/GRO) membuat paket yang terekam lebih besar dari MTU, sehingga Client Hello
# bisa terpotong saat penyiapan bahan uji. Matikan selama merekam, kembalikan setelah selesai.
FITUR=(tcp-segmentation-offload generic-segmentation-offload generic-receive-offload)
SINGKAT=(tso gso gro)
AWAL=()
for f in "${FITUR[@]}"; do
  AWAL+=("$(ethtool -k "$IF" 2>/dev/null | awk -v f="$f:" '$1==f {print $2}')")
done
kembalikan() {
  local i
  for i in 0 1 2; do
    [[ "${AWAL[$i]:-}" == "on" ]] && sudo ethtool -K "$IF" "${SINGKAT[$i]}" on 2>/dev/null || true
  done
}
trap kembalikan EXIT
if command -v ethtool >/dev/null 2>&1; then
  for f in "${SINGKAT[@]}"; do sudo ethtool -K "$IF" "$f" off 2>/dev/null || true; done
  info "offloading $IF selama merekam: $(ethtool -k "$IF" | grep -E "^(tcp-segmentation|generic-segmentation|generic-receive)-offload" | tr -s ' ' | tr '\n' ';')"
else
  kuning "[!] ethtool belum terpasang (sudo pacman -S ethtool). Rekaman tetap berjalan, tetapi paket bisa lebih besar dari MTU."
fi

info "Merekam TCP port 443 di $IF selama $MENIT menit -> $OUT"
# dumpcap melepas hak root kecuali hak menangkap paket, sehingga tidak bisa menulis langsung ke
# folder milik pengguna (Permission denied). Rekam dulu ke /tmp, lalu pindahkan ke folder bahan.
TMP_OUT="/tmp/normal_rekaman${NO}_$$.pcap"
sudo rm -f "$TMP_OUT"
sudo dumpcap -i "$IF" -f "tcp port 443" -a "duration:$((MENIT*60))" "${FORMAT[@]}" -w "$TMP_OUT"
sudo chown "$(id -un):$(id -gn)" "$TMP_OUT"
mv -f "$TMP_OUT" "$OUT"
info "rekaman dipindahkan ke $OUT"
RINGKAS="$BAHAN/ringkasan_rekaman${NO}.txt"
{
echo "Rekaman Linux $NO, antarmuka $IF, $MENIT menit, $(date '+%Y-%m-%d %H:%M')"
capinfos -c -d -u -E "$OUT"
BESAR="$(tshark -r "$OUT" -Y "frame.len > 1514" -T fields -e frame.number 2>/dev/null | wc -l)"
CH="$(tshark -r "$OUT" -Y "ip && tls.handshake.type == 1" -T fields -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport 2>/dev/null | sort -u | wc -l)"
CH6="$(tshark -r "$OUT" -Y "ipv6 && tls.handshake.type == 1" -T fields -e ipv6.src -e tcp.srcport -e ipv6.dst -e tcp.dstport 2>/dev/null | sort -u | wc -l)"
info "paket lebih besar dari MTU: $BESAR (sebaiknya 0 atau sangat sedikit)"
info "flow TLS IPv6 (Client Hello): $CH6 (sebaiknya 0 karena IPv6 dimatikan saat merekam)"
if [[ "$NO" != "1" ]]; then
  info "flow TLS IPv4 (Client Hello): $CH (rekaman kedua menjadi beban latar, tidak ada batas minimal)"
elif [[ "$CH" -ge "$JUMLAH_FLOW_MIN" ]]; then
  hijau "[✓] flow TLS IPv4 (Client Hello): $CH (minimal $JUMLAH_FLOW_MIN)"
else
  kuning "[!] flow TLS IPv4 (Client Hello) baru $CH, kurang dari $JUMLAH_FLOW_MIN. Rekam ulang lebih lama atau buka lebih banyak situs."
  kuning "    Pastikan IPv6 sudah dimatikan sementara (panduan Bab 5)."
fi
} 2>&1 | tee "$RINGKAS"
info "ringkasan tersimpan: $RINGKAS"
