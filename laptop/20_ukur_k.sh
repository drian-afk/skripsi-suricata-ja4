#!/usr/bin/env bash
# =====================================================================
# 20_ukur_k.sh - [LAPTOP] mengukur K (kapasitas jaringan pengujian).
# Trafik beban latar dikirim 20 detik per laju, dari laju tinggi ke rendah,
# TANPA Suricata berjalan, sehingga K hanya menggambarkan batas jaringan virtual.
# K = laju tertinggi yang (i) PHV <= 0,1% (paket terkirim P dibanding rx_packets
# adapter 2 VM, Persamaan 3), (ii) laju aktual dalam +-5% target, dan
# (iii) tanpa paket gagal kirim. CPU host (mpstat) ikut dicatat.
#
#   bash 20_ukur_k.sh                      -> pakai daftar laju bawaan
#   bash 20_ukur_k.sh 900 850 800 750      -> daftar laju sendiri (Mbps, urut turun)
# =====================================================================
source "$(dirname "$0")/lib_umum.sh"
source "$(dirname "$0")/lib_uji.sh"
wajib_ada tcpreplay ssh scp python3 mpstat
ssh_vm "pgrep -x Suricata-Main >/dev/null || pgrep -x suricata >/dev/null" && gagal "Suricata masih berjalan di VM. K harus diukur tanpa Suricata: ssh ke VM lalu sudo pkill suricata"
[[ -f "$PCAP_LATAR" ]] || gagal "PCAP beban latar belum ada ($PCAP_LATAR). Jalankan 12_siapkan_bahan_uji.sh dulu."

DAFTAR=("$@")
[[ ${#DAFTAR[@]} -eq 0 ]] && DAFTAR=(2000 1500 1200 1000 900 800 700 600 500 400 300 250 200 150 100 50)

OUTK="$LAB/ukur_k"; mkdir -p "$OUTK"
CSV="$OUTK/hasil_ukur_k.csv"
echo "laju_target_mbps,laju_aktual_mbps,selisih_laju_persen,P,N,PHV_persen,cpu_host_maks,gagal_kirim,lolos" > "$CSV"

K=""
for L in "${DAFTAR[@]}"; do
  info "Mengukur laju $L Mbps (20 detik)..."
  jalankan_satu_uji "$OUTK/laju_$L" "K" 1 0 0 0 "$L" 20 tidak
  J="$(ringkas_satu "$OUTK/laju_$L")"
  echo "    $J"
  LOLOS="$(python3 -c "
import json,sys; j=json.loads(sys.argv[1])
ok = j['PHV_persen']==j['PHV_persen'] and j['PHV_persen']<=float(sys.argv[2]) and j['selisih_laju_persen']<=5 and j['gagal_kirim']==0
print('ya' if ok else 'tidak')" "$J" "$BATAS_PHV")"
  python3 -c "
import json,sys; j=json.loads(sys.argv[1])
print(','.join(str(j[k]) for k in ['laju_target','laju_aktual','selisih_laju_persen','P','N','PHV_persen','cpu_host_maks','gagal_kirim'])+','+sys.argv[2])" "$J" "$LOLOS" >> "$CSV"
  if [[ "$LOLOS" == "ya" ]]; then K="$L"; break; fi
  sleep 20
done

echo
column -s, -t < "$CSV" 2>/dev/null || cat "$CSV"
if [[ -n "$K" ]]; then
  hijau "[✓] K = $K Mbps  -> isi K_MBPS=\"$K\" di config.env"
  hijau "    Laju beban: 25%=$(python3 -c "print($K*0.25)") 50%=$(python3 -c "print($K*0.5)") 75%=$(python3 -c "print($K*0.75)") 100%=$K Mbps"
else
  merah "[x] Tidak ada laju yang lolos. Tambahkan laju yang lebih rendah, misalnya: bash 20_ukur_k.sh 40 30 20 10"
fi
echo "Tabel tersimpan di $CSV (screenshot tampilan ini untuk Lampiran)."
