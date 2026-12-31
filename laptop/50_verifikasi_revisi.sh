#!/usr/bin/env bash
# =====================================================================
# 50_verifikasi_revisi.sh - [LAPTOP] pengujian verifikasi untuk revisi skripsi.
#
#   bash 50_verifikasi_revisi.sh info   -> versi perangkat lunak + pengaturan AF_PACKET (tanpa trafik, +-2 menit)
#   bash 50_verifikasi_revisi.sh uji    -> 9 pengujian verifikasi (+-45 menit termasuk menunggu suhu)
#   bash 50_verifikasi_revisi.sh kemas  -> kemas hasil verifikasi (TANPA berkas .pcap) untuk dikirim
#   bash 50_verifikasi_revisi.sh buffer -> ukuran buffer AF_PACKET pada 1, 2, dan 4 worker thread (tanpa trafik, +-1 menit)
#
# Skenario: S4 (1 thread, 100% K), S11 (4 thread, 75% K), S12 (4 thread, 100% K), masing-masing 3 kali.
# Prosedur trafik SAMA dengan 60 pengujian utama (fungsi jalankan_satu_uji). Tambahannya di VM:
#   mpstat -P ALL per detik, /proc/interrupts dan /proc/softirqs sebelum-sesudah,
#   dan rekaman Client Hello TLS yang sampai ke antarmuka VM.
# Hasil disimpan di ~/lab/verifikasi, TERPISAH dari ~/lab/hasil (60 pengujian utama tidak berubah).
# Aman dihentikan dengan Ctrl+C di sela pengujian; jalankan lagi untuk melanjutkan.
# =====================================================================
source "$(dirname "$0")/lib_umum.sh"
source "$(dirname "$0")/lib_uji.sh"
VERIF="$LAB/verifikasi"
VM_VERIF="/home/$VM_USER/lab/verif"
mkdir -p "$VERIF"

pasang_pembantu() { ke_vm "$DIR_SKRIP/../vm/verif_vm.sh" "lab/verif_vm.sh"; }

tunggu_dingin() {
  local acuan="$HASIL/suhu_acuan.txt" s target t0
  [[ -f "$acuan" ]] || { mkdir -p "$HASIL"; suhu_cpu > "$acuan"; }
  target=$(( $(cat "$acuan") + TOLERANSI_SUHU )); t0=$(date +%s)
  while true; do
    s="$(suhu_cpu)"
    [[ "$s" -le "$target" ]] && break
    if (( $(date +%s) - t0 > 900 )); then kuning "[!] 15 menit belum turun ke $target °C (sekarang $s). Lanjut dan dicatat."; break; fi
    printf "\r    menunggu suhu turun: %s °C -> target <= %s °C   " "$s" "$target"; sleep 10
  done
  echo
}

ringkas_ch() {   # daftar Client Hello yang terekam di VM -> TSV (butuh tshark di laptop)
  local OUT="$1"
  [[ -f "$OUT/vm_verif/client_hello.pcap" ]] || { kuning "[!] client_hello.pcap tidak ada di $OUT"; return 0; }
  if command -v tshark >/dev/null 2>&1; then
    tshark -r "$OUT/vm_verif/client_hello.pcap" -Y "tls.handshake.type == 1" -T fields \
      -e frame.time_relative -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e tls.handshake.ja4 \
      > "$OUT/client_hello.tsv" 2>/dev/null || true
    info "Client Hello terekam di VM: $(wc -l < "$OUT/client_hello.tsv") paket"
  else
    kuning "[!] tshark tidak ada; client_hello.tsv tidak dibuat (pcap tetap disimpan)"
  fi
}

case "${1:-}" in
  info)
    pasang_pembantu
    # perintah versi sering keluar dengan kode bukan nol (SIGPIPE dari head/grep); jangan hentikan skrip karenanya
    set +e +o pipefail
    {
      echo "### LAPTOP"; uname -r
      tcpreplay --version 2>&1 | grep -m1 -i "version"
      mpstat -V 2>&1 | grep -m1 -i "version"
      tshark --version 2>/dev/null | grep -m1 -i "tshark" || echo "tshark: tidak ada"
      echo "VirtualBox $(VBoxManage --version 2>/dev/null)"
      echo; echo "### VM"; ssh_vm "bash ~/lab/verif_vm.sh versi"
      echo; echo "### AF_PACKET (Suricata dijalankan 15 detik tanpa trafik)"
      ssh_vm "bash ~/lab/verif_vm.sh afp_info $VM_VERIF/afp_info"
    } 2>&1 | tee "$VERIF/info_versi.txt"
    set -e -o pipefail
    hijau "[✓] tersimpan di $VERIF/info_versi.txt"
    echo "    Catat juga versi Npcap di Windows: Settings > Apps > Installed apps > Npcap."
    ;;

  uji)
    wajib_ada tcpreplay ssh scp python3 mpstat
    wajib_isi K_MBPS; wajib_isi LAJU_BERLABEL_MBPS; wajib_isi PAKET_BERLABEL
    [[ -f "$PCAP_BERLABEL" && -f "$PCAP_LATAR" && -f "$LABEL_CSV" ]] || gagal "bahan uji belum lengkap"
    pasang_pembantu
    URUT=0
    for U in 1 2 3; do
      for SK in "S4 1 100" "S11 4 75" "S12 4 100"; do
        read -r KODE T BEBAN <<< "$SK"
        URUT=$((URUT + 1))
        OUT="$VERIF/${KODE}_v${U}"
        if [[ -f "$OUT/meta.json" && -f "$OUT/vm_verif/mpstat_vm.txt" ]]; then
          info "lewati ${KODE}_v${U} (sudah ada)"; continue
        fi
        LAJU=$(python3 -c "print(round($K_MBPS*$BEBAN/100,3))")
        echo; info "[$URUT/9] $KODE verifikasi ke-$U: $T thread, beban $BEBAN% K = $LAJU Mbps"
        tunggu_dingin
        ssh_vm "bash ~/lab/verif_vm.sh ukur_mulai $VM_VERIF/${KODE}_v${U}" > /dev/null
        jalankan_satu_uji "$OUT" "$KODE" "$U" "$URUT" "$T" "$BEBAN" "$LAJU" "$DURASI_LATAR" ya
        ssh_vm "bash ~/lab/verif_vm.sh ukur_berhenti $VM_VERIF/${KODE}_v${U}" > "$OUT/vm_verif_berhenti.txt" 2>&1 || true
        dari_vm "$VM_VERIF/${KODE}_v${U}" "$OUT/vm_verif" || kuning "[!] gagal menyalin data verifikasi dari VM"
        ringkas_satu "$OUT"
        ringkas_ch "$OUT"
        grep -i "dropped by kernel" "$OUT/vm_verif/tcpdump.txt" 2>/dev/null || true
      done
    done
    hijau "[✓] 9 pengujian verifikasi selesai. Lanjutkan: bash 50_verifikasi_revisi.sh kemas"
    ;;

  buffer)
    pasang_pembantu
    set +e +o pipefail
    for T in 1 2 4; do
      info "Suricata $T worker thread (15 detik, tanpa trafik)"
      ssh_vm "bash ~/lab/verif_vm.sh afp_info $VM_VERIF/afp_info_${T}t $T" > "$VERIF/buffer_${T}t.txt" 2>&1
      echo "    $(grep -m1 'rx ring params' "$VERIF/buffer_${T}t.txt" | sed 's/^.*rx ring params/rx ring params/')"
    done
    set -e -o pipefail
    hijau "[✓] tersimpan di $VERIF/buffer_1t.txt, buffer_2t.txt, buffer_4t.txt"
    ;;

  kemas)
    NAMA="verifikasi_revisi_$(date +%Y%m%d_%H%M).tar.gz"
    tar -czf "$LAB/$NAMA" -C "$LAB" --exclude="*.pcap" verifikasi
    hijau "[✓] $LAB/$NAMA  ($(du -h "$LAB/$NAMA" | cut -f1))"
    echo "    Berkas .pcap sengaja tidak ikut (berisi potongan trafik malware). Kirim berkas .tar.gz ini ke Claude."
    ;;

  *)
    sed -n '2,15p' "$0"; exit 1 ;;
esac
