#!/usr/bin/env bash
# =====================================================================
# 12_siapkan_bahan_uji.sh - [LAPTOP] menyusun PCAP uji berlabel, PCAP beban latar,
# PCAP acuan, dan berkas label (Tabel 2.8 kegiatan 1). VM harus menyala (untuk MAC).
#
# Hasil di $BAHAN:
#   pcap_uji_berlabel.pcap  label_flow.csv  pcap_beban_latar.pcap
#   acuan_cobaltstrike.pcap acuan_asyncrat.pcap  ringkasan_bahan.txt
# Pembagian alamat IP setelah ditulis ulang (agar label mudah dikenali):
#   Cobalt Strike salinan ke-i  -> 10.i.x.x        (i = 1..99)
#   AsyncRAT salinan ke-i       -> 10.(100+i).x.x
#   trafik normal Linux berlabel   -> 10.201.x.x  (kelas normal_linux)
#   trafik normal Windows berlabel -> 10.202.x.x  (kelas normal_windows)
# Trafik beban latar = rekaman Linux kedua + rekaman Windows kedua (alamat asli).
#
# Catatan penyiapan (dilaporkan di BAB II/III skripsi):
#   - kelas normal berlabel hanya memuat flow IPv4 ke TCP port 443 (label ditentukan dari alamat IPv4)
#   - setiap flow berlabel dipotong sampai MAKS_PAKET_PER_FLOW paket pertama (config.env), karena JA4
#     dihitung dari Client Hello di awal flow; PCAP berlabel jadi kecil dan tidak mengubah tingkat beban
#   - frame TCP keluar yang lebih besar dari MTU (rekaman Windows, offload tidak bisa dimatikan) dipecah
#     kembali menjadi segmen <= 1.500 bita oleh pecah_segmen.py; sisa paket > MTU dipotong (--mtu-trunc)
# =====================================================================
source "$(dirname "$0")/lib_umum.sh"
wajib_ada tshark tcprewrite mergecap capinfos editcap python3
for v in CS_ACUAN_C2 CS_UJI_C2 AR_ACUAN_C2 AR_UJI_C2; do wajib_isi "$v"; done
for f in "$CS_ACUAN_PCAP" "$CS_UJI_PCAP" "$AR_ACUAN_PCAP" "$AR_UJI_PCAP" "$NORMAL1_PCAP" "$NORMAL2_PCAP" \
         "$NORMALWIN1_PCAP" "$NORMALWIN2_PCAP"; do
  [[ -f "$f" ]] || gagal "berkas tidak ditemukan: $f"
done

MAC_VM="$(ssh_vm "cat /sys/class/net/$VM_IF/address")" || gagal "tidak bisa membaca MAC VM (VM menyala? SSH siap?)"
info "MAC adapter 2 VM: $MAC_VM (semua paket uji diarahkan ke MAC ini)"

KERJA="$BAHAN/kerja"; rm -rf "$KERJA"; mkdir -p "$KERJA"

filter_c2() {  # "ip:port ip:port" -> filter tampilan tshark
  local f="" x ip port
  for x in $1; do ip="${x%:*}"; port="${x##*:}"
    f+="${f:+ || }(ip.addr==$ip && tcp.port==$port)"; done
  echo "$f"
}
decode_as() {  # port non-443 dari daftar C2 -> argumen -d
  local x port
  for x in $1; do port="${x##*:}"; [[ "$port" != "443" ]] && echo "-d tcp.port==$port,tls"; done
}
hitung_ch() {  # jumlah flow (4-tuple unik) yang memuat TLS Client Hello
  # shellcheck disable=SC2046
  tshark -r "$1" $2 -Y "tls.handshake.type == 1" -T fields -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport \
    2>/dev/null | sort -u | wc -l
}
cek_linktype() {
  capinfos -E "$1" | grep -q "Ethernet" || gagal "$1 bukan rekaman Ethernet. Rekam ulang pada antarmuka tertentu (bukan 'any')."
}

ambil_c2() {  # ambil_c2 <pcap_masuk> <daftar_c2> <pcap_keluar>
  tshark -r "$1" -Y "$(filter_c2 "$2")" -w "$3" -F pcap 2>/dev/null
}

gandakan() {  # gandakan <pcap_c2> <basis_oktet> <nama> <daftar_c2>
  local masuk="$1" basis="$2" nama="$3" c2="$4" n salinan i
  # shellcheck disable=SC2046
  n="$(hitung_ch "$masuk" "$(decode_as "$c2")")"
  if [[ "$n" -eq 0 ]]; then merah "[x] $nama: tidak ada flow TLS ke C2 ($c2). Cek IP:port dengan 11_lihat_flow.sh" >&2; return 1; fi
  salinan=$(( (JUMLAH_FLOW_MIN + n - 1) / n ))
  if [[ "$salinan" -gt 99 ]]; then merah "[x] $nama: flow terlalu sedikit ($n)" >&2; return 1; fi
  info "$nama: $n flow TLS per salinan -> $salinan salinan" >&2
  for i in $(seq 1 "$salinan"); do
    tcprewrite --infile="$masuk" --outfile="$KERJA/${nama}_$(printf %02d "$i").pcap" \
      --pnat="0.0.0.0/0:10.$((basis + i)).0.0/16" --enet-dmac="$MAC_VM,$MAC_VM" \
      --mtu=1500 --mtu-trunc --fixcsum
  done
  echo "$n $salinan"
}

MAKS="${MAKS_PAKET_PER_FLOW:-40}"
potong() {  # potong <masuk> <keluar>: simpan MAKS paket pertama tiap flow (MAKS=0 berarti tidak dipotong)
  # selalu lewat potong_flow.py agar padding Ethernet dibuang sebelum tcprewrite
  python3 "$DIR_SKRIP/potong_flow.py" "$1" "$2" "$MAKS" > /dev/null || gagal "gagal memotong flow pada $1"
}
saring() {  # saring <masuk> <keluar> <filter>: pcap/pcapng -> pcap klasik dengan filter tampilan
  tshark -r "$1" -Y "$3" -F pcap -w "$2" 2>/dev/null || gagal "gagal membaca $1"
}
besar_mtu() {  # jumlah paket yang lebih besar dari 1514 bita (tanda offloading aktif saat merekam)
  tshark -r "$1" -Y "frame.len > 1514" -T fields -e frame.number 2>/dev/null | wc -l
}

info "0) Menyaring rekaman normal: kelas berlabel = IPv4 TCP 443, beban latar = TCP 443"
saring "$NORMAL1_PCAP"    "$KERJA/linux1.pcap" "ip && tcp.port == 443"
saring "$NORMALWIN1_PCAP" "$KERJA/win1.pcap"   "ip && tcp.port == 443"
saring "$NORMAL2_PCAP"    "$KERJA/linux2.pcap" "tcp.port == 443"
saring "$NORMALWIN2_PCAP" "$KERJA/win2.pcap"   "tcp.port == 443"
for f in "$CS_UJI_PCAP" "$AR_UJI_PCAP" "$KERJA/linux1.pcap" "$KERJA/linux2.pcap" "$KERJA/win1.pcap" "$KERJA/win2.pcap"; do
  cek_linktype "$f"; done
# Di Windows, Npcap merekam paket keluar sebelum dipecah oleh offload (LSO/USO), sehingga ada frame
# yang jauh lebih besar dari MTU. Frame itu dipecah kembali menjadi segmen <= 1.500 bita seperti yang
# benar-benar terkirim di jaringan (pecah_segmen.py), agar Client Hello tidak terpotong.
for f in linux1 win1 linux2 win2; do
  hasil="$(python3 "$DIR_SKRIP/pecah_segmen.py" "$KERJA/$f.pcap" "$KERJA/${f}_seg.pcap")" \
    || gagal "gagal memecah frame besar pada $f"
  mv -f "$KERJA/${f}_seg.pcap" "$KERJA/$f.pcap"
  read -r _ nbesar nseg _ nnol <<< "$hasil"
  info "   $f: $nbesar frame lebih besar dari MTU dipecah menjadi $nseg segmen; ${nnol:-0} frame berpanjang IP 0 diperbaiki"
done
CH_LINUX="$(hitung_ch "$KERJA/linux1.pcap" "")"; CH_WIN="$(hitung_ch "$KERJA/win1.pcap" "")"
for f in linux1 win1 linux2 win2; do
  nb="$(besar_mtu "$KERJA/$f.pcap")"; nt="$(capinfos -c -M "$KERJA/$f.pcap" | awk -F: '/Number of packets/ {gsub(/ /,"",$2); print $2}')"
  info "   $f: $nt paket, $nb di antaranya lebih besar dari MTU"
  if [[ "$nt" -gt 0 && $(( nb * 100 / nt )) -ge 5 ]]; then
    kuning "[!] $f: lebih dari 5% paket melebihi MTU. Offloading kemungkinan aktif saat merekam."
    kuning "    Paket itu akan dipotong. Pemeriksaan Client Hello di langkah 6 menentukan apakah rekaman masih layak."
  fi
done

info "1) Mengambil flow C2 dari sampel acuan dan sampel uji"
ambil_c2 "$CS_ACUAN_PCAP" "$CS_ACUAN_C2" "$BAHAN/acuan_cobaltstrike.pcap"
ambil_c2 "$AR_ACUAN_PCAP" "$AR_ACUAN_C2" "$BAHAN/acuan_asyncrat.pcap"
ambil_c2 "$CS_UJI_PCAP"   "$CS_UJI_C2"   "$KERJA/uji_cs_utuh.pcap"
ambil_c2 "$AR_UJI_PCAP"   "$AR_UJI_C2"   "$KERJA/uji_ar_utuh.pcap"
potong "$KERJA/uji_cs_utuh.pcap" "$KERJA/uji_cs.pcap"
potong "$KERJA/uji_ar_utuh.pcap" "$KERJA/uji_ar.pcap"

info "2) Menggandakan flow positif sampai minimal $JUMLAH_FLOW_MIN flow per keluarga"
read -r N_CS S_CS < <(gandakan "$KERJA/uji_cs.pcap" 0 cs "$CS_UJI_C2") || true
[[ "${S_CS:-}" =~ ^[0-9]+$ ]] || gagal "penggandaan Cobalt Strike gagal (lihat pesan di atas)"
read -r N_AR S_AR < <(gandakan "$KERJA/uji_ar.pcap" 100 ar "$AR_UJI_C2") || true
[[ "${S_AR:-}" =~ ^[0-9]+$ ]] || gagal "penggandaan AsyncRAT gagal (lihat pesan di atas)"

info "3) Trafik normal berlabel: Linux -> 10.201.x.x, Windows -> 10.202.x.x"
potong "$KERJA/linux1.pcap" "$KERJA/linux1_potong.pcap"
potong "$KERJA/win1.pcap"   "$KERJA/win1_potong.pcap"
tcprewrite --infile="$KERJA/linux1_potong.pcap" --outfile="$KERJA/zz_normal_linux.pcap" \
  --pnat="0.0.0.0/0:10.201.0.0/16" --enet-dmac="$MAC_VM,$MAC_VM" --mtu=1500 --mtu-trunc --fixcsum
tcprewrite --infile="$KERJA/win1_potong.pcap" --outfile="$KERJA/zz_normal_windows.pcap" \
  --pnat="0.0.0.0/0:10.202.0.0/16" --enet-dmac="$MAC_VM,$MAC_VM" --mtu=1500 --mtu-trunc --fixcsum

info "4) Menggabungkan menjadi PCAP uji berlabel (berurutan, tanpa interleaving)"
mergecap -a -F pcap -w "$PCAP_BERLABEL" "$KERJA"/cs_*.pcap "$KERJA"/ar_*.pcap \
  "$KERJA/zz_normal_linux.pcap" "$KERJA/zz_normal_windows.pcap"

info "5) PCAP beban latar (rekaman kedua Linux + Windows) diarahkan ke MAC VM"
mergecap -a -F pcap -w "$KERJA/latar_gabung_mentah.pcap" "$KERJA/linux2.pcap" "$KERJA/win2.pcap"
python3 "$DIR_SKRIP/potong_flow.py" "$KERJA/latar_gabung_mentah.pcap" "$KERJA/latar_gabung.pcap" 0 > /dev/null \
  || gagal "gagal membersihkan padding pada PCAP beban latar"
tcprewrite --infile="$KERJA/latar_gabung.pcap" --outfile="$PCAP_LATAR" --enet-dmac="$MAC_VM,$MAC_VM" \
  --mtu=1500 --mtu-trunc --fixcsum

info "6) Membuat berkas label per flow"
DA_SEMUA="$(decode_as "$CS_UJI_C2 $AR_UJI_C2")"
# shellcheck disable=SC2086
tshark -r "$PCAP_BERLABEL" $DA_SEMUA -Y "tls.handshake.type == 1" -T fields -E separator=/t \
  -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e tls.handshake.ja4 2>/dev/null > "$KERJA/ch.csv"
python3 - "$KERJA/ch.csv" "$LABEL_CSV" "$JUMLAH_FLOW_MIN" "$CH_LINUX" "$CH_WIN" <<'PY'
import csv, sys
masuk, keluar, minimum = sys.argv[1], sys.argv[2], int(sys.argv[3])
asal = {"normal_linux": int(sys.argv[4]), "normal_windows": int(sys.argv[5])}
def kelas(ip):
    o = int(ip.split(".")[1])
    if 1 <= o <= 99: return "cobaltstrike"
    if 101 <= o <= 199: return "asyncrat"
    if o == 201: return "normal_linux"
    if o == 202: return "normal_windows"
    return None
lihat, baris = set(), []
for r in csv.reader(open(masuk), delimiter="\t"):
    if len(r) < 4 or not r[0]: continue
    src, sp, dst, dp = r[0].split(",")[0], r[1], r[2].split(",")[0], r[3]
    k = "|".join(sorted([f"{src}:{sp}", f"{dst}:{dp}"]))
    if k in lihat: continue
    lihat.add(k)
    c = kelas(src)
    if c: baris.append([c, src, sp, dst, dp, r[4] if len(r) > 4 else ""])
with open(keluar, "w", newline="") as f:
    w = csv.writer(f); w.writerow(["kelas", "src_ip", "src_port", "dst_ip", "dst_port", "ja4_tshark"]); w.writerows(baris)
hit = {}
for b in baris: hit[b[0]] = hit.get(b[0], 0) + 1
print("[i] jumlah flow berlabel:", hit)
kurang = [k for k in ("cobaltstrike", "asyncrat", "normal_linux", "normal_windows") if hit.get(k, 0) < minimum]
# Client Hello yang hilang karena paket dipotong di MTU (offloading aktif saat merekam)
rusak = []
for k, n0 in asal.items():
    n1 = hit.get(k, 0)
    print(f"[i] {k}: {n1} dari {n0} flow Client Hello tetap utuh setelah penyiapan")
    if n0 and n1 < 0.95 * n0:
        rusak.append(k)
if rusak:
    print(f"[x] lebih dari 5% Client Hello pada {rusak} rusak karena paket melebihi MTU.")
    print("    Rekam ulang rekaman pertama kelas itu dengan offloading dimatikan (lihat panduan Bab 5).")
    sys.exit(1)
if kurang:
    print(f"[x] kelas berikut kurang dari {minimum} flow IPv4: {kurang}.")
    print("    Untuk kelas normal: rekam ulang lebih lama/lebih banyak situs. Jika jaringan Anda memakai IPv6,")
    print("    matikan IPv6 sementara saat merekam (lihat panduan Bab 5).")
    sys.exit(1)
PY

PAKET="$(capinfos -c -M "$PCAP_BERLABEL" | awk -F: '/Number of packets/ {gsub(/ /,"",$2); print $2}')"
BITA="$(capinfos -d -M "$PCAP_BERLABEL" | awk -F: '/Data size/ {gsub(/[^0-9]/,"",$2); print $2}')"
LAJU="$(python3 -c "import math,sys; print(max(1, math.ceil(int(sys.argv[1])*8/1e6/30)))" "$BITA")"
{
  echo "Ringkasan bahan uji ($(date '+%Y-%m-%d %H:%M'))"
  echo "MAC VM tujuan            : $MAC_VM"
  echo "Cobalt Strike (uji)      : $N_CS flow x $S_CS salinan"
  echo "AsyncRAT (uji)           : $N_AR flow x $S_AR salinan"
  echo "Jumlah flow berlabel     : $(tail -n +2 "$LABEL_CSV" | cut -d, -f1 | sort | uniq -c | tr '\n' ' ')"
  echo "Paket per flow berlabel  : paling banyak $MAKS paket pertama (0 = tidak dipotong)"
  echo "Client Hello normal asal : Linux $CH_LINUX flow, Windows $CH_WIN flow (IPv4, TCP 443)"
  echo "PCAP berlabel            : $PAKET paket, $BITA bita"
  echo "PCAP beban latar         : $(capinfos -c -M "$PCAP_LATAR" | awk -F: '/Number of packets/ {print $2}') paket"
  echo "Saran LAJU_BERLABEL_MBPS : $LAJU  (PCAP berlabel selesai sekitar 30 detik)"
} | tee "$BAHAN/ringkasan_bahan.txt"
hijau "[✓] Isi di config.env:  PAKET_BERLABEL=\"$PAKET\"   LAJU_BERLABEL_MBPS=\"$LAJU\""
