#!/usr/bin/env bash
# =====================================================================
# 13_rule_ja4.sh - [LAPTOP] mengambil JA4 dari PCAP acuan (dihitung oleh Suricata
# sendiri), menyusun rule ja4.hash, memasangnya di VM, lalu memvalidasi rule
# (Tabel 2.8 kegiatan 2). Jalankan setelah 12_siapkan_bahan_uji.sh.
# =====================================================================
source "$(dirname "$0")/lib_umum.sh"
wajib_ada tshark python3
RULES="$BAHAN/ja4.rules"; : > "$RULES"
SID=1000001
for FAM in cobaltstrike asyncrat; do
  if [[ "$FAM" == "cobaltstrike" ]]; then C2="$CS_ACUAN_C2"; NAMA="Cobalt Strike"; else C2="$AR_ACUAN_C2"; NAMA="AsyncRAT"; fi
  P="$BAHAN/acuan_$FAM.pcap"; [[ -f "$P" ]] || gagal "$P belum ada. Jalankan 12_siapkan_bahan_uji.sh"
  info "[$NAMA] membaca PCAP acuan dengan Suricata (offline, tanpa rule)"
  ssh_vm "mkdir -p ~/lab/offline"
  ke_vm "$P" "lab/offline/acuan_$FAM.pcap"
  ssh_vm "bash ~/lab/suricata_lab.sh offline ~/lab/offline/acuan_$FAM.pcap ~/lab/offline/ja4_$FAM kosong" | tail -1
  ssh_vm "bash ~/lab/suricata_lab.sh ja4 ~/lab/offline/ja4_$FAM" > "$BAHAN/ja4_acuan_$FAM.tsv"
  PORTS=""; for x in $C2; do p="${x##*:}"; [[ "$p" != 443 ]] && PORTS+=" -d tcp.port==$p,tls"; done
  # shellcheck disable=SC2086
  tshark -r "$P" $PORTS -Y "tls.handshake.type == 1" -T fields -e ip.dst -e tcp.dstport -e tls.handshake.ja4 \
    2>/dev/null > "$BAHAN/ja4_acuan_${FAM}_tshark.tsv"
  SID="$(python3 - "$BAHAN/ja4_acuan_$FAM.tsv" "$BAHAN/ja4_acuan_${FAM}_tshark.tsv" "$C2" "$NAMA" "$SID" "$RULES" <<'PY'
import sys, collections
sur, tsh, c2, nama, sid, rules = sys.argv[1], sys.argv[2], sys.argv[3].split(), sys.argv[4], int(sys.argv[5]), sys.argv[6]
c2 = {(x.rsplit(":", 1)[0], x.rsplit(":", 1)[1]) for x in c2}
hit = collections.Counter()
for b in open(sur):
    k = b.rstrip("\n").split("\t")
    if len(k) >= 6 and (k[2], k[3]) in c2 and k[5] != "-":
        hit[k[5]] += 1
ts = collections.Counter()
for b in open(tsh):
    k = b.rstrip("\n").split("\t")
    if len(k) >= 3 and (k[0], k[1]) in c2 and k[2]:
        ts[k[2]] += 1
print(f"    JA4 menurut Suricata : {dict(hit)}", file=sys.stderr)
print(f"    JA4 menurut tshark   : {dict(ts)}", file=sys.stderr)
if not hit:
    print(f"[x] {nama}: Suricata tidak menghasilkan JA4 untuk flow C2. Cek IP:port C2 di config.env.", file=sys.stderr)
    sys.exit(1)
if set(hit) != set(ts):
    print("[!] JA4 Suricata dan tshark berbeda. Catat untuk dibahas; rule tetap memakai JA4 dari Suricata.", file=sys.stderr)
with open(rules, "a") as f:
    for ja4, n in hit.most_common():
        f.write(f'alert tls any any -> any any (msg:"JA4 {nama}"; ja4.hash; content:"{ja4}"; sid:{sid}; rev:1;)\n')
        sid += 1
print(sid)
PY
)" || gagal "penyusunan rule $NAMA gagal"
done
echo; info "Rule yang disusun ($RULES):"; cat "$RULES"
ke_vm "$RULES" "lab/ja4.rules"
ssh_vm "sudo cp ~/lab/ja4.rules /etc/suricata/rules/ja4.rules"

echo; info "Validasi 1: uji konfigurasi Suricata (suricata -T) dengan rule ini"
ssh_vm "bash ~/lab/suricata_lab.sh cek 4" 2>&1 | tail -4
echo; info "Validasi 2: rule harus menghasilkan alert pada PCAP acuan"
OK=1
for FAM in cobaltstrike asyncrat; do
  ssh_vm "bash ~/lab/suricata_lab.sh offline ~/lab/offline/acuan_$FAM.pcap ~/lab/offline/valid_$FAM" >/dev/null
  N="$(ssh_vm "cat ~/lab/offline/valid_$FAM/fast.log 2>/dev/null | wc -l")"
  echo "    $FAM: $N alert"; [[ "$N" -gt 0 ]] || OK=0
done
ssh_vm "head -3 ~/lab/offline/valid_cobaltstrike/fast.log ~/lab/offline/valid_asyncrat/fast.log"
if [[ "$OK" == 1 ]]; then hijau "[✓] Rule VALID (screenshot tampilan ini untuk skripsi)"; else merah "[x] Rule BELUM valid. Lihat bagian pemecahan masalah di panduan."; exit 1; fi
