#!/usr/bin/env bash
# =====================================================================
# 14_nilai_dasar.sh - [LAPTOP] DR dan FPR dasar (baseline): PCAP uji berlabel dibaca
# Suricata secara offline tanpa beban. Jalankan setelah 13_rule_ja4.sh.
# =====================================================================
source "$(dirname "$0")/lib_umum.sh"
[[ -f "$PCAP_BERLABEL" && -f "$LABEL_CSV" ]] || gagal "jalankan 12_siapkan_bahan_uji.sh dulu"
ke_vm "$PCAP_BERLABEL" "lab/offline/pcap_uji_berlabel.pcap"
ssh_vm "bash ~/lab/suricata_lab.sh offline ~/lab/offline/pcap_uji_berlabel.pcap ~/lab/offline/baseline"
rm -rf "$LAB/baseline"; dari_vm "/home/$VM_USER/lab/offline/baseline" "$LAB/baseline"
python3 "$DIR_SKRIP/analisis.py" --label "$LABEL_CSV" --baseline "$LAB/baseline" --keluaran "$LAB/baseline/analisis"
echo; info "DR dasar per keluarga (baseline_offline.csv):"
python3 - "$LAB/baseline/analisis/baseline_offline.csv" "$LABEL_CSV" "$BAHAN/ja4.rules" "$BAHAN" <<'PY'
import csv, sys, re, glob
b = next(csv.DictReader(open(sys.argv[1])))
for k, v in b.items():
    if k.startswith("DR_") or k.startswith("FPR_") or k in ("TP", "FN", "FP", "TN", "DR", "FPR"):
        print(f"    {k:18s} {v}")
rules = set(re.findall(r'content:"([^"]+)"', open(sys.argv[3]).read()))
# label_flow.csv memakai JA4 hitungan tshark, jadi dibandingkan dengan JA4 tshark dari PCAP acuan
# (ja4_acuan_*_tshark.tsv). JA4 Suricata dan tshark bisa berbeda untuk Client Hello tertentu.
for f in glob.glob(sys.argv[4] + "/ja4_acuan_*_tshark.tsv"):
    for baris in open(f):
        kol = baris.rstrip("\n").split("\t")
        if len(kol) >= 3 and kol[2]:
            rules.add(kol[2])
print("    Kecocokan JA4 (tshark) flow uji dengan JA4 sampel acuan:")
per = {}
for r in csv.DictReader(open(sys.argv[2])):
    per.setdefault(r["kelas"], [0, 0])
    per[r["kelas"]][1] += 1
    if r.get("ja4_tshark") in rules: per[r["kelas"]][0] += 1
for k, (c, n) in per.items():
    print(f"      {k:15s} {c}/{n} flow memiliki JA4 yang sama dengan sampel acuan")
print("    (baris normal_windows > 0 berarti ada tumpang tindih fingerprint dengan trafik Windows sah;")
print("     catat angka ini untuk pembahasan FPR di BAB III, jangan dihapus)")
bad = [k for k in ("DR_cobaltstrike", "DR_asyncrat") if float(b.get(k, "0") or 0) == 0]
if bad:
    print(f"[x] DR dasar 0% untuk {bad}: JA4 sampel uji berbeda dari sampel acuan.")
    print("    Rencana B (BAB II): ganti sampel acuan dengan PCAP lain dari keluarga yang sama, lalu ulangi 12-14.")
    sys.exit(1)
print("[✓] DR dasar setiap keluarga > 0%. Syarat pengujian pendahuluan terpenuhi.")
PY
