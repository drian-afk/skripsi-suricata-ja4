#!/usr/bin/env python3
"""
analisis.py - mengolah hasil 60 pengujian Suricata menjadi tabel dan grafik.

Dipakai di LAPTOP setelah semua pengujian selesai (atau sebagian, untuk cek awal).
Hanya butuh Python 3 standar. Grafik dibuat bila matplotlib terpasang
(sudo pacman -S python-matplotlib).

Contoh:
  python3 analisis.py --hasil ~/lab/hasil --label ~/lab/bahan/label_flow.csv \
                      --baseline ~/lab/baseline --keluaran ~/lab/analisis
  (alert dibaca dari fast.log, penghitung dari stats.log)

Definisi metrik (lihat BAB II skripsi):
  R   = capture.kernel_packets  (paket yang sampai ke soket AF_PACKET, TERMASUK yang dibuang)
  D   = capture.kernel_drops    (paket yang dibuang sebelum diproses Suricata)
  P   = paket yang berhasil dikirim kedua proses tcpreplay
  PDR = D / R x 100%
  N   = selisih rx_packets adapter 2 mesin virtual (sesudah - sebelum pengujian)
  PPH = (P - R) / P x 100%      (semua paket yang hilang sebelum sampai ke Suricata)
  PHV = (P - N) / P x 100%      (paket yang hilang di jaringan virtual; syarat sah <= 0,1%)
  DR  = TP / (TP + FN) x 100%   dihitung per flow TLS berlabel
  FPR = FP / (FP + TN) x 100%
"""
import argparse
import csv
import json
import math
import os
import re
import statistics
import sys

BATAS_PPH = 0.1        # persen (dipakai untuk PHV; PPH bila N tidak tersedia)
# kolom tambahan dari stats.log: bila bukan 0, DR bisa turun karena batas memori Suricata, bukan packet drop
PENGHITUNG_TAMBAHAN = [
    ("flow_memcap", "flow.memcap"),
    ("flow_emergency", "flow.emerg_mode_entered"),
    ("tcp_ssn_memcap_drop", "tcp.ssn_memcap_drop"),
    ("tcp_segment_memcap_drop", "tcp.segment_memcap_drop"),
    ("tcp_reassembly_gap", "tcp.reassembly_gap"),
    ("tls_flow", "app_layer.flow.tls"),
    ("tcp_insert_gagal", "tcp.insert_data_normal_fail"),
    ("memcap_tekanan_maks", "memcap.pressure_max"),
]
TOLERANSI_LAJU = 5.0   # persen


# ----------------------------------------------------------------- pembaca
def baca_label(path):
    """label_flow.csv: kelas,src_ip,src_port,dst_ip,dst_port"""
    label = {}
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            kunci = kunci_flow(row["src_ip"], row["src_port"], row["dst_ip"], row["dst_port"])
            label[kunci] = row["kelas"].strip().lower()
    return label


def kunci_flow(a, pa, b, pb):
    """Kunci flow tidak bergantung arah: (ip:port, ip:port) diurutkan."""
    x = f"{a}:{int(pa)}"
    y = f"{b}:{int(pb)}"
    return "|".join(sorted([x, y]))


FAST_RE = re.compile(r"\[\*\*\] \[(\d+):(\d+):(\d+)\].*\{(\w+)\} ([0-9a-fA-F:.]+):(\d+) -> ([0-9a-fA-F:.]+):(\d+)")


def baca_alert(folder):
    """Set kunci flow yang memicu alert. Sumber utama fast.log, cadangan eve.json."""
    flows = set()
    fast = os.path.join(folder, "fast.log")
    eve = os.path.join(folder, "eve.json")
    if os.path.exists(fast):
        for baris in open(fast, errors="replace"):
            m = FAST_RE.search(baris)
            if m:
                flows.add(kunci_flow(m.group(5), m.group(6), m.group(7), m.group(8)))
        return flows
    if os.path.exists(eve):
        for baris in open(eve, errors="replace"):
            try:
                ev = json.loads(baris)
            except json.JSONDecodeError:
                continue
            if ev.get("event_type") == "alert" and "src_ip" in ev:
                flows.add(kunci_flow(ev["src_ip"], ev.get("src_port", 0), ev["dest_ip"], ev.get("dest_port", 0)))
    return flows


def baca_stats(folder):
    """Nilai penghitung terakhir (kumulatif) dari stats.log; cadangan eve.json."""
    path = os.path.join(folder, "stats.log")
    hasil = {}
    if os.path.exists(path):
        blok = {}
        for baris in open(path, errors="replace"):
            if baris.startswith("Date:"):
                if blok:
                    hasil = blok
                blok = {}
                continue
            bagian = [b.strip() for b in baris.split("|")]
            if len(bagian) == 3 and bagian[1] == "Total":
                try:
                    blok[bagian[0]] = int(bagian[2])
                except ValueError:
                    pass
        if blok:
            hasil = blok
        return hasil
    eve = os.path.join(folder, "eve.json")
    if os.path.exists(eve):
        terakhir = None
        for baris in open(eve, errors="replace"):
            if '"event_type":"stats"' in baris:
                terakhir = baris
        if terakhir:
            st = json.loads(terakhir).get("stats", {})
            for kunci in ("capture.kernel_packets", "capture.kernel_drops", "decoder.pkts", "decoder.bytes"):
                a, b = kunci.split(".")
                if a in st and b in st[a]:
                    hasil[kunci] = st[a][b]
    return hasil


def ambil(d, *jalur, bawaan=None):
    for j in jalur:
        if not isinstance(d, dict) or j not in d:
            return bawaan
        d = d[j]
    return d


def baca_tcpreplay(path):
    """Mengurai ringkasan akhir tcpreplay."""
    hasil = {"ada": False}
    if not os.path.exists(path):
        return hasil
    teks = open(path, errors="replace").read()
    hasil["ada"] = True
    m = re.search(r"Actual:\s*([\d,]+)\s*packets\s*\(([\d,]+)\s*bytes\)\s*sent in\s*([\d.]+)\s*seconds", teks)
    if m:
        hasil["paket"] = int(m.group(1).replace(",", ""))
        hasil["bita"] = int(m.group(2).replace(",", ""))
        hasil["detik"] = float(m.group(3))
    m = re.search(r"Rated:\s*([\d.,]+)\s*Bps,\s*([\d.,]+)\s*Mbps,\s*([\d.,]+)\s*pps", teks)
    if m:
        hasil["mbps"] = float(m.group(2).replace(",", ""))
        hasil["pps"] = float(m.group(3).replace(",", ""))
    m = re.search(r"Successful packets:\s*([\d,]+)", teks)
    if m:
        hasil["sukses"] = int(m.group(1).replace(",", ""))
    m = re.search(r"Failed packets:\s*([\d,]+)", teks)
    if m:
        hasil["gagal"] = int(m.group(1).replace(",", ""))
    return hasil


def baca_pidstat(path):
    """Rata-rata %CPU per worker thread dari baris 'Average:' pidstat -t."""
    per_thread = {}
    if not os.path.exists(path):
        return per_thread
    for baris in open(path, errors="replace"):
        if not (baris.startswith("Average:") or baris.startswith("Rata-rata:")):
            continue
        kolom = baris.split()
        perintah = kolom[-1]
        if "W#" not in perintah:
            continue
        # kolom: Average: UID TGID TID %usr %system %guest %wait %CPU CPU Command
        try:
            cpu = float(kolom[-3].replace(",", "."))
        except ValueError:
            continue
        nama = perintah.replace("|__", "")
        per_thread[nama] = cpu
    return per_thread


def negatif(v):
    return v.startswith("normal")


def hitung_deteksi(label, alert_flows):
    kelas_pos = {k for k, v in label.items() if not negatif(v)}
    kelas_neg = {k for k, v in label.items() if negatif(v)}
    tp = len(kelas_pos & alert_flows)
    fn = len(kelas_pos - alert_flows)
    fp = len(kelas_neg & alert_flows)
    tn = len(kelas_neg - alert_flows)
    hasil = {
        "TP": tp, "FN": fn, "FP": fp, "TN": tn,
        "DR": 100.0 * tp / (tp + fn) if (tp + fn) else float("nan"),
        "FPR": 100.0 * fp / (fp + tn) if (fp + tn) else float("nan"),
        "alert_di_luar_label": len(alert_flows - set(label)),
    }
    for kelas in sorted(set(label.values())):
        anggota = {k for k, v in label.items() if v == kelas}
        if negatif(kelas):
            hasil[f"FPR_{kelas}"] = 100.0 * len(anggota & alert_flows) / len(anggota) if anggota else float("nan")
        else:
            hasil[f"DR_{kelas}"] = 100.0 * len(anggota & alert_flows) / len(anggota) if anggota else float("nan")
    return hasil


def baca_rx(path):
    """vm_rx.json: penghitung rx_packets/rx_dropped adapter 2 sebelum dan sesudah pengujian."""
    if not os.path.exists(path):
        return None, None
    try:
        j = json.load(open(path))
        return int(j["rx_akhir"]) - int(j["rx_awal"]), int(j.get("drop_akhir", 0)) - int(j.get("drop_awal", 0))
    except (ValueError, KeyError, json.JSONDecodeError):
        return None, None


def baca_mpstat(path):
    """CPU host: rata-rata sibuk (100 - %idle) per core logis dari baris Average mpstat -P ALL 1."""
    sibuk = {}
    if not os.path.exists(path):
        return sibuk
    kolom_idle = None
    for baris in open(path, errors="replace"):
        k = baris.split()
        if len(k) > 3 and k[1] == "CPU" and "%idle" in k:
            kolom_idle = k.index("%idle")
            continue
        if k and k[0].startswith("Average") and kolom_idle and len(k) > kolom_idle and k[1] not in ("CPU", "all"):
            try:
                sibuk[k[1]] = 100.0 - float(k[kolom_idle].replace(",", "."))
            except ValueError:
                pass
    return sibuk


# ----------------------------------------------------------------- per pengujian
def olah_pengujian(folder, label):
    meta = json.load(open(os.path.join(folder, "meta.json")))
    alert_flows = baca_alert(folder)
    st = baca_stats(folder)
    bg = baca_tcpreplay(os.path.join(folder, "tcpreplay_latar.txt"))
    lb = baca_tcpreplay(os.path.join(folder, "tcpreplay_berlabel.txt"))
    cpu = baca_pidstat(os.path.join(folder, "pidstat.txt"))
    N, rx_drop = baca_rx(os.path.join(folder, "vm_rx.json"))
    host = baca_mpstat(os.path.join(folder, "mpstat.txt"))

    R = st.get("capture.kernel_packets")
    D = st.get("capture.kernel_drops", 0 if R is not None else None)
    dec_pkts = st.get("decoder.pkts")
    dec_bytes = st.get("decoder.bytes")

    def terkirim(t):
        if "sukses" in t:
            return t["sukses"]
        return t.get("paket", 0) - t.get("gagal", 0)

    P = terkirim(bg) + terkirim(lb)
    durasi = float(meta.get("durasi_latar_detik", 60))

    baris = {
        "kode": meta["kode"], "ulang": meta["ulang"], "urutan": meta.get("urutan"),
        "thread": meta["thread"], "beban_persen": meta["beban_persen"],
        "laju_target_mbps": meta["laju_latar_mbps"],
        "laju_aktual_mbps": bg.get("mbps"),
        "P": P, "R": R, "D": D,
        "PDR": 100.0 * D / R if R else float("nan"),
        "N": N, "rx_dropped": rx_drop,
        "PPH": 100.0 * (P - R) / P if (P and R is not None) else float("nan"),
        "PHV": 100.0 * (P - N) / P if (P and N is not None) else float("nan"),
        "PKV": 100.0 * (N - R) / N if (N and R is not None) else float("nan"),
        "cpu_host_maks": max(host.values()) if host else float("nan"),
        "throughput_mbps": (dec_bytes * 8 / durasi / 1e6) if dec_bytes else float("nan"),
        "pps": (dec_pkts / durasi) if dec_pkts else float("nan"),
        "cpu_rata_per_thread": statistics.mean(cpu.values()) if cpu else float("nan"),
        "cpu_total_worker": sum(cpu.values()) if cpu else float("nan"),
        "cpu_detail": ";".join(f"{k}={v:.1f}" for k, v in sorted(cpu.items())),
        "suhu_awal": meta.get("suhu_awal"),
        "no_turbo": meta.get("no_turbo"),
    }
    # penghitung internal Suricata yang dapat menurunkan deteksi tanpa terlihat sebagai packet drop
    for nama_kolom, kunci_stats in PENGHITUNG_TAMBAHAN:
        baris[nama_kolom] = st.get(kunci_stats)
    baris.update(hitung_deteksi(label, alert_flows))

    # ---- pemeriksaan keabsahan (BAB II, subbab 2.3.7)
    alasan = []
    for nama in ("meta.json", "fast.log", "stats.log", "tcpreplay_latar.txt", "tcpreplay_berlabel.txt", "pidstat.txt"):
        if not os.path.exists(os.path.join(folder, nama)):
            alasan.append(f"berkas {nama} tidak ada")
    if R is None:
        alasan.append("statistik Suricata tidak ditemukan")
    if bg.get("mbps") and meta["laju_latar_mbps"]:
        selisih = abs(bg["mbps"] - meta["laju_latar_mbps"]) / meta["laju_latar_mbps"] * 100
        baris["selisih_laju_persen"] = selisih
        if selisih > TOLERANSI_LAJU:
            alasan.append(f"laju aktual menyimpang {selisih:.1f}%")
    if lb.get("gagal", 0) > 0:
        alasan.append("ada paket PCAP berlabel yang gagal dikirim")
    if meta.get("paket_pcap_berlabel") and terkirim(lb) < meta["paket_pcap_berlabel"]:
        alasan.append("PCAP berlabel tidak terkirim seluruhnya")
    acuan = "PHV" if not math.isnan(baris["PHV"]) else "PPH"
    if not math.isnan(baris[acuan]) and baris[acuan] > BATAS_PPH:
        alasan.append(f"{acuan} {baris[acuan]:.3f}% > {BATAS_PPH}%")
    # CPU host (mpstat) hanya dicatat sebagai informasi: tcpreplay memakai satu core penuh
    # (busy-wait) pada laju berapa pun, sehingga tidak dipakai sebagai syarat sah.
    if str(meta.get("no_turbo")) != "1":
        alasan.append("Turbo Boost tidak dalam keadaan mati")
    baris["valid"] = "ya" if not alasan else "tidak"
    baris["catatan"] = "; ".join(alasan)
    # tidak sah HANYA karena PHV = dibatasi jaringan virtual (BAB II 2.3.7), dilaporkan terpisah
    baris["hanya_phv"] = "ya" if (len(alasan) == 1 and alasan[0].startswith(("PHV", "PPH"))) else "tidak"
    return baris


# ----------------------------------------------------------------- ringkasan
def rerata_sd(nilai):
    nilai = [v for v in nilai if v is not None and not (isinstance(v, float) and math.isnan(v))]
    if not nilai:
        return float("nan"), float("nan"), 0
    if len(nilai) == 1:
        return nilai[0], 0.0, 1
    return statistics.mean(nilai), statistics.stdev(nilai), len(nilai)


METRIK = ["throughput_mbps", "pps", "PDR", "PPH", "PHV", "PKV", "cpu_rata_per_thread", "cpu_total_worker",
          "cpu_host_maks", "DR", "FPR"]


def ringkas(baris_semua):
    kelompok = {}
    for b in baris_semua:
        if b["valid"] != "ya":
            continue
        kelompok.setdefault((b["thread"], b["beban_persen"]), []).append(b)
    keluaran = []
    for (thread, beban), anggota in sorted(kelompok.items()):
        r = {"thread": thread, "beban_persen": beban, "n_valid": len(anggota),
             "kode": anggota[0]["kode"], "laju_target_mbps": anggota[0]["laju_target_mbps"]}
        for m in METRIK + [k for k in anggota[0] if k.startswith("DR_") or k.startswith("FPR_")]:
            rata, sd, _ = rerata_sd([a.get(m) for a in anggota])
            r[f"{m}_rata"] = rata
            r[f"{m}_sd"] = sd
        r["PDR_nol_semua"] = all((a["PDR"] == 0) for a in anggota)
        keluaran.append(r)
    return keluaran


def kapasitas_maksimum(ringkasan):
    """Throughput & pps maksimum sebelum packet drop per jumlah thread."""
    hasil = []
    for t in sorted({r["thread"] for r in ringkasan}):
        baris_t = sorted([r for r in ringkasan if r["thread"] == t], key=lambda r: r["beban_persen"])
        lolos = [r for r in baris_t if r["PDR_nol_semua"] and r["n_valid"] >= 1]
        if lolos:
            terbaik = lolos[-1]
            ket = ""
            if terbaik is baris_t[-1] and terbaik["beban_persen"] == 100:
                ket = (f"tidak ada packet drop sampai 100% K: kapasitas >= K "
                       f"(CPU per thread {terbaik['cpu_rata_per_thread_rata']:.1f}%)")
            hasil.append({"thread": t, "beban_tertinggi_tanpa_drop": terbaik["beban_persen"],
                          "throughput_mbps": terbaik["throughput_mbps_rata"],
                          "pps": terbaik["pps_rata"], "keterangan": ket})
        else:
            hasil.append({"thread": t, "beban_tertinggi_tanpa_drop": None,
                          "throughput_mbps": float("nan"), "pps": float("nan"),
                          "keterangan": "packet drop sudah terjadi pada beban 25% (kurang dari 0,25 x K)"})
    return hasil


def tulis_csv(path, baris):
    if not baris:
        return
    kolom = []
    for b in baris:
        for k in b:
            if k not in kolom:
                kolom.append(k)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=kolom)
        w.writeheader()
        for b in baris:
            w.writerow({k: (f"{v:.4f}" if isinstance(v, float) else v) for k, v in b.items()})


def angka(x, d=2):
    if x is None or (isinstance(x, float) and math.isnan(x)):
        return "-"
    return f"{x:,.{d}f}".replace(",", "X").replace(".", ",").replace("X", ".")


# ----------------------------------------------------------------- uji statistik (BAB II 2.3.8)
def uji_statistik(valid, baseline, path):
    """ANOVA dua arah (thread x beban) + Shapiro-Wilk + Levene, cadangan Kruskal-Wallis,
    dan korelasi Spearman PDR vs penurunan DR. Butuh scipy dan statsmodels."""
    try:
        import scipy.stats as ss
    except ImportError:
        print("[!] scipy belum terpasang, uji statistik dilewati (sudo pacman -S python-scipy python-statsmodels python-pandas)")
        return
    out = ["UJI STATISTIK (alfa = 0,05), hanya pengujian valid", f"jumlah pengujian valid: {len(valid)}", ""]
    try:
        import pandas as pd
        import statsmodels.api as sm
        import statsmodels.formula.api as smf
        ada_sm = True
    except ImportError:
        ada_sm = False
        out.append("[!] statsmodels/pandas tidak ada: ANOVA dilewati, hanya Kruskal-Wallis")
    for m in ["PDR", "throughput_mbps", "cpu_rata_per_thread", "DR", "FPR"]:
        data = [(b["thread"], b["beban_persen"], b[m]) for b in valid if b.get(m) == b.get(m)]
        out.append(f"== {m} (n = {len(data)})")
        if len({d[2] for d in data}) < 2:
            out.append("   semua nilai sama, uji tidak dapat dilakukan")
            out.append("")
            continue
        if ada_sm:
            df = pd.DataFrame(data, columns=["thread", "beban", "y"])
            try:
                model = smf.ols("y ~ C(thread) * C(beban)", data=df).fit()
                tab = sm.stats.anova_lm(model, typ=2)
                out.append("   ANOVA dua arah:")
                for idx, r in tab.iterrows():
                    if idx == "Residual":
                        continue
                    out.append(f"     {idx:24s} F = {r['F']:.3f}   p = {r['PR(>F)']:.4f}")
                sw = ss.shapiro(model.resid) if len(model.resid) >= 3 else None
                grup = [g["y"].values for _, g in df.groupby(["thread", "beban"]) if len(g) > 1]
                datar = [x for x in grup if len(x) > 1 and float(x.max() - x.min()) == 0.0]
                lv = ss.levene(*grup) if len(grup) > 1 and not datar else None
                if sw is not None:
                    out.append(f"   Shapiro-Wilk residual: W = {sw.statistic:.3f}  p = {sw.pvalue:.4f}")
                if datar:
                    out.append(f"   Levene: {len(datar)} kelompok skenario bernilai sama semua (tanpa variasi), "
                               "homogenitas ragam tidak dapat diuji")
                elif lv is not None:
                    out.append(f"   Levene: W = {lv.statistic:.3f}  p = {lv.pvalue:.4f}")
                asumsi = (sw is None or sw.pvalue > 0.05) and not datar and (lv is None or lv.pvalue > 0.05)
                out.append("   asumsi ANOVA " + ("terpenuhi" if asumsi else "TIDAK terpenuhi -> pakai Kruskal-Wallis"))
            except Exception as e:
                out.append(f"   ANOVA gagal: {e}")
        for faktor, i in (("thread", 0), ("beban", 1)):
            grup = {}
            for d in data:
                grup.setdefault(d[i], []).append(d[2])
            if len(grup) > 1:
                try:
                    kw = ss.kruskal(*grup.values())
                    out.append(f"   Kruskal-Wallis {faktor:6s}: H = {kw.statistic:.3f}  p = {kw.pvalue:.4f}")
                except ValueError as e:
                    out.append(f"   Kruskal-Wallis {faktor}: {e}")
        out.append("")
    if baseline and baseline.get("DR") == baseline.get("DR"):
        x = [b["PDR"] for b in valid if b["PDR"] == b["PDR"] and b["DR"] == b["DR"]]
        y = [baseline["DR"] - b["DR"] for b in valid if b["PDR"] == b["PDR"] and b["DR"] == b["DR"]]
        out.append("== RM 3: hubungan PDR dan penurunan DR (DR dasar - DR); rho positif = makin banyak drop, makin turun DR")
        if len(set(x)) > 1 and len(set(y)) > 1:
            rho = ss.spearmanr(x, y)
            out.append(f"   Spearman rho = {rho.statistic:.3f}  p = {rho.pvalue:.4f}  (n = {len(x)})")
        else:
            out.append("   PDR atau penurunan DR tidak bervariasi, korelasi tidak dapat dihitung")
    open(path, "w").write("\n".join(out) + "\n")
    print(f"[i] uji statistik ditulis ke {os.path.basename(path)}")


# ----------------------------------------------------------------- grafik
def buat_grafik(ringkasan, baseline, folder, valid=None):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("[!] matplotlib belum terpasang, grafik dilewati (sudo pacman -S python-matplotlib)")
        return []
    plt.rcParams["font.family"] = "serif"
    plt.rcParams["font.serif"] = ["Times New Roman", "Liberation Serif", "DejaVu Serif"]
    gaya = {1: ("o", "-"), 2: ("s", "--"), 4: ("^", "-.")}
    daftar = []
    from matplotlib.ticker import FuncFormatter
    koma = FuncFormatter(lambda v, _p: ("%g" % v).replace(".", ","))  # desimal koma (PUEBI)

    geser = {1: -1.6, 2: 0.0, 4: 1.6}  # geser posisi x sedikit agar titik antarthread tidak bertumpuk

    def gambar(metrik, judul_y, nama, garis_dasar=None, batas_y=None, titik=False):
        """Garis = rata-rata 5 pengulangan. titik=True: setiap pengulangan ditampilkan sebagai titik
        (dipakai untuk PDR dan DR yang sebagian besar bernilai sama sehingga simpangan baku menyesatkan);
        titik=False: batang galat = simpangan baku."""
        fig, ax = plt.subplots(figsize=(6.2, 3.8), dpi=200)
        for t in sorted({r["thread"] for r in ringkasan}):
            b = sorted([r for r in ringkasan if r["thread"] == t], key=lambda r: r["beban_persen"])
            dx = geser.get(t, 0.0) if titik else 0.0
            x = [r["beban_persen"] + dx for r in b]
            y = [r[f"{metrik}_rata"] for r in b]
            mk, ls = gaya.get(t, ("o", "-"))
            if titik:
                ax.plot(x, y, marker=mk, linestyle=ls, color="black", label=f"{t} worker thread (rata-rata)",
                        linewidth=1.1, markersize=5)
                if valid:
                    px = [v["beban_persen"] + dx for v in valid if v["thread"] == t and v[metrik] == v[metrik]]
                    py = [v[metrik] for v in valid if v["thread"] == t and v[metrik] == v[metrik]]
                    ax.scatter(px, py, marker=mk, facecolors="none", edgecolors="grey", s=22, linewidths=0.8, zorder=3)
            else:
                e = [r[f"{metrik}_sd"] for r in b]
                ax.errorbar(x, y, yerr=e, marker=mk, linestyle=ls, capsize=3, color="black",
                            label=f"{t} worker thread", linewidth=1.1, markersize=5)
        if titik and valid:
            ax.scatter([], [], marker="o", facecolors="none", edgecolors="grey", s=22, label="nilai setiap pengulangan")
        if garis_dasar is not None:
            ax.axhline(garis_dasar, color="grey", linestyle=":", linewidth=1.2, label="nilai dasar offline")
        ax.set_xlabel("Tingkat beban trafik (% dari K)")
        ax.set_ylabel(judul_y)
        ax.set_xticks([25, 50, 75, 100])
        ax.yaxis.set_major_formatter(koma)
        if batas_y:
            ax.set_ylim(*batas_y)
        ax.grid(True, linestyle=":", linewidth=0.5)
        ax.legend(fontsize=8, frameon=False)
        fig.tight_layout()
        p = os.path.join(folder, nama)
        fig.savefig(p)
        plt.close(fig)
        daftar.append(p)

    gambar("throughput_mbps", "Throughput diterima (Mbps)", "grafik_throughput.png")
    gambar("pps", "Paket per detik diterima", "grafik_pps.png")
    gambar("PDR", "Packet drop rate (%)", "grafik_pdr.png", titik=True)
    gambar("cpu_rata_per_thread", "Rata-rata CPU per worker thread (%)", "grafik_cpu.png")
    nilai_dr = [v["DR"] for v in (valid or []) if v["DR"] == v["DR"]]
    bawah = min(nilai_dr + [100.0]) if nilai_dr else 0.0
    gambar("DR", "Detection rate (%)", "grafik_dr.png",
           garis_dasar=baseline.get("DR") if baseline else None,
           batas_y=(max(0.0, math.floor(bawah) - 0.5), 100.5), titik=True)
    gambar("FPR", "False positive rate (%)", "grafik_fpr.png",
           garis_dasar=baseline.get("FPR") if baseline else None)

    # RM 3: sebaran PDR terhadap penurunan DR (DR dasar - DR) untuk setiap pengujian valid
    if valid and baseline and baseline.get("DR") == baseline.get("DR"):
        fig, ax = plt.subplots(figsize=(6.2, 3.8), dpi=200)
        for t in sorted({b["thread"] for b in valid}):
            xs = [b["PDR"] for b in valid if b["thread"] == t and b["PDR"] == b["PDR"] and b["DR"] == b["DR"]]
            ys = [baseline["DR"] - b["DR"] for b in valid if b["thread"] == t and b["PDR"] == b["PDR"] and b["DR"] == b["DR"]]
            mk, _ = gaya.get(t, ("o", "-"))
            ax.scatter(xs, ys, marker=mk, facecolors="none", edgecolors="black", s=28, label=f"{t} worker thread")
        ax.xaxis.set_major_formatter(koma)
        ax.yaxis.set_major_formatter(koma)
        ax.set_xlabel("Packet drop rate (%)")
        ax.set_ylabel("Penurunan DR terhadap nilai dasar (poin %)")
        ax.grid(True, linestyle=":", linewidth=0.5)
        ax.legend(fontsize=8, frameon=False)
        fig.tight_layout()
        p = os.path.join(folder, "grafik_pdr_vs_dr.png")
        fig.savefig(p)
        plt.close(fig)
        daftar.append(p)
    return daftar


# ----------------------------------------------------------------- utama
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--hasil", help="folder berisi subfolder hasil pengujian (S1_u1, S1_u2, ...)")
    ap.add_argument("--label", required=True, help="label_flow.csv")
    ap.add_argument("--baseline", help="folder hasil pembacaan offline (berisi eve.json)")
    ap.add_argument("--keluaran", required=True)
    a = ap.parse_args()

    os.makedirs(a.keluaran, exist_ok=True)
    label = baca_label(a.label)
    n_pos = sum(1 for v in label.values() if not negatif(v))
    n_neg = sum(1 for v in label.values() if negatif(v))
    print(f"[i] label: {len(label)} flow ({n_pos} malware, {n_neg} normal)")

    baseline = None
    if a.baseline:
        flows = baca_alert(a.baseline)
        baseline = hitung_deteksi(label, flows)
        tulis_csv(os.path.join(a.keluaran, "baseline_offline.csv"), [baseline])
        print(f"[i] baseline offline: DR={angka(baseline['DR'])}%  FPR={angka(baseline['FPR'])}%  "
              f"(TP={baseline['TP']} FN={baseline['FN']} FP={baseline['FP']} TN={baseline['TN']})")

    if not a.hasil:
        print("[i] --hasil tidak diberikan: hanya nilai dasar offline yang dihitung")
        return
    semua, diganti = [], []
    for nama in sorted(os.listdir(a.hasil)):
        folder = os.path.join(a.hasil, nama)
        if os.path.isdir(folder) and os.path.exists(os.path.join(folder, "meta.json")):
            try:
                hasil = olah_pengujian(folder, label)
            except Exception as e:  # jangan berhenti karena satu folder rusak
                print(f"[!] {nama}: gagal diolah ({e})")
                continue
            # folder *_tidaksah_* / *_lama_* = pengujian yang sudah diulang; dilaporkan terpisah
            (diganti if ("_tidaksah_" in nama or "_lama_" in nama) else semua).append(hasil)
    if diganti:
        tulis_csv(os.path.join(a.keluaran, "pengujian_diulang.csv"), diganti)
        print(f"[i] {len(diganti)} pengujian diulang karena tidak sah -> pengujian_diulang.csv (dilaporkan di BAB III)")
    if not semua:
        sys.exit("[x] tidak ada hasil pengujian yang bisa diolah")
    semua.sort(key=lambda b: (b["thread"], b["beban_persen"], b["ulang"]))
    tulis_csv(os.path.join(a.keluaran, "hasil_per_pengujian.csv"), semua)

    tidak_valid = [b for b in semua if b["valid"] != "ya"]
    dibatasi = [b for b in tidak_valid if b.get("hanya_phv") == "ya"]
    print(f"[i] {len(semua)} pengujian diolah, {len(tidak_valid)} tidak valid "
          f"({len(dibatasi)} di antaranya dibatasi jaringan virtual)")
    for b in tidak_valid:
        print(f"    - {b['kode']} ulangan {b['ulang']}: {b['catatan']}")
    if dibatasi:
        tulis_csv(os.path.join(a.keluaran, "skenario_dibatasi_jaringan_virtual.csv"), dibatasi)
    memcap = [b for b in semua if any((b.get(k) or 0) > 0 for k in ("flow_memcap", "tcp_ssn_memcap_drop", "tcp_segment_memcap_drop", "tcp_insert_gagal"))]
    if memcap:
        print(f"[!] {len(memcap)} pengujian menyentuh batas memori Suricata "
              "(kolom flow_memcap, tcp_*_memcap_drop, tcp_insert_gagal).")
        print("    Pada pengujian itu DR bisa turun karena memori, bukan karena packet drop (panduan Bab 12).")
        print("    Laporkan ke Claude sebelum menulis pembahasan.")

    ringkasan = ringkas(semua)
    tulis_csv(os.path.join(a.keluaran, "ringkasan_per_skenario.csv"), ringkasan)
    kap = kapasitas_maksimum(ringkasan)
    tulis_csv(os.path.join(a.keluaran, "kapasitas_maksimum.csv"), kap)

    # tabel siap salin ke Word (format angka Indonesia, rata-rata ± simpangan baku)
    with open(os.path.join(a.keluaran, "tabel_untuk_skripsi.txt"), "w") as f:
        f.write("TABEL KINERJA PEMROSESAN TRAFIK (rata-rata ± simpangan baku, n = pengujian valid)\n")
        f.write("Kode\tThread\tBeban\tLaju target (Mbps)\tThroughput (Mbps)\tPaket/detik\tPDR (%)\tCPU/thread (%)\tn\n")
        for r in ringkasan:
            f.write(f"{r['kode']}\t{r['thread']}\t{r['beban_persen']}%\t{angka(r['laju_target_mbps'])}\t"
                    f"{angka(r['throughput_mbps_rata'])} ± {angka(r['throughput_mbps_sd'])}\t"
                    f"{angka(r['pps_rata'],0)} ± {angka(r['pps_sd'],0)}\t"
                    f"{angka(r['PDR_rata'],3)} ± {angka(r['PDR_sd'],3)}\t"
                    f"{angka(r['cpu_rata_per_thread_rata'],1)} ± {angka(r['cpu_rata_per_thread_sd'],1)}\t{r['n_valid']}\n")
        f.write("\nTABEL AKURASI DETEKSI\n")
        f.write("Kode\tThread\tBeban\tDR (%)\tFPR gabungan (%)\tFPR normal Linux (%)\tFPR normal Windows (%)\n")
        for r in ringkasan:
            f.write(f"{r['kode']}\t{r['thread']}\t{r['beban_persen']}%\t"
                    f"{angka(r['DR_rata'])} ± {angka(r['DR_sd'])}\t{angka(r['FPR_rata'])} ± {angka(r['FPR_sd'])}\t"
                    f"{angka(r.get('FPR_normal_linux_rata', float('nan')))}\t"
                    f"{angka(r.get('FPR_normal_windows_rata', float('nan')))}\n")
        if baseline:
            f.write(f"Nilai dasar offline\t-\t-\t{angka(baseline['DR'])}\t{angka(baseline['FPR'])}\t"
                    f"{angka(baseline.get('FPR_normal_linux', float('nan')))}\t"
                    f"{angka(baseline.get('FPR_normal_windows', float('nan')))}\n")
        if dibatasi:
            f.write("\nSKENARIO YANG DIBATASI JARINGAN VIRTUAL (PHV > 0,1% setelah diulang; tidak masuk rata-rata)\n")
            f.write("Kode\tUlangan\tThread\tBeban\tPHV (%)\tPDR (%)\tDR (%)\n")
            for b in dibatasi:
                f.write(f"{b['kode']}\t{b['ulang']}\t{b['thread']}\t{b['beban_persen']}%\t{angka(b['PHV'],3)}\t"
                        f"{angka(b['PDR'],3)}\t{angka(b['DR'])}\n")
        f.write("\nTABEL KAPASITAS MAKSIMUM SEBELUM PACKET DROP\n")
        f.write("Thread\tBeban tertinggi tanpa drop\tThroughput (Mbps)\tPaket/detik\tKeterangan\n")
        for k in kap:
            b = f"{k['beban_tertinggi_tanpa_drop']}%" if k["beban_tertinggi_tanpa_drop"] else "-"
            f.write(f"{k['thread']}\t{b}\t{angka(k['throughput_mbps'])}\t{angka(k['pps'],0)}\t{k['keterangan']}\n")

    uji_statistik([b for b in semua if b["valid"] == "ya"], baseline, os.path.join(a.keluaran, "statistik.txt"))
    grafik = buat_grafik(ringkasan, baseline, a.keluaran, [b for b in semua if b["valid"] == "ya"])
    print(f"[✓] selesai. Lihat folder: {a.keluaran}")
    for g in grafik:
        print(f"    grafik: {os.path.basename(g)}")


if __name__ == "__main__":
    main()
