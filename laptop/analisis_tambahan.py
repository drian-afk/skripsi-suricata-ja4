#!/usr/bin/env python3
"""
analisis_tambahan.py - analisis tambahan untuk Bab III skripsi (repositori v1.2).

Melengkapi analisis.py. Semua angka di bawah ini dihitung ulang dari log mentah:
  [1] uji eksak Fisher untuk jumlah pengujian dengan false negative (subbab 3.3.4)
  [2] uji Kruskal-Wallis PDR per tingkat beban (Tabel 3.11)
  [3] ANOVA dua arah dengan aligned rank transform (ART; Wobbrock dkk., 2011)
      untuk pemakaian CPU per worker thread (Tabel 3.11)
  [4] korelasi Spearman PDR dan PHV terhadap penurunan DR (subbab 3.3.4)
  [5] waktu terjadinya packet drop terhadap selang pengiriman PCAP berlabel (subbab 3.3.2),
      termasuk pemeriksaan S12 pengulangan ke-1
  [6] pemakaian CPU host: seluruh core, core tersibuk, dan detik dengan core >= 95% (subbab 3.3.2)
  [7] ringkasan 9 pengujian verifikasi: PDR, PHV, DR, FPR, Client Hello malware yang sampai,
      pemakaian vCPU, interrupt, dan softirq (subbab 3.3.5, Tabel 3.13, Lampiran 2)
  [8] ukuran buffer AF_PACKET per worker thread (dari log Suricata dan rumus kode sumber)

Contoh (di folder lab-kit/laptop):
  python3 analisis_tambahan.py --hasil ~/lab/hasil --verifikasi ~/lab/verifikasi \
      --label ~/lab/bahan/label_flow.csv --csv ~/lab/analisis/hasil_per_pengujian.csv \
      --keluaran ~/lab/analisis_tambahan

Butuh Python 3 dengan SciPy (sudo pacman -S python-scipy).
"""
import argparse, csv, datetime as dt, glob, json, math, os, re, statistics as st, sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analisis as A  # fungsi pembaca dari analisis.py (olah_pengujian, baca_label, kunci_flow)
from scipy import stats

JENDELA = (10, 38)        # detik ke-10 sampai ke-38: PCAP berlabel dikirim (27,7 detik)
DURASI = 60               # lama trafik latar (detik)
SELISIH_JAM_HOST = 8      # jam host (WITA, UTC+8) - jam VM (UTC)


def tulis(f, teks=""):
    print(teks); f.write(teks + "\n")


def baca_csv(path):
    return list(csv.DictReader(open(path)))


# ------------------------------------------------------------------ pembaca log
def seri_stats(path, kunci=("capture.kernel_packets", "capture.kernel_drops", "decoder.pkts")):
    """[(waktu, {penghitung: nilai}), ...] per catatan stats.log"""
    s, t, cur = [], None, {}
    for baris in open(path):
        m = re.match(r"Date: (\S+) -- (\S+)", baris)
        if m:
            if t is not None:
                s.append((t, cur))
            t = dt.datetime.strptime(m.group(1) + " " + m.group(2), "%m/%d/%Y %H:%M:%S"); cur = {}
            continue
        p = [x.strip() for x in baris.split("|")]
        if len(p) == 3 and p[0] in kunci:
            cur[p[0]] = int(p[2])
    if t is not None:
        s.append((t, cur))
    return s


def mpstat_per_detik(path):
    """[{'t': 'HH:MM:SS', 'all': {...}, '0': {...}, ...}] dengan busy = 100 - %idle"""
    rows, kolom = [], None
    for baris in open(path):
        k = baris.split()
        if len(k) > 3 and k[1] == "CPU":
            kolom = k[1:]; continue
        if not kolom or len(k) != len(kolom) + 1 or not re.match(r"\d\d:\d\d:\d\d", k[0]):
            continue
        d = dict(zip(kolom, k[1:]))
        if d["CPU"] == "all":
            cur = {"t": k[0]}; rows.append(cur)
        cur[d["CPU"]] = {"busy": 100 - float(d["%idle"]), "soft": float(d.get("%soft", 0))}
    return rows


def awal_trafik(seri):
    """waktu catatan pertama ketika decoder.pkts naik lebih dari 1000 paket"""
    for i in range(1, len(seri)):
        if seri[i][1].get("decoder.pkts", 0) - seri[i - 1][1].get("decoder.pkts", 0) > 1000:
            return seri[i][0]
    return None


def kenaikan(seri, kunci):
    return [(seri[i][0], seri[i][1].get(kunci, 0) - seri[i - 1][1].get(kunci, 0)) for i in range(1, len(seri))]


# ------------------------------------------------------------------ [3] ART
def anova2_seimbang(y, a, b):
    """ANOVA dua arah faktorial penuh untuk desain seimbang. Mengembalikan F dan df."""
    la, lb = sorted(set(a)), sorted(set(b))
    g = st.mean(y)
    sel = {(i, j): [v for v, x, z in zip(y, a, b) if x == i and z == j] for i in la for j in lb}
    n = len(next(iter(sel.values())))
    ma = {i: st.mean([v for v, x in zip(y, a) if x == i]) for i in la}
    mb = {j: st.mean([v for v, z in zip(y, b) if z == j]) for j in lb}
    mc = {k: st.mean(v) for k, v in sel.items()}
    ssa = n * len(lb) * sum((ma[i] - g) ** 2 for i in la)
    ssb = n * len(la) * sum((mb[j] - g) ** 2 for j in lb)
    ssab = n * sum((mc[(i, j)] - ma[i] - mb[j] + g) ** 2 for i in la for j in lb)
    sse = sum((v - mc[(x, z)]) ** 2 for v, x, z in zip(y, a, b))
    dfa, dfb = len(la) - 1, len(lb) - 1; dfab = dfa * dfb; dfe = len(la) * len(lb) * (n - 1)
    mse = sse / dfe
    out = {}
    for nama, ss, df in (("A", ssa, dfa), ("B", ssb, dfb), ("AB", ssab, dfab)):
        F = (ss / df) / mse
        out[nama] = (F, df, dfe, stats.f.sf(F, df, dfe))
    return out


def art(y, a, b):
    la, lb = sorted(set(a)), sorted(set(b))
    g = st.mean(y)
    ma = {i: st.mean([v for v, x in zip(y, a) if x == i]) for i in la}
    mb = {j: st.mean([v for v, z in zip(y, b) if z == j]) for j in lb}
    mc = {(i, j): st.mean([v for v, x, z in zip(y, a, b) if x == i and z == j]) for i in la for j in lb}
    hasil = {}
    efek = {"A": lambda i, j: ma[i] - g, "B": lambda i, j: mb[j] - g,
            "AB": lambda i, j: mc[(i, j)] - ma[i] - mb[j] + g}
    for nama, e in efek.items():
        # dibulatkan agar nilai yang secara matematis sama mendapat peringkat rata-rata yang sama (ties)
        selaras = [round(v - mc[(x, z)] + e(x, z), 9) for v, x, z in zip(y, a, b)]
        peringkat = list(stats.rankdata(selaras))
        hasil[nama] = anova2_seimbang(peringkat, a, b)[nama]
    return hasil


# ------------------------------------------------------------------ utama
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--hasil", required=True)
    ap.add_argument("--verifikasi")
    ap.add_argument("--label", required=True)
    ap.add_argument("--csv", required=True, help="hasil_per_pengujian.csv dari analisis.py")
    ap.add_argument("--keluaran", required=True)
    a = ap.parse_args()
    os.makedirs(a.keluaran, exist_ok=True)
    f = open(os.path.join(a.keluaran, "analisis_tambahan.txt"), "w")
    rows = baca_csv(a.csv)
    fl = lambda r, k: float(r[k])

    # [1] Fisher
    tulis(f, "[1] Uji eksak Fisher: pengujian dengan false negative (DR < 100%)")
    fn4 = sum(1 for r in rows if r["thread"] == "4" and fl(r, "DR") < 100)
    n4 = sum(1 for r in rows if r["thread"] == "4")
    fn12 = sum(1 for r in rows if r["thread"] in ("1", "2") and fl(r, "DR") < 100)
    n12 = sum(1 for r in rows if r["thread"] in ("1", "2"))
    _, p = stats.fisher_exact([[fn4, n4 - fn4], [fn12, n12 - fn12]])
    tulis(f, f"    4 thread {fn4}/{n4}, 1-2 thread {fn12}/{n12}, p (dua sisi) = {p:.3f}")

    # [2] Kruskal-Wallis PDR per beban
    tulis(f, "\n[2] Kruskal-Wallis PDR antarjumlah thread pada setiap tingkat beban")
    for b in ("25", "50", "75", "100"):
        grup = [[fl(r, "PDR") for r in rows if r["beban_persen"] == b and r["thread"] == t] for t in ("1", "2", "4")]
        if all(max(g) == 0 for g in grup):
            tulis(f, f"    beban {b}% K: seluruh PDR = 0, uji tidak dapat dihitung"); continue
        H, p = stats.kruskal(*grup)
        tulis(f, f"    beban {b}% K: H = {H:.3f}, p = {p:.3f}")

    # [3] ART
    tulis(f, "\n[3] ANOVA dua arah ART: pemakaian CPU per worker thread (thread x beban)")
    y = [fl(r, "cpu_rata_per_thread") for r in rows]
    ta = [int(r["thread"]) for r in rows]; bb = [int(r["beban_persen"]) for r in rows]
    for nama, (F, d1, d2, p) in art(y, ta, bb).items():
        label = {"A": "jumlah thread", "B": "tingkat beban", "AB": "interaksi"}[nama]
        tulis(f, f"    {label:14s}: F({d1},{d2}) = {F:.2f}, p = {p:.2e}")

    # [4] Spearman
    tulis(f, "\n[4] Korelasi Spearman terhadap penurunan DR (100 - DR), n = 60")
    turun = [100 - fl(r, "DR") for r in rows]
    for k in ("PDR", "PHV"):
        rho, p = stats.spearmanr([fl(r, k) for r in rows], turun)
        tulis(f, f"    {k}: rho = {rho:.3f}, p = {p:.3f}")

    # [5] waktu drop
    tulis(f, "\n[5] Waktu packet drop terhadap selang PCAP berlabel (detik ke-10 sampai ke-38)")
    total = 0; geser = {0: 0, -3: 0, 3: 0}; detail = []
    host_sken = {}; inti = []
    for d in sorted(glob.glob(os.path.join(a.hasil, "S*_u*"))):
        m = json.load(open(os.path.join(d, "meta.json")))
        seri = seri_stats(os.path.join(d, "stats.log"))
        t0 = awal_trafik(seri)
        drop = kenaikan(seri, "capture.kernel_drops")
        total += sum(v for _, v in drop)
        for s in geser:
            lo, hi = JENDELA[0] + s, JENDELA[1] - s   # s = +3: menyempit, s = -3: melebar
            geser[s] += sum(v for t, v in drop if lo <= (t - t0).total_seconds() <= hi)
        if sum(v for _, v in drop):
            catat = [(round((t - t0).total_seconds()), v) for t, v in drop if v]
            detail.append((m["kode"], m["ulang"], catat))
        # [6] CPU host
        h = mpstat_per_detik(os.path.join(d, "mpstat.txt"))
        off = dt.timedelta(hours=SELISIH_JAM_HOST)
        jam = {x["t"]: x for x in h}
        dalam = [jam[(t + off).strftime("%H:%M:%S")]["all"]["busy"] for t, _ in drop
                 if JENDELA[0] <= (t - t0).total_seconds() <= JENDELA[1] and (t + off).strftime("%H:%M:%S") in jam]
        luar = [jam[(t + off).strftime("%H:%M:%S")]["all"]["busy"] for t, _ in drop
                if ((t - t0).total_seconds() < JENDELA[0] or JENDELA[1] < (t - t0).total_seconds() <= DURASI)
                and (t + off).strftime("%H:%M:%S") in jam]
        k = (m["thread"], m["beban_persen"]); r = host_sken.setdefault(k, {"dalam": [], "luar": []})
        r["dalam"] += dalam; r["luar"] += luar
        core = [c for c in h[0] if c not in ("t", "all")]
        rata = A.baca_mpstat(os.path.join(d, "mpstat.txt"))   # sama dengan kolom cpu_host_maks
        tersibuk = max(rata, key=rata.get)
        detik_ge95 = sum(1 for x in h if any(x[c]["busy"] >= 95 for c in core if c in x))
        pernah95 = {c for x in h for c in core if c in x and x[c]["busy"] >= 95}
        inti.append(dict(kode=m["kode"], ulang=m["ulang"], semua=st.mean(x["all"]["busy"] for x in h),
                         tersibuk=rata[tersibuk], n_detik=len(h), detik_ge95=detik_ge95,
                         core_berbeda=len(pernah95), tersibuk_ge95=sum(1 for x in h if x[tersibuk]["busy"] >= 95)))
    tulis(f, f"    total drop {total} paket; di dalam selang {geser[0]} paket ({100 * geser[0] / total:.1f}%)")
    tulis(f, f"    selang digeser 3 detik: menyempit {100 * geser[3] / total:.1f}%, melebar {100 * geser[-3] / total:.1f}%")
    tulis(f, "    catatan kenaikan kernel_drops (detik setelah awal trafik, jumlah paket):")
    for kode, ul, c in detail:
        tulis(f, f"      {kode} ke-{ul}: {c}")
    # pemeriksaan S12 ke-1: kapan drop tercatat dibanding alert malware
    d = os.path.join(a.hasil, "S12_u1")
    if os.path.isdir(d):
        seri = seri_stats(os.path.join(d, "stats.log"))
        # penghitung kernel diperbarui kira-kira tiap 3 detik: ambil pembaruan terakhir (kernel_packets berubah) dengan drop 0
        nol = [seri[i][0] for i in range(1, len(seri)) if seri[i][1].get("capture.kernel_drops", 0) == 0
               and seri[i][1].get("capture.kernel_packets", 0) != seri[i - 1][1].get("capture.kernel_packets", 0)]
        ada = [t for t, c in seri if c.get("capture.kernel_drops", 0) > 0]
        waktu_alert = sorted(dt.datetime.strptime(b[:26], "%m/%d/%Y-%H:%M:%S.%f") for b in open(os.path.join(d, "fast.log")))
        tulis(f, f"    S12 ke-1: alert malware pertama {waktu_alert[0]:%H:%M:%S.%f}, terakhir {waktu_alert[-1]:%H:%M:%S.%f}")
        tulis(f, f"              kernel_drops masih 0 pada pembaruan {max(t for t in nol if t < ada[0]):%H:%M:%S}, "
                 f"pertama > 0 pada {ada[0]:%H:%M:%S} ({seri[[t for t, _ in seri].index(ada[0])][1]['capture.kernel_drops']} paket)")

    tulis(f, "\n[6] CPU host (mpstat laptop)")
    for k in sorted(host_sken):
        r = host_sken[k]
        tulis(f, f"    {k[0]} thread, {k[1]}% K: seluruh core di dalam selang {st.mean(r['dalam']):.1f}%, di luar {st.mean(r['luar']):.1f}%")
    rng = lambda kk: (min(x[kk] for x in inti), max(x[kk] for x in inti))
    tulis(f, "    seluruh core rata-rata per pengujian: %.1f-%.1f%%" % rng("semua"))
    tulis(f, "    core tersibuk rata-rata per pengujian: %.1f-%.1f%%" % rng("tersibuk"))
    tulis(f, "    detik dengan sedikitnya satu core >= 95%%: %d-%d dari %d detik" % (*rng("detik_ge95"), inti[0]["n_detik"]))
    tulis(f, "    jumlah core yang pernah mencapai >= 95%% dalam satu pengujian: %d-%d" % rng("core_berbeda"))
    tulis(f, "    detik ketika core tersibuk itu sendiri >= 95%%: %d-%d" % rng("tersibuk_ge95"))

    # [7] verifikasi
    if a.verifikasi:
        tulis(f, "\n[7] Pengujian verifikasi (selang 60 detik sejak paket pertama menurut stats.log)")
        label = A.baca_label(a.label)
        malware = {k for k, v in label.items() if not A.negatif(v)}
        tabel = []
        for d in sorted(glob.glob(os.path.join(a.verifikasi, "S*_v*")),
                        key=lambda x: (int(os.path.basename(x).split("_v")[1]), int(os.path.basename(x)[1:].split("_")[0]))):
            b = A.olah_pengujian(d, label)
            seri = seri_stats(os.path.join(d, "stats.log"))
            t0 = next(t for t, c in seri if c.get("capture.kernel_packets", 0) > 0)
            h = mpstat_per_detik(os.path.join(d, "vm_verif", "mpstat_vm.txt"))
            w = [x for x in h if 0 <= (dt.datetime.combine(t0.date(), dt.time.fromisoformat(x["t"])) - t0).total_seconds() < DURASI]
            vcpu = [c for c in w[0] if c not in ("t", "all")]
            rata = {c: st.mean(x[c]["busy"] for x in w) for c in vcpu}
            sib = max(rata, key=rata.get)
            # interrupt virtio (adapter 2) dan softirq NET_RX
            def baris_proc(path, cari):
                for l in open(path):
                    if cari in l:
                        return [int(x) for x in l.split()[1:1 + len(vcpu)]]
            ia = baris_proc(os.path.join(d, "vm_verif", "interrupts_awal.txt"), "virtio0")
            ib = baris_proc(os.path.join(d, "vm_verif", "interrupts_akhir.txt"), "virtio0")
            sa = baris_proc(os.path.join(d, "vm_verif", "softirqs_awal.txt"), "NET_RX")
            sb = baris_proc(os.path.join(d, "vm_verif", "softirqs_akhir.txt"), "NET_RX")
            di = [y - x for x, y in zip(ia, ib)]; ds = [y - x for x, y in zip(sa, sb)]
            # Client Hello malware yang terekam tcpdump di VM
            ch = set()
            p = os.path.join(d, "client_hello.tsv")
            if os.path.exists(p):
                for l in open(p):
                    k = l.rstrip("\n").split("\t")
                    if len(k) >= 5 and k[1]:
                        kk = A.kunci_flow(k[1], k[2], k[3], k[4])
                        if kk in malware:
                            ch.add(kk)
            tcpd = re.search(r"(\d+) packets dropped by kernel", open(os.path.join(d, "vm_verif", "tcpdump.txt")).read())
            tabel.append(dict(
                pengujian=os.path.basename(d), thread=b["thread"], beban=b["beban_persen"],
                P=b["P"], N=b["N"], R=b["R"], D=b["D"],
                PDR=b["PDR"], PHV=b["PHV"], DR=b["DR"], FPR=b["FPR"], sah=b["valid"],
                ch_malware=len(ch), ch_total=len(malware), tcpdump_drop=int(tcpd.group(1)) if tcpd else None,
                vcpu_tersibuk=sib, vcpu_rata=rata[sib], vcpu_soft=st.mean(x[sib]["soft"] for x in w),
                vcpu_puncak=max(x[sib]["busy"] for x in w), vcpu_lain_maks=max(v for c, v in rata.items() if c != sib),
                irq_persen=100 * di[int(sib)] / sum(di), netrx_persen=100 * ds[int(sib)] / sum(ds), n_detik=len(w)))
        kol = list(tabel[0].keys())
        with open(os.path.join(a.keluaran, "verifikasi_per_pengujian.csv"), "w", newline="") as g:
            wr = csv.DictWriter(g, fieldnames=kol); wr.writeheader(); wr.writerows(tabel)
        tulis(f, "    pengujian thr beban   PDR(%)   PHV(%)    DR(%)  FPR(%) sah    CH-mal  drop-tcpdump vCPU  rata  soft puncak lain  IRQ%  NET_RX%")
        for t in tabel:
            tulis(f, f"    {t['pengujian']:9s} {t['thread']:>3} {t['beban']:>4}% {t['PDR']:8.4f} {t['PHV']:8.4f} {t['DR']:8.2f} {t['FPR']:6.2f} "
                     f"{t['sah']:5s} {t['ch_malware']:>3}/{t['ch_total']}  {t['tcpdump_drop']:>12} {t['vcpu_tersibuk']:>4} {t['vcpu_rata']:5.1f} {t['vcpu_soft']:5.1f} "
                     f"{t['vcpu_puncak']:6.1f} {t['vcpu_lain_maks']:4.1f} {t['irq_persen']:5.1f} {t['netrx_persen']:6.1f}")

    # [8] buffer AF_PACKET
    tulis(f, "\n[8] Buffer AF_PACKET per worker thread (tpacket v3)")
    tulis(f, "    rumus kode sumber Suricata 8.0.8 (runmode-af-packet.c, source-af-packet.c):")
    tulis(f, "    ring-size = max-pending-packets x 2 / threads; block_nr = ring-size / (block_size/frame_size) + 1")
    for t in (1, 2, 4):
        ring = 1024 * 2 // t; fpb = 131072 // 1616; bn = ring // fpb + 1
        tulis(f, f"    {t} thread: ring-size {ring}, {bn} blok x 128 KiB = {bn * fpb} frame per soket, total {t * bn * fpb} frame")
    if a.verifikasi:
        for p in sorted(glob.glob(os.path.join(a.verifikasi, "afp_info*", "konsol.txt")) + glob.glob(os.path.join(a.verifikasi, "buffer_*.txt"))):
            for l in open(p):
                if "rx ring params" in l:
                    tulis(f, f"    log {os.path.relpath(p, a.verifikasi)}: {l.split('] ')[-1].strip()}")
    f.close()
    print(f"\n[✓] tersimpan di {a.keluaran}/analisis_tambahan.txt dan verifikasi_per_pengujian.csv")


if __name__ == "__main__":
    main()
