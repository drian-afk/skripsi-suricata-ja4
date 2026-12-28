#!/usr/bin/env python3
"""
potong_flow.py - menyimpan hanya N paket pertama dari setiap flow TCP pada berkas PCAP
dan membuang padding Ethernet di ujung frame (N = 0 berarti semua paket disimpan).

Padding perlu dibuang karena tcprewrite (setidaknya versi 4.4.x) menyesuaikan panjang
header IP dengan panjang frame. Frame ACK 60 bita yang berisi padding lalu terbaca
seolah membawa 6 bita data TCP, urutan nomor TCP menjadi rusak, dan TLS Client Hello
tidak bisa dibaca lagi oleh tshark maupun Suricata.

Dipakai oleh 12_siapkan_bahan_uji.sh untuk PCAP uji berlabel. JA4 dihitung dari
TLS Client Hello di awal flow, jadi sisa isi flow (unduhan, gambar, video) tidak
dibutuhkan untuk deteksi. Dengan memotongnya, PCAP berlabel menjadi kecil sehingga
laju pengirimannya tidak mengubah tingkat beban yang diatur oleh trafik beban latar.

  python3 potong_flow.py <masuk.pcap> <keluar.pcap> <N>

Hanya membaca format pcap klasik berlink-type Ethernet (bukan pcapng). Paket selain
TCP di atas IPv4/IPv6 dibuang. Mencetak: paket_masuk paket_keluar jumlah_flow
"""
import struct
import sys


def main():
    masuk, keluar, batas = sys.argv[1], sys.argv[2], int(sys.argv[3])
    with open(masuk, "rb") as f, open(keluar, "wb") as g:
        kepala = f.read(24)
        if len(kepala) < 24:
            sys.exit(f"[x] {masuk}: bukan berkas pcap")
        magic = kepala[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            e = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            e = ">"
        else:
            sys.exit(f"[x] {masuk}: bukan pcap klasik (mungkin pcapng). Ubah dulu dengan: tshark -r berkas -F pcap -w keluar.pcap")
        linktype = struct.unpack(e + "I", kepala[20:24])[0]
        if linktype != 1:
            sys.exit(f"[x] {masuk}: link-type {linktype}, bukan Ethernet")
        g.write(kepala)
        hitung = {}
        n_masuk = n_keluar = 0
        while True:
            h = f.read(16)
            if len(h) < 16:
                break
            _, _, incl, _ = struct.unpack(e + "IIII", h)
            data = f.read(incl)
            if len(data) < incl:
                break
            n_masuk += 1
            kunci = kunci_flow(data)
            if kunci is None:
                continue
            c = hitung.get(kunci, 0)
            if batas == 0 or c < batas:
                hitung[kunci] = c + 1
                baru = buang_padding(data)
                ts1, ts2, _, asli = struct.unpack(e + "IIII", h)
                if len(baru) < len(data):      # padding dibuang: panjang asli = panjang baru
                    asli = len(baru)
                g.write(struct.pack(e + "IIII", ts1, ts2, len(baru), asli))
                data = baru
                g.write(data)
                n_keluar += 1
    print(n_masuk, n_keluar, len(hitung))


def buang_padding(d):
    """Potong frame tepat di akhir paket IP (membuang padding Ethernet)."""
    if len(d) < 14:
        return d
    et = (d[12] << 8) | d[13]
    off = 14
    while et == 0x8100 and len(d) >= off + 4:
        et = (d[off + 2] << 8) | d[off + 3]
        off += 4
    if et == 0x0800 and len(d) >= off + 4:
        ip_len = (d[off + 2] << 8) | d[off + 3]
        if ip_len < 20:          # panjang IP 0 (ditulis offload Windows): jangan dipotong
            return d
        panjang = off + ip_len
    elif et == 0x86DD and len(d) >= off + 6:
        panjang = off + 40 + ((d[off + 4] << 8) | d[off + 5])
    else:
        return d
    return d[:panjang] if 0 < panjang < len(d) else d


def kunci_flow(d):
    """Kunci flow dua arah (alamat dan port diurutkan) atau None bila bukan TCP."""
    if len(d) < 14:
        return None
    et = (d[12] << 8) | d[13]
    off = 14
    while et == 0x8100 and len(d) >= off + 4:        # tag VLAN
        et = (d[off + 2] << 8) | d[off + 3]
        off += 4
    if et == 0x0800:                                  # IPv4
        if len(d) < off + 20 or d[off + 9] != 6:
            return None
        ihl = (d[off] & 0x0F) * 4
        a, b = d[off + 12:off + 16], d[off + 16:off + 20]
        t = off + ihl
    elif et == 0x86DD:                                # IPv6 (tanpa header tambahan)
        if len(d) < off + 40 or d[off + 6] != 6:
            return None
        a, b = d[off + 8:off + 24], d[off + 24:off + 40]
        t = off + 40
    else:
        return None
    if len(d) < t + 4:
        return None
    x = a + d[t:t + 2]
    y = b + d[t + 2:t + 4]
    return (x, y) if x <= y else (y, x)


if __name__ == "__main__":
    main()
