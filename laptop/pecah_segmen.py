#!/usr/bin/env python3
"""
pecah_segmen.py - memecah frame TCP/IPv4 yang lebih besar dari MTU menjadi beberapa segmen
berukuran normal, seperti yang dilakukan kartu jaringan (TSO/LSO) sebelum paket dikirim.

Mengapa perlu: di Windows, Npcap merekam paket keluar SEBELUM dipecah oleh lapisan offload,
sehingga satu frame di rekaman bisa berisi puluhan KB data TCP, padahal di jaringan WiFi data
itu dikirim sebagai beberapa segmen <= 1.500 bita (MTU). Jika frame besar itu dipotong
(tcprewrite --mtu-trunc), TLS Client Hello di dalamnya rusak. Skrip ini mengembalikan frame
besar ke bentuk yang benar-benar terkirim di jaringan:
  - data TCP dibagi per (MTU - header IP - header TCP) bita, opsi TCP dipertahankan;
  - nomor urut TCP setiap segmen = nomor urut asli + posisi data;
  - flag PSH dan FIN hanya pada segmen terakhir;
  - panjang IP, IP ID (bertambah 1 per segmen), checksum IP dan TCP dihitung ulang;
  - waktu rekam semua segmen sama dengan frame asal.
Frame lain (<= MTU, non-TCP, IPv6) disalin apa adanya. Hanya pcap klasik Ethernet.

  python3 pecah_segmen.py <masuk.pcap> <keluar.pcap> [MTU=1500]
Mencetak: frame_masuk frame_besar segmen_baru frame_keluar
"""
import struct
import sys


def csum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def main():
    masuk, keluar = sys.argv[1], sys.argv[2]
    mtu = int(sys.argv[3]) if len(sys.argv) > 3 else 1500
    n_in = n_besar = n_seg = n_out = 0
    n_nol = [0]
    with open(masuk, "rb") as f, open(keluar, "wb") as g:
        kepala = f.read(24)
        magic = kepala[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            e = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            e = ">"
        else:
            sys.exit(f"[x] {masuk}: bukan pcap klasik (ubah dulu: tshark -r berkas -F pcap -w keluar.pcap)")
        if struct.unpack(e + "I", kepala[20:24])[0] != 1:
            sys.exit(f"[x] {masuk}: bukan rekaman Ethernet")
        # snaplen di kepala keluaran dinaikkan agar aman dibaca
        g.write(kepala[:16] + struct.pack(e + "I", 262144) + kepala[20:24])

        def tulis(ts1, ts2, frame):
            nonlocal n_out
            g.write(struct.pack(e + "IIII", ts1, ts2, len(frame), len(frame)) + frame)
            n_out += 1

        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            ts1, ts2, incl, orig = struct.unpack(e + "IIII", rh)
            d = f.read(incl)
            if len(d) < incl:
                break
            n_in += 1
            # cari header IPv4 (lewati VLAN jika ada)
            off, et = 14, struct.unpack("!H", d[12:14])[0] if len(d) >= 14 else 0
            while et in (0x8100, 0x88A8) and len(d) >= off + 4:
                et = struct.unpack("!H", d[off + 2:off + 4])[0]
                off += 4
            if et != 0x0800 or len(d) < off + 20 or incl != orig:
                tulis(ts1, ts2, d); continue
            ihl = (d[off] & 0x0F) * 4
            if d[off + 9] != 6 or len(d) < off + ihl + 20:
                tulis(ts1, ts2, d); continue
            ip_len = struct.unpack("!H", d[off + 2:off + 4])[0]
            ada = len(d) - off
            if ip_len == 0 or ip_len > ada:   # LSO sering menulis panjang IP 0
                ip_len = ada
            if ip_len <= mtu:
                if struct.unpack("!H", d[off + 2:off + 4])[0] == 0:
                    # offload Windows menulis panjang IP 0 juga pada frame kecil: isi panjang yang benar
                    dd = bytearray(d)
                    dd[off + 2:off + 4] = struct.pack("!H", ip_len)
                    dd[off + 10:off + 12] = b"\x00\x00"
                    dd[off + 10:off + 12] = struct.pack("!H", csum(bytes(dd[off:off + ihl])))
                    d = bytes(dd)
                    n_nol[0] += 1
                tulis(ts1, ts2, d); continue
            frag = struct.unpack("!H", d[off + 6:off + 8])[0]
            if frag & 0x3FFF:                  # fragmen IP: jangan disentuh
                tulis(ts1, ts2, d); continue
            t = off + ihl
            thl = (d[t + 12] >> 4) * 4
            data = d[t + thl:off + ip_len]
            mss = mtu - ihl - thl
            if mss <= 0 or not data:
                tulis(ts1, ts2, d); continue
            n_besar += 1
            eth, iph, tcph = d[:off], bytearray(d[off:off + ihl]), d[t:t + thl]
            seq0 = struct.unpack("!I", tcph[4:8])[0]
            ipid0 = struct.unpack("!H", iph[4:6])[0]
            flags = tcph[13]
            src, dst = bytes(iph[12:16]), bytes(iph[16:20])
            potong = [data[i:i + mss] for i in range(0, len(data), mss)]
            for k, isi in enumerate(potong):
                akhir = k == len(potong) - 1
                th = bytearray(tcph)
                th[4:8] = struct.pack("!I", (seq0 + k * mss) & 0xFFFFFFFF)
                th[13] = flags if akhir else (flags & ~0x09)   # PSH(0x08) dan FIN(0x01) hanya di akhir
                th[16:18] = b"\x00\x00"
                semu = src + dst + struct.pack("!BBH", 0, 6, len(th) + len(isi))
                th[16:18] = struct.pack("!H", csum(semu + bytes(th) + isi))
                ih = bytearray(iph)
                ih[2:4] = struct.pack("!H", ihl + len(th) + len(isi))
                ih[4:6] = struct.pack("!H", (ipid0 + k) & 0xFFFF)
                ih[10:12] = b"\x00\x00"
                ih[10:12] = struct.pack("!H", csum(bytes(ih)))
                tulis(ts1, ts2, eth + bytes(ih) + bytes(th) + isi)
                n_seg += 1
    print(n_in, n_besar, n_seg, n_out, n_nol[0])


if __name__ == "__main__":
    main()
