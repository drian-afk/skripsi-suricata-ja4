# Analisis Pengaruh Jumlah Worker Thread terhadap Kinerja Suricata dalam Mendeteksi Trafik Malware Terenkripsi Berbasis JA4 Fingerprinting

Kode program skripsi Adrian Ramadany (NIM 2311102441108), Program Studi Teknik Informatika,
Fakultas Sains dan Teknologi, Universitas Muhammadiyah Kalimantan Timur.

Repositori ini berisi skrip yang dipakai untuk membangun lingkungan uji, menyiapkan bahan uji,
menjalankan 60 pengujian Suricata 8.0.8 (1, 2, dan 4 worker thread pada beban 25%, 50%, 75%, dan
100% K), serta menghitung metrik dan uji statistik yang dilaporkan pada Bab III skripsi.

## Isi repositori

| Folder atau berkas | Isi |
| --- | --- |
| `config.env` | satu-satunya berkas konfigurasi; berisi nilai yang dipakai pada pengujian (K = 900 Mbps, laju PCAP berlabel 12 Mbps, seed 2026) |
| `laptop/` | skrip untuk host CachyOS, dijalankan berurutan dengan `bash nama_skrip.sh` |
| `vm/` | skrip untuk mesin virtual Ubuntu Server 22.04 yang menjalankan Suricata |
| `windows/` | skrip PowerShell untuk merekam trafik normal Windows |
| `panduan/` | panduan praktik langkah demi langkah |
| `BACA_DULU.txt` | ringkasan urutan skrip |

Urutan skrip di `laptop/`: `00_cek_laptop` → `01_atur_vm` → `02_siapkan_ssh` → `10_rekam_normal` →
`11_lihat_flow` → `12_siapkan_bahan_uji` → `13_rule_ja4` → `14_nilai_dasar` → `20_ukur_k` →
`21_uji_coba` → `30_jalankan_pengujian` (dipantau dengan `31_status`) → `40_analisis` → `41_kemas_hasil`.

## Lingkungan yang dipakai

Laptop Intel Core i5-1135G7 dengan RAM 16 GB, host CachyOS, VirtualBox 7.2.22, tcpreplay 4.6.2,
Wireshark/tshark 5.0.0, dan Python 3.14 (pandas, SciPy, statsmodels, matplotlib). Mesin virtual
Ubuntu Server 22.04 LTS dengan 5 vCPU dan RAM 6 GB menjalankan Suricata 8.0.8 dalam mode AF_PACKET
dan runmode workers. Rincian lengkap ada pada Bab II skripsi.

## Data penelitian

Data tidak disertakan di repositori ini.

- **PCAP malware** diunduh sendiri dari [Malware-Traffic-Analysis.net](https://www.malware-traffic-analysis.net/):
  [2022-03-01](https://www.malware-traffic-analysis.net/2022/03/01/index.html) (Cobalt Strike, acuan),
  [2022-03-24](https://www.malware-traffic-analysis.net/2022/03/24/index.html) (Cobalt Strike, uji),
  [2024-01-09](https://www.malware-traffic-analysis.net/2024/01/09/index.html) (AsyncRAT, acuan), dan
  [2024-02-21](https://www.malware-traffic-analysis.net/2024/02/21/index.html) (AsyncRAT, uji).
  Unduh hanya berkas PCAP dan IOC; kata sandi arsip tercantum pada halaman *About* situs tersebut.
- **Trafik normal** direkam sendiri dengan `laptop/10_rekam_normal.sh` (Linux) dan
  `windows/rekam_normal_windows.ps1` (Windows).

## Keselamatan

Penelitian ini hanya memutar ulang rekaman PCAP di jaringan Host-Only yang terisolasi. Tidak ada
malware yang dijalankan. Jangan mengunggah PCAP malware ke repositori publik.
