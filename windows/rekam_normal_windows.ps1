# =====================================================================
# rekam_normal_windows.ps1 - [WINDOWS] merekam trafik HTTPS normal dari klien Windows
# (SChannel/WinINet/WinHTTP) untuk kelas normal_windows dan beban latar.
#
# Jalankan di partisi Windows laptop, di PowerShell yang dibuka dengan
# "Run as administrator" (klik kanan Start > Terminal (Admin) / Windows PowerShell (Admin)):
#   powershell -ExecutionPolicy Bypass -File .\rekam_normal_windows.ps1 -Daftar
#   powershell -ExecutionPolicy Bypass -File .\rekam_normal_windows.ps1 -Nomor 1 -Antarmuka 4 -Menit 15
#   powershell -ExecutionPolicy Bypass -File .\rekam_normal_windows.ps1 -Nomor 2 -Antarmuka 4 -Menit 15
#
# Mengapa Admin: skrip mematikan Large Send Offload (LSO) dan Receive Segment Coalescing (RSC)
# pada adapter selama merekam, lalu mengembalikannya. Tanpa itu paket yang terekam bisa lebih
# besar dari MTU dan TLS Client Hello terpotong saat penyiapan bahan uji.
#
# Selama merekam: buka situs dari Daftar A (rekaman 1) atau Daftar B (rekaman 2) panduan Bab 5
# di Microsoft Edge dan Google Chrome (jendela InPrivate/Incognito), lalu buka Windows Update
# dan Microsoft Store. JANGAN login ke akun pribadi (email, media sosial, bank).
# Hasil: C:\Users\<nama>\lab\normal_windows<Nomor>.pcapng dan ringkasan_windows<Nomor>.txt
#        -> salin ke ~/lab/bahan di CachyOS.
# =====================================================================
param(
  [int]$Nomor = 1,
  [int]$Antarmuka = 0,
  [int]$Menit = 15,
  [switch]$Daftar,
  [switch]$TanpaAdmin
)
$ErrorActionPreference = "Stop"
$dumpcap = "C:\Program Files\Wireshark\dumpcap.exe"
if (-not (Test-Path $dumpcap)) { Write-Host "[x] dumpcap.exe tidak ditemukan. Pasang Wireshark + Npcap dulu."; exit 1 }

$daftarIf = & $dumpcap -D
if ($Daftar -or $Antarmuka -eq 0) {
  Write-Host "Daftar antarmuka (pilih nomor Wi-Fi/Ethernet yang tersambung internet):"
  $daftarIf | ForEach-Object { Write-Host $_ }
  Write-Host ""
  Write-Host "Adapter yang sedang tersambung menurut Windows:"
  Get-NetAdapter | Where-Object Status -eq "Up" | ForEach-Object { Write-Host ("  " + $_.Name + "  (" + $_.InterfaceDescription + ")") }
  exit 0
}

# --- cari adapter Windows yang sesuai dengan nomor antarmuka dumpcap (lewat GUID)
$baris = $daftarIf | Where-Object { $_ -match ("^\s*" + $Antarmuka + "\.\s") } | Select-Object -First 1
if (-not $baris) { Write-Host "[x] Nomor antarmuka $Antarmuka tidak ada. Jalankan dengan -Daftar."; exit 1 }
$adapter = $null
if ($baris -match "\{([0-9A-Fa-f\-]+)\}") {
  $guid = "{" + $Matches[1] + "}"
  $adapter = Get-NetAdapter | Where-Object { $_.InterfaceGuid -eq $guid } | Select-Object -First 1
}
if ($adapter) { Write-Host ("[i] Antarmuka " + $Antarmuka + " = adapter '" + $adapter.Name + "'") }
else { Write-Host "[!] Adapter Windows untuk antarmuka ini tidak dikenali; offloading tidak dapat diatur." }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
           [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin -and -not $TanpaAdmin) {
  Write-Host "[x] PowerShell ini bukan Administrator, sehingga offloading tidak bisa dimatikan."
  Write-Host "    Tutup, lalu buka lagi lewat klik kanan Start > Terminal (Admin) atau Windows PowerShell (Admin)."
  Write-Host "    (Jika tetap ingin merekam tanpa Admin, tambahkan opsi -TanpaAdmin; rekaman bisa ditolak saat penyiapan bahan uji.)"
  exit 1
}

# --- catat versi untuk Tabel 2.2 skripsi
$out = Join-Path $env:USERPROFILE "lab"   # C:\Users\<nama>\lab (di luar OneDrive)
New-Item -ItemType Directory -Force -Path $out | Out-Null
$berkas = Join-Path $out ("normal_windows{0}.pcapng" -f $Nomor)
$versi = Join-Path $out "versi_windows.txt"
$os = Get-CimInstance Win32_OperatingSystem
@(
  "Tanggal     : $(Get-Date -Format 'yyyy-MM-dd HH:mm')",
  "Windows     : $($os.Caption) versi $($os.Version) build $($os.BuildNumber)",
  "Wireshark   : $(& $dumpcap -v | Select-Object -First 1)",
  "PowerShell  : $($PSVersionTable.PSVersion)",
  "curl.exe    : $(& curl.exe -V | Select-Object -First 1)",
  "Adapter     : $(if ($adapter) { $adapter.Name + ' / ' + $adapter.InterfaceDescription } else { '-' })",
  "Administrator: $admin"
) | Set-Content -Encoding UTF8 $versi
Get-Content $versi

# --- matikan LSO dan RSC selama merekam (dikembalikan di blok finally)
$lsoAwal = @(); $rscAwal = @()
if ($admin -and $adapter) {
  try { $lsoAwal = @(Get-NetAdapterLso -Name $adapter.Name -ErrorAction Stop | Where-Object { $_.IPv4Enabled -or $_.IPv6Enabled }) } catch {}
  try { $rscAwal = @(Get-NetAdapterRsc -Name $adapter.Name -ErrorAction Stop | Where-Object { $_.IPv4Enabled -or $_.IPv6Enabled }) } catch {}
  try { Disable-NetAdapterLso -Name $adapter.Name -ErrorAction Stop; Write-Host "[i] LSO dimatikan selama merekam" } catch { Write-Host "[i] LSO tidak tersedia pada adapter ini (tidak masalah)" }
  try { Disable-NetAdapterRsc -Name $adapter.Name -ErrorAction Stop; Write-Host "[i] RSC dimatikan selama merekam" } catch { Write-Host "[i] RSC tidak tersedia pada adapter ini (tidak masalah)" }
  Start-Sleep -Seconds 8   # adapter tersambung ulang setelah pengaturan berubah
}

try {
  Write-Host "[i] Merekam TCP port 443 di antarmuka $Antarmuka selama $Menit menit -> $berkas"
  # Start-Process menggabung argumen dengan spasi, jadi filter dan nama berkas diberi tanda kutip sendiri
  $arg = "-i $Antarmuka -f `"tcp port 443`" -a duration:$($Menit * 60) -w `"$berkas`""
  $rekam = Start-Process -FilePath $dumpcap -ArgumentList $arg -PassThru -NoNewWindow
  Start-Sleep -Seconds 3
  if ($rekam.HasExited) { Write-Host "[x] dumpcap berhenti sendiri. Periksa nomor antarmuka (-Daftar) dan pemasangan Npcap."; exit 1 }

  $situs = @("https://www.wikipedia.org", "https://www.kompas.com", "https://www.detik.com",
             "https://github.com", "https://www.umkt.ac.id", "https://www.microsoft.com",
             "https://learn.microsoft.com", "https://www.python.org", "https://www.bbc.com",
             "https://www.cloudflare.com", "https://www.mozilla.org", "https://www.kernel.org")
  $selesai = (Get-Date).AddMinutes($Menit)
  Write-Host "[i] Membangkitkan trafik curl.exe dan Invoke-WebRequest. Silakan juga browsing dengan Edge."
  while ((Get-Date) -lt $selesai -and -not $rekam.HasExited) {
    foreach ($u in $situs) {
      if ((Get-Date) -ge $selesai) { break }
      try { & curl.exe -4 -s -o NUL -m 15 $u; Write-Host "curl.exe $u" } catch {}
      Start-Sleep -Seconds 2
      try { Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 15 | Out-Null; Write-Host "Invoke-WebRequest $u" } catch {}
      Start-Sleep -Seconds 2
    }
  }
  $rekam.WaitForExit()
}
finally {
  if ($admin -and $adapter) {
    if ($lsoAwal.Count -gt 0) { try { Enable-NetAdapterLso -Name $adapter.Name -ErrorAction Stop; Write-Host "[i] LSO dikembalikan" } catch {} }
    if ($rscAwal.Count -gt 0) { try { Enable-NetAdapterRsc -Name $adapter.Name -ErrorAction Stop; Write-Host "[i] RSC dikembalikan" } catch {} }
  }
}
if (-not (Test-Path $berkas)) { Write-Host "[x] Berkas rekaman tidak terbentuk. Lihat pesan dumpcap di atas."; exit 1 }

# --- periksa hasil rekaman (sama seperti 10_rekam_normal.sh di Linux)
$ErrorActionPreference = "Continue"
$tshark = "C:\Program Files\Wireshark\tshark.exe"
$ringkas = Join-Path $out ("ringkasan_windows{0}.txt" -f $Nomor)
$hasil = @("Rekaman Windows $Nomor, antarmuka $Antarmuka, $Menit menit, $(Get-Date -Format 'yyyy-MM-dd HH:mm')",
           ("Berkas      : " + $berkas + " (" + [math]::Round((Get-Item $berkas).Length / 1MB, 1) + " MB)"))
if (Test-Path $tshark) {
  $besar = @(& $tshark -r $berkas -Y "frame.len > 1514" -T fields -e frame.number | Where-Object { $_ }).Count
  $ch = @(& $tshark -r $berkas -Y "ip && tls.handshake.type == 1" -T fields -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport | Where-Object { $_ } | Sort-Object -Unique).Count
  $ch6 = @(& $tshark -r $berkas -Y "ipv6 && tls.handshake.type == 1" -T fields -e ipv6.src -e tcp.srcport -e ipv6.dst -e tcp.dstport | Where-Object { $_ } | Sort-Object -Unique).Count
  $hasil += "paket lebih besar dari MTU: $besar (wajar di Windows WiFi; dipecah otomatis oleh 12_siapkan_bahan_uji.sh di CachyOS)"
  $hasil += "flow TLS IPv6 (Client Hello): $ch6 (sebaiknya 0 karena IPv6 dimatikan saat merekam)"
  if ($Nomor -ne 1) { $hasil += "flow TLS IPv4 (Client Hello): $ch (rekaman kedua menjadi beban latar, tidak ada batas minimal)" }
  elseif ($ch -ge 100) { $hasil += "[OK] flow TLS IPv4 (Client Hello): $ch (minimal 100)" }
  else { $hasil += "[!] flow TLS IPv4 (Client Hello) baru $ch, kurang dari 100. Rekam ulang lebih lama atau buka lebih banyak situs; pastikan IPv6 sudah dimatikan (panduan Bab 5)." }
} else {
  $hasil += "[!] tshark.exe tidak ditemukan; jumlah flow akan diperiksa di CachyOS (Bab 6)."
}
$hasil | Set-Content -Encoding UTF8 $ringkas
$hasil | ForEach-Object { Write-Host $_ }
Write-Host ("[OK] Selesai: " + $berkas)
Write-Host ("     Salin normal_windows" + $Nomor + ".pcapng, ringkasan_windows" + $Nomor + ".txt, dan versi_windows.txt ke CachyOS: ~/lab/bahan/")
