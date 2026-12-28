#!/usr/bin/env bash
# =====================================================================
# vm_setup.sh  -  dijalankan SEKALI di [VM] Ubuntu Server 22.04
#   sudo bash vm_setup.sh enp0s8
# Argumen = nama antarmuka adapter 2 (Host-Only). Cek dulu dengan: ip -br link
# =====================================================================
set -euo pipefail

IFACE="${1:-}"
if [[ -z "$IFACE" ]]; then
  echo "Pemakaian: sudo bash vm_setup.sh <nama_antarmuka_host_only>   (contoh: enp0s8)"
  exit 1
fi
if [[ $EUID -ne 0 ]]; then
  echo "Jalankan dengan sudo: sudo bash vm_setup.sh $IFACE"; exit 1
fi
if ! ip link show "$IFACE" >/dev/null 2>&1; then
  echo "[x] Antarmuka $IFACE tidak ditemukan. Daftar antarmuka:"; ip -br link; exit 1
fi
PENGGUNA="${SUDO_USER:-$(logname)}"
RUMAH="$(getent passwd "$PENGGUNA" | cut -d: -f6)"

echo "== 1/7 Memasang Suricata dari PPA resmi OISF dan alat pendukung"
apt-get update
apt-get install -y software-properties-common
add-apt-repository -y ppa:oisf/suricata-stable
apt-get update
apt-get install -y suricata sysstat ethtool jq python3-yaml openssh-server

echo "== 2/7 Mematikan layanan Suricata bawaan (Suricata dijalankan manual per pengujian)"
systemctl disable --now suricata 2>/dev/null || true

echo "== 3/7 Mematikan pembaruan otomatis agar tidak berjalan saat pengujian"
systemctl disable --now unattended-upgrades 2>/dev/null || true
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true

echo "== 4/7 Alamat IP statis 192.168.56.10/24 pada $IFACE"
cat > /etc/netplan/60-lab-hostonly.yaml <<EOF
network:
  version: 2
  ethernets:
    $IFACE:
      dhcp4: false
      addresses: [192.168.56.10/24]
EOF
chmod 600 /etc/netplan/60-lab-hostonly.yaml
netplan apply

echo "== 5/7 Mematikan offloading pada $IFACE (permanen lewat layanan systemd)"
cat > /usr/local/sbin/lab-offload.sh <<EOF
#!/bin/bash
for fitur in rx tx sg tso gso gro lro rxvlan txvlan; do
  /usr/sbin/ethtool -K $IFACE \$fitur off 2>/dev/null || true
done
/usr/sbin/ip link set $IFACE promisc on
EOF
chmod +x /usr/local/sbin/lab-offload.sh
cat > /etc/systemd/system/lab-offload.service <<EOF
[Unit]
Description=Matikan offloading NIC untuk lab Suricata
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/lab-offload.sh
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now lab-offload.service

echo "== 6/7 Izin sudo tanpa kata sandi untuk $PENGGUNA (HANYA untuk VM lab ini)"
echo "$PENGGUNA ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/90-lab
chmod 440 /etc/sudoers.d/90-lab
visudo -cf /etc/sudoers.d/90-lab

echo "== 7/7 Berkas rule dan folder kerja"
mkdir -p /etc/suricata/rules
touch /etc/suricata/rules/ja4.rules
mkdir -p "$RUMAH/lab/uji" "$RUMAH/lab/offline"
echo "$IFACE" > "$RUMAH/lab/antarmuka.txt"
chown -R "$PENGGUNA:$PENGGUNA" "$RUMAH/lab"

echo
echo "================ RINGKASAN ================"
suricata -V
suricata --build-info | grep -iE "^ *JA4|AF_PACKET support" || true
ip -br addr show "$IFACE"
ethtool -k "$IFACE" | grep -E "generic-receive-offload|tcp-segmentation-offload|rx-checksumming" || true
echo "Selesai. Lanjutkan ke langkah berikutnya di panduan."
