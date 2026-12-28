#!/usr/bin/env bash
# =====================================================================
# 01_atur_vm.sh - [LAPTOP] mengatur jaringan dan sumber daya VM lewat VBoxManage.
# VM HARUS dalam keadaan MATI (Power Off) sebelum skrip ini dijalankan.
# =====================================================================
source "$(dirname "$0")/lib_umum.sh"
wajib_ada VBoxManage
VBoxManage showvminfo "$VM_NAMA" >/dev/null 2>&1 || gagal "VM '$VM_NAMA' tidak ditemukan. Samakan VM_NAMA di config.env."
if VBoxManage showvminfo "$VM_NAMA" --machinereadable | grep -q '^VMState="running"'; then
  gagal "VM masih menyala. Matikan dulu (di VM: sudo poweroff)."
fi

if ! VBoxManage list hostonlyifs | grep -q "^Name: *$HOST_IF$"; then
  info "Membuat antarmuka Host-Only $HOST_IF"
  VBoxManage hostonlyif create
fi
VBoxManage hostonlyif ipconfig "$HOST_IF" --ip=192.168.56.1 --netmask=255.255.255.0

info "CPU 5, RAM 6144 MB"
VBoxManage modifyvm "$VM_NAMA" --cpus=5 --memory=6144
info "Adapter 1: NAT + penerusan port SSH 127.0.0.1:$VM_SSH_PORT -> VM:22"
VBoxManage modifyvm "$VM_NAMA" --nic1=nat
VBoxManage modifyvm "$VM_NAMA" --nat-pf1 delete ssh 2>/dev/null || true
VBoxManage modifyvm "$VM_NAMA" --nat-pf1 "ssh,tcp,127.0.0.1,$VM_SSH_PORT,,22"
info "Adapter 2: Host-Only $HOST_IF, virtio-net, promiscuous allow-all"
VBoxManage modifyvm "$VM_NAMA" --nic2=hostonly --host-only-adapter2="$HOST_IF" \
  --nic-type2=virtio --nic-promisc2=allow-all --cable-connected2=on

echo; VBoxManage showvminfo "$VM_NAMA" | grep -E "^(Number of CPUs|Memory size|NIC 1|NIC 2)"
hijau "[✓] Selesai. Nyalakan VM (headless boleh): VBoxManage startvm \"$VM_NAMA\" --type headless"
