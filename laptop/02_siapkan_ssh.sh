#!/usr/bin/env bash
# =====================================================================
# 02_siapkan_ssh.sh - [LAPTOP] kunci SSH tanpa kata sandi ke VM, lalu menyalin
# skrip VM (folder vm/) ke ~/lab di VM. VM harus menyala.
# =====================================================================
source "$(dirname "$0")/lib_umum.sh"
[[ -f "$HOME/.ssh/id_ed25519" ]] || ssh-keygen -t ed25519 -N "" -f "$HOME/.ssh/id_ed25519"
info "Masukkan kata sandi pengguna VM SATU KALI saja jika diminta:"
ssh-copy-id -i "$HOME/.ssh/id_ed25519.pub" -p "$VM_SSH_PORT" "$VM_USER@127.0.0.1"
ssh_vm "mkdir -p ~/lab" || gagal "SSH ke VM gagal"
ke_vm "$KIT/vm/vm_setup.sh" "lab/vm_setup.sh"
ke_vm "$KIT/vm/suricata_lab.sh" "lab/suricata_lab.sh"
hijau "[✓] SSH siap dan skrip VM tersalin. Uji: ssh -p $VM_SSH_PORT $VM_USER@127.0.0.1"
