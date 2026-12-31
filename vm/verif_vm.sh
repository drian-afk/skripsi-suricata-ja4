#!/usr/bin/env bash
# =====================================================================
# verif_vm.sh - pembantu [VM] untuk pengujian verifikasi revisi skripsi.
# Dipanggil otomatis oleh laptop/50_verifikasi_revisi.sh lewat SSH.
#
#   bash verif_vm.sh versi                    -> versi perangkat lunak di VM
#   bash verif_vm.sh afp_info <folder> [thread] -> pengaturan ring AF_PACKET yang dipakai Suricata (bawaan 4 thread)
#   bash verif_vm.sh ukur_mulai <folder>      -> mulai mpstat VM, rekam Client Hello, catat interrupt
#   bash verif_vm.sh ukur_berhenti <folder>   -> hentikan rekaman dan catat interrupt akhir
#
# Pengaturan af-packet di afp_info SAMA dengan suricata_lab.sh (opsi_live).
# Skrip ini tidak mengubah suricata.yaml.
# =====================================================================
set -euo pipefail
YAML=/etc/suricata/suricata.yaml
RULES=/etc/suricata/rules/ja4.rules
IFACE="$(cat "$HOME/lab/antarmuka.txt" 2>/dev/null || echo enp0s8)"
# hanya paket TCP yang berisi awal rekaman TLS Handshake (0x16) bertipe Client Hello (0x01)
BPF='tcp and (tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16) and (tcp[((tcp[12:1] & 0xf0) >> 2) + 5:1] = 0x01)'

perintah="${1:-}"
case "$perintah" in
  versi)
    set +e +o pipefail
    command -v tcpdump >/dev/null 2>&1 || sudo apt-get install -y tcpdump > /dev/null 2>&1 || true
    echo "== OS";        lsb_release -ds 2>/dev/null || grep PRETTY /etc/os-release
    echo "== kernel";    uname -r
    echo "== suricata";  suricata -V
    echo "== openssh";   ssh -V 2>&1
    echo "== ethtool";   ethtool --version
    echo "== sysstat";   sar -V 2>&1 | grep -m1 -i "version"
    echo "== tcpdump";   tcpdump --version 2>&1 | grep -m1 -i "version"
    echo "== nproc";     nproc
    echo "== driver $IFACE"; ethtool -i "$IFACE" 2>&1 || true
    echo "== ring NIC $IFACE"; ethtool -g "$IFACE" 2>&1 || true
    ;;

  afp_info)
    set +o pipefail
    DIR="${2:?folder}"; THR="${3:-4}"; rm -rf "$DIR"; mkdir -p "$DIR"
    # Suricata dijalankan 15 detik di latar depan dengan -vvv agar parameter ring AF_PACKET tercetak.
    sudo timeout -s INT 15 suricata -c "$YAML" --af-packet="$IFACE" -S "$RULES" -k none -l "$DIR" -vvv \
      --set app-layer.protocols.tls.ja4-fingerprints=yes \
      --set stream.checksum-validation=no \
      --set stream.reassembly.memcap=3gb \
      --set runmode=workers \
      --set af-packet.0.interface="$IFACE" \
      --set af-packet.0.threads="$THR" \
      --set af-packet.0.cluster-id=99 \
      --set af-packet.0.cluster-type=cluster_flow \
      --set af-packet.0.defrag=yes \
      --set af-packet.0.checksum-checks=no > "$DIR/konsol.txt" 2>&1 || true
    sudo chown -R "$(id -un):$(id -gn)" "$DIR"
    echo "== baris terkait ring/tpacket/mmap dari log Suricata"
    grep -ihE "ring|tpacket|block|frame|mmap|buffer" "$DIR/konsol.txt" | sed 's/^.*\] //' | sort -u | head -40 || true
    echo "== nilai af-packet di suricata.yaml (yang tidak diberi tanda # saja)"
    sudo suricata --dump-config -c "$YAML" 2>/dev/null | grep -E "^af-packet\.0\." || true
    ;;

  ukur_mulai)
    DIR="${2:?folder}"; rm -rf "$DIR"; mkdir -p "$DIR"
    cat /proc/interrupts > "$DIR/interrupts_awal.txt"
    cat /proc/softirqs   > "$DIR/softirqs_awal.txt"
    LC_ALL=C nohup mpstat -P ALL 1 150 < /dev/null > "$DIR/mpstat_vm.txt" 2>&1 &
    echo $! > "$DIR/mpstat.pid"
    sudo bash -c "nohup tcpdump -i '$IFACE' -n -s 0 -B 16384 -w '$DIR/client_hello.pcap' '$BPF' \
                  < /dev/null > '$DIR/tcpdump.txt' 2>&1 & echo \$! > '$DIR/tcpdump.pid'"
    sleep 2
    echo "UKUR_MULAI"
    ;;

  ukur_berhenti)
    DIR="${2:?folder}"
    [[ -f "$DIR/tcpdump.pid" ]] && sudo kill -INT "$(sudo cat "$DIR/tcpdump.pid")" 2>/dev/null || true
    [[ -f "$DIR/mpstat.pid" ]] && kill -INT "$(cat "$DIR/mpstat.pid")" 2>/dev/null || true
    sleep 2
    cat /proc/interrupts > "$DIR/interrupts_akhir.txt"
    cat /proc/softirqs   > "$DIR/softirqs_akhir.txt"
    sudo chown -R "$(id -un):$(id -gn)" "$DIR"
    echo "== tcpdump"; cat "$DIR/tcpdump.txt" || true
    echo "UKUR_BERHENTI"
    ;;

  *)
    sed -n '2,12p' "$0"; exit 1 ;;
esac
