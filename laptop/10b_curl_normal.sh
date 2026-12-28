#!/usr/bin/env bash
# 10b_curl_normal.sh - [LAPTOP] membangkitkan trafik HTTPS normal dari curl selama merekam.
# Opsi -4 memaksa IPv4 karena label flow ditentukan dari alamat IPv4. Berhenti dengan Ctrl+C.
DAFTAR=(https://www.wikipedia.org https://www.kompas.com https://www.detik.com https://github.com
        https://www.umkt.ac.id https://www.kernel.org https://archlinux.org https://www.python.org
        https://www.bbc.com https://www.cloudflare.com https://www.debian.org https://ubuntu.com)
while true; do
  for u in "${DAFTAR[@]}"; do
    curl -4 -s -o /dev/null -m 15 "$u" && echo "curl $u"
    sleep 2
  done
done
