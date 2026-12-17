#!/bin/bash
# 2026-12-17 recon from egress VPS 104.248.156.75 (Singapore)
set -u
OUT=/root/recon_20261217
mkdir -p $OUT/dns $OUT/scan $OUT/logs
cd $OUT

echo "[$(date +%T)] START" > logs/progress.log

# ---------- 0. DNS ----------
for d in yumem.myddns.me myddns.me yjkftzczczc.yjkft.bbroot.com bbroot.com txzxkf.com www.txzxkf.com; do
  { echo "########## $d"; dig +time=4 +tries=2 $d A; dig +time=4 +tries=2 $d AAAA; dig +time=4 +tries=2 $d CNAME; dig +time=4 +tries=2 $d NS; } >> dns/dig_all.txt 2>&1
done

# passive subdomain enumeration
/root/tools/subfinder -d txzxkf.com -all -silent > dns/subs_txzxkf.txt 2> logs/subfinder_tx.err
# crt.sh fallback
curl -s --max-time 40 'https://crt.sh/?q=%25.txzxkf.com&output=json' > dns/crt_txzxkf.json 2>/dev/null

# ---------- 1. control set (direct TCP connect) ----------
python3 - <<'PY' > dns/control_set.txt 2>&1
import socket
for host in ("38.55.99.8", "206.187.201.175"):
    for p in (22, 80, 443, 8443, 8080, 8888):
        s = socket.socket(); s.settimeout(3)
        try:
            r = s.connect_ex((host, p))
        except Exception as e:
            r = repr(e)
        print(host, p, r); s.close()
PY

# ---------- 2. two-tool full-port scan per host ----------
scan_host() {
  ip=$1; tag=$2
  echo "[$(date +%T)] naabu start $ip" >> logs/progress.log
  /root/tools/pscan/naabu -host $ip -p 1-65535 -s s -Pn -rate 500 -c 10 -retries 5 -timeout 2s -verify -silent > scan/naabu_${tag}.txt 2> logs/naabu_${tag}.err
  echo "[$(date +%T)] naabu done $ip => $(tr '\n' ' ' < scan/naabu_${tag}.txt)" >> logs/progress.log
  echo "[$(date +%T)] nmap start $ip" >> logs/progress.log
  nmap -Pn -n -p- --max-rate 1000 --max-retries 3 -T4 -oA scan/nmap_${tag} $ip > logs/nmap_${tag}.out 2>&1
  grep -E "^[0-9]+/tcp" scan/nmap_${tag}.nmap | grep -i "open" > scan/nmap_${tag}_open.txt
  echo "[$(date +%T)] nmap done $ip => $(cut -d/ -f1 scan/nmap_${tag}_open.txt | tr '\n' ' ')" >> logs/progress.log
}

scan_host 38.55.99.8 txzxkf &
scan_host 206.187.201.175 bbr &
wait
echo "[$(date +%T)] ALL SCANS DONE" >> logs/progress.log
cat logs/progress.log
