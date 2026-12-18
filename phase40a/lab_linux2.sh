#!/bin/bash
# phase40a cloud-init (user_data) for throwaway DO droplet wb-r148.
# Loopback-only Node2Shell lab v2: official Node 20.19.5 / 20.20.2 / 22.23.4 linux-x64 + node-fetch 2.6.7.
# ZERO requests to the bbr target. Results served read-only on :8080 for collection, then droplet is deleted.
set -ux
LAB=/opt/lab
mkdir -p $LAB/out $LAB/lab/pkg
exec > $LAB/out/cloud-init.log 2>&1
export DEBIAN_FRONTEND=noninteractive
export PATH=$LAB/node-v20.19.5-linux-x64/bin:$PATH

command -v curl >/dev/null 2>&1 || { apt-get update -y; apt-get install -y --no-install-recommends curl ca-certificates xz-utils; }
command -v xz >/dev/null 2>&1 || { apt-get update -y; apt-get install -y --no-install-recommends xz-utils; }

cd $LAB
for v in 20.19.5 20.20.2 22.23.4; do
  curl -fsSL --retry 3 -o node-v${v}-linux-x64.tar.xz https://nodejs.org/dist/v${v}/node-v${v}-linux-x64.tar.xz
  curl -fsSL --retry 3 -o SHASUMS256-${v}.txt https://nodejs.org/dist/v${v}/SHASUMS256.txt
  grep " node-v${v}-linux-x64.tar.xz\$" SHASUMS256-${v}.txt | sha256sum -c -
  tar -xJf node-v${v}-linux-x64.tar.xz
done

cd $LAB/lab/pkg
echo '{"name":"lab","version":"1.0.0","private":true}' > package.json
npm install node-fetch@2.6.7 --no-audit --no-fund --loglevel=error

echo '__ATTACKER_B64__' | base64 -d > $LAB/lab/nf_attacker2.js
echo '__VICTIM_B64__' | base64 -d > $LAB/lab/nf_victim.js
echo '__RUNNER_B64__' | base64 -d > $LAB/lab/run_lab2_linux.py
chmod +x $LAB/lab/run_lab2_linux.py

cd $LAB/lab
python3 run_lab2_linux.py > $LAB/out/run_stdout.txt 2>&1
echo "RUNNER_EXIT=$?" >> $LAB/out/run_stdout.txt

echo done > $LAB/out/DONE
cd $LAB/out
nohup python3 -m http.server 8080 --bind 0.0.0.0 >/dev/null 2>&1 &
