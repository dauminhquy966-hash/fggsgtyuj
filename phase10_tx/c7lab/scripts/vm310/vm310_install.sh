#!/bin/bash
# vm310_install.sh — non-interactive CentOS 7.9 install into qcow2 via QEMU/KVM (-kernel/-initrd + HTTP ks)
# Runs on VPS 104.248.156.75. Expects /root/phase10_tx/vm310/{CentOS-7-x86_64-Minimal-2009.iso,vmlinuz,initrd.img,ks.cfg}
set -u
D=/root/phase10_tx/vm310
cd "$D" || exit 1
mkdir -p "$D/ks"
cp -f "$D/ks.cfg" "$D/ks/ks.cfg"
pkill -f "http.server 8000" 2>/dev/null || true
sleep 0.3
setsid nohup python3 -m http.server 8000 --bind 127.0.0.1 --directory "$D/ks" > "$D/http.log" 2>&1 < /dev/null &
sleep 0.8
curl -sS -o /dev/null -w "ks_http=%{http_code}\n" http://127.0.0.1:8000/ks.cfg
rm -f "$D/centos7_310.qcow2"
qemu-img create -f qcow2 "$D/centos7_310.qcow2" 10G || exit 1
pkill -f "qemu-system-x86_64.*centos7_310" 2>/dev/null || true
sleep 0.5
setsid nohup qemu-system-x86_64 -enable-kvm -cpu host -m 1024 -smp 2 \
  -drive file="$D/centos7_310.qcow2",if=virtio,format=qcow2 \
  -drive file="$D/CentOS-7-x86_64-Minimal-2009.iso",media=cdrom,readonly=on \
  -kernel "$D/vmlinuz" -initrd "$D/initrd.img" \
  -append "inst.ks=http://10.0.2.2:8000/ks.cfg inst.stage2=hd:LABEL=CentOS\x207\x20x86_64 inst.text console=ttyS0,115200" \
  -boot order=c \
  -nographic -netdev user,id=n0 -device virtio-net-pci,netdev=n0 \
  > "$D/install.log" 2>&1 < /dev/null &
echo "qemu_pid=$!"
sleep 6
tail -12 "$D/install.log"
