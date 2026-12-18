#!/bin/bash
# vm310_boot.sh — after kickstart install: extract installed kernel/initrd from qcow2 via qemu-nbd,
# inject a VPS-side lab key into /root/.ssh/authorized_keys, then boot the installed system on ttyS0
# with SSH forwarded to 127.0.0.1:2222 on the VPS.
set -u
D=/root/phase10_tx/vm310
cd "$D" || exit 1
pkill -f "qemu-system-x86_64.*centos7_310" 2>/dev/null || true
sleep 1
[ -f "$D/vm_key" ] || ssh-keygen -t ed25519 -N "" -f "$D/vm_key" -C vm310-lab >/dev/null
modprobe nbd max_part=8 2>/dev/null || true
qemu-nbd --disconnect /dev/nbd0 2>/dev/null || true
sleep 0.5
qemu-nbd --connect=/dev/nbd0 --format=qcow2 "$D/centos7_310.qcow2" || exit 1
sleep 1
kpartx -av /dev/nbd0 || true
sleep 1
lsblk /dev/nbd0 2>&1 | head -12
mkdir -p "$D/mnt" "$D/boot"
mount /dev/mapper/nbd0p2 "$D/mnt" 2>/dev/null || mount /dev/nbd0p2 "$D/mnt" || exit 1
echo "## installed release:"; cat "$D/mnt/etc/centos-release"
# /boot is a separate xfs partition (vda1) per ks.cfg
mount /dev/mapper/nbd0p1 "$D/mnt/boot" 2>/dev/null || mount /dev/nbd0p1 "$D/mnt/boot" || exit 1
ls -la "$D/mnt/boot"/vmlinuz-* "$D/mnt/boot"/initramfs-* 2>&1
cp -f "$D/mnt"/boot/vmlinuz-3.10.0-1160*.x86_64 "$D/boot/vmlinuz" || exit 1
cp -f "$D/mnt"/boot/initramfs-3.10.0-1160*.x86_64.img "$D/boot/initramfs.img" || exit 1
mkdir -p "$D/mnt/root/.ssh"
chmod 700 "$D/mnt/root/.ssh"
cat "$D/vm_key.pub" >> "$D/mnt/root/.ssh/authorized_keys"
sort -u -o "$D/mnt/root/.ssh/authorized_keys" "$D/mnt/root/.ssh/authorized_keys"
chmod 600 "$D/mnt/root/.ssh/authorized_keys"
ls -la "$D/mnt/root/.ssh/authorized_keys"
cat "$D/mnt/root/ks-post.log" 2>/dev/null | tail -5
umount "$D/mnt/boot" 2>/dev/null || true
umount "$D/mnt" 2>/dev/null || true
kpartx -d /dev/nbd0 2>/dev/null || true
sleep 0.5
qemu-nbd --disconnect /dev/nbd0 2>/dev/null || true
ls -la "$D/boot"
setsid nohup qemu-system-x86_64 -enable-kvm -cpu host -m 1024 -smp 2 \
  -drive file="$D/centos7_310.qcow2",if=virtio,format=qcow2 \
  -kernel "$D/boot/vmlinuz" -initrd "$D/boot/initramfs.img" \
  -append "root=/dev/vda2 ro console=ttyS0,115200 selinux=1 enforcing=1" \
  -nographic -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=n0 \
  > "$D/boot.log" 2>&1 < /dev/null &
echo "qemu_boot_pid=$!"
sleep 5
tail -6 "$D/boot.log"
