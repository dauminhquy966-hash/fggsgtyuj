#!/bin/bash
# Dynamic demo: AT_SECURE setuid binaries with zh_TW locale + OUTPUT_CHARSET=ISO-2022-KR
# (run inside c7nginx after: localedef -i zh_TW -f UTF-8 zh_TW.UTF-8; zh_TW *.mo installed)
E="LANG=zh_TW.UTF-8 LC_ALL=zh_TW.UTF-8 LANGUAGE=zh_TW"
run() {
  local desc="$1"; local envx="$2"; local cmd="$3"
  echo "### $desc"
  su -s /bin/bash nobody -c "env $envx $cmd" 2>&1 | xxd | head -10
  echo "---"
}
run "umount no-charset" "$E" "/usr/bin/umount /tmp/nope_zz"
run "umount KR" "$E OUTPUT_CHARSET=ISO-2022-KR" "/usr/bin/umount /tmp/nope_zz"
run "umount CN-EXT" "$E OUTPUT_CHARSET=ISO-2022-CN-EXT" "/usr/bin/umount /tmp/nope_zz"
run "mount no-charset" "$E" "/usr/bin/mount -t tmpfs tmpfs /tmp/mntx"
run "mount KR" "$E OUTPUT_CHARSET=ISO-2022-KR" "/usr/bin/mount -t tmpfs tmpfs /tmp/mntx"
run "chsh no-charset" "$E" "/usr/bin/chsh -s /nonexistent_zz"
run "chsh KR" "$E OUTPUT_CHARSET=ISO-2022-KR" "/usr/bin/chsh -s /nonexistent_zz"
run "su KR" "$E OUTPUT_CHARSET=ISO-2022-KR" "/usr/bin/su -s /bin/sh nobody -c id"
