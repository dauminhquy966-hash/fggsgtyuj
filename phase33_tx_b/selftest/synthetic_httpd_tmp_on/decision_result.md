# Snapshot decision result (SYNTHETIC_NOT_TARGET)

- source: `synthetic_httpd_tmp_on.txt` (sha256 `7aef2d1f4430120e...`)
- snapshot: `2026-12-18T16:08:09Z` host=`SYNTHETIC_HTTPD_ON`
- missing sections: none

| Question | Value |
|---|---|
| A_worker_domain | httpd_t |
| B_selinux_state | Enforcing |
| C_packagekit_present_and_in_range | YES |
| D_applicable_candidate | CONFINED_ROOT_ONLY (PwnKit under httpd_t yields uid 0 in httpd_t; /etc/shadow denied; not full root) |
| E_stage1_required_context | Code execution INSIDE the nginx worker process/domain (same UID/GID, same SELinux domain, same capabilities/NoNewPrivs/Seccomp). App-layer data access, admin gate token, or a Go/PocketBase request handler does NOT satisfy this. |

- D reason: Enforcing + httpd_t: lab-proven blocked (PwnKit AVC with tmp_exec=off; PackageKit D-Bus denied; sudo no transition). Do not re-run these paths.

## Candidates

- **pwnkit**: CONFINED_ROOT_ONLY — worker httpd_t; httpd_tmp_exec=on; polkit=0.112-26.el7 vulnerable=True
- **packagekit**: BLOCKED_SELINUX_DBUS — httpd_t -> packagekitd D-Bus denied in lab; installed=True in_range=True
- **sudo**: NOT_APPLICABLE_HTTPD_T — no type_transition under httpd_t; cve_2021_3156_fixed=True

## Key known values

```json
{
  "os": {
    "os_release": "CentOS Linux release 7.9.2009 (Core)",
    "uname": "Linux lab310 3.10.0-1160.el7.x86_64 #1 SMP Mon Oct 19 16:18:59 UTC 2020 x86_64 x86_64 x86_64 GNU/Linux",
    "kernel_release": "3.10.0-1160.el7.x86_64",
    "arch": "x86_64"
  },
  "selinux": {
    "getenforce": "Enforcing",
    "sysfs_enforce": "Enforcing",
    "sestatus_current_mode": "Enforcing"
  },
  "master_context": "system_u:system_r:httpd_t:s0",
  "worker_contexts": [
    "system_u:system_r:httpd_t:s0",
    "system_u:system_r:httpd_t:s0"
  ],
  "launch": {
    "fragment_path": "/usr/lib/systemd/system/nginx.service",
    "unit_file_state": "enabled",
    "active_state": "active",
    "type": "forking",
    "main_pid": "884",
    "exec_start": "/usr/sbin/nginx",
    "pm2_present": false,
    "panel_paths": [],
    "rc_local_nginx_launch": false
  },
  "versions": {
    "polkit": "0.112-26.el7.x86_64",
    "sudo": "1.8.23-10.el7_9.3.x86_64",
    "packagekit": "1.1.10-2.el7.centos.x86_64",
    "kernel": "3.10.0-1160.el7.x86_64",
    "glibc": "2.17-326.el7_9.3.x86_64",
    "nginx": "1.20.1-1.el7.ngx.x86_64",
    "openssl": "1.0.2k-19.el7.x86_64",
    "pkexec_setuid": true
  },
  "httpd_tmp_exec": {
    "getsebool": "on"
  },
  "worker_runtime": {
    "worker_uid_gid": "997\t997\t997\t997 / 995\t995\t995\t995",
    "worker_cap_eff": "0000000000000000",
    "worker_no_new_privs": "0",
    "worker_seccomp": "0",
    "in_container": false,
    "systemd_detect_virt": "kvm"
  },
  "packagekit": {
    "installed": true,
    "rpm": "PackageKit-1.1.10-2.el7.centos.x86_64",
    "package_version": "1.1.10-2.el7.centos",
    "service_enabled": "static",
    "service_active": "unknown",
    "daemon_path": "/usr/libexec/packagekitd",
    "dbus_policy_present": true,
    "packagekitd_process": true
  },
  "extras": {
    "uname_r": "3.10.0-1160.el7.x86_64",
    "modules": {
      "algif_aead": "absent",
      "algif_skcipher": "absent",
      "espintcp": "absent",
      "tls": "absent",
      "sctp": "absent",
      "esp4": "absent",
      "esp6": "absent"
    },
    "kptr_restrict": "1",
    "randomize_va_space": "2",
    "config": [
      "CONFIG_CRYPTO_USER_API=y",
      "CONFIG_CRYPTO_USER_API_SKCIPHER=y"
    ]
  }
}
```
