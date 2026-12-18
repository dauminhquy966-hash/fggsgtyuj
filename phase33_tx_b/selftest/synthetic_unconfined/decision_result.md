# Snapshot decision result (SYNTHETIC_NOT_TARGET)

- source: `synthetic_unconfined.txt` (sha256 `cf6f27ffd39df9a1...`)
- snapshot: `2026-12-18T16:08:09Z` host=`SYNTHETIC_UNCONFINED`
- missing sections: none

| Question | Value |
|---|---|
| A_worker_domain | unconfined_t |
| B_selinux_state | Enforcing |
| C_packagekit_present_and_in_range | YES |
| D_applicable_candidate | CANDIDATES:pwnkit,packagekit |
| E_stage1_required_context | Code execution INSIDE the nginx worker process/domain (same UID/GID, same SELinux domain, same capabilities/NoNewPrivs/Seccomp). App-layer data access, admin gate token, or a Go/PocketBase request handler does NOT satisfy this. |

- D reason: Enforcing + unconfined_t: stage-II amplifier present; still needs Stage I worker-domain code execution (root chain stays 0 remotely).

## Candidates

- **pwnkit**: APPLICABLE — unconfined_t + polkit 0.112-26.el7 unpatched + setuid pkexec -> lab full root
- **packagekit**: APPLICABLE — unconfined_t + PackageKit 1.1.10-2.el7.centos in 1.0.2-1.3.4 + D-Bus policy present=True -> lab euid 0 (2/2)
- **sudo**: NOT_APPLICABLE_FIXED — sudo 1.8.23-10.el7_9.3 fixed=True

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
  "master_context": "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023",
  "worker_contexts": [
    "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023",
    "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023"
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
    "getsebool": "off"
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
