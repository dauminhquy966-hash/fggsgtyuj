# Snapshot decision result (LAB_VM310_NOT_TARGET)

- source: `lab310_host_snapshot_v3_20261219.txt` (sha256 `2e770ece88cc2f34...`)
- snapshot: `2026-12-18T17:10:29Z` host=`lab310`
- missing sections: none

| Question | Value |
|---|---|
| A_worker_domain | httpd_t |
| B_selinux_state | Enforcing |
| C_packagekit_present_and_in_range | YES |
| D_applicable_candidate | NONE_IN_WORKER_DOMAIN |
| E_stage1_required_context | Code execution INSIDE the nginx worker process/domain (same UID/GID, same SELinux domain, same capabilities/NoNewPrivs/Seccomp). App-layer data access, admin gate token, or a Go/PocketBase request handler does NOT satisfy this. |

- D reason: Enforcing + httpd_t: lab-proven blocked (PwnKit AVC with tmp_exec=off; PackageKit D-Bus denied; sudo no transition). Do not re-run these paths.

## Extended checks (collector v3, sections 10-15)

```json
{
  "sctp": {
    "loaded": false,
    "listeners_present": false,
    "associations_present": false,
    "addip_enable": "NOT_LOADED",
    "auth_enable": "NOT_LOADED",
    "sysctls_present": false
  },
  "firewall_proto132": {
    "explicit_sctp_rule_present": false,
    "firewalld_active": "active",
    "iptables_policies": [
      "-P INPUT ACCEPT",
      "-P FORWARD ACCEPT",
      "-P OUTPUT ACCEPT"
    ],
    "rules": []
  },
  "worker_net_caps": {
    "any_worker_cap_net_raw_eff": false,
    "any_worker_cap_net_raw_bnd": true,
    "worker_caps": [
      {
        "pid": 881,
        "cap_eff": "0000000000000000",
        "cap_bnd": "0000001fffffffff",
        "cap_net_raw_eff": false,
        "cap_net_raw_bnd": true
      },
      {
        "pid": 882,
        "cap_eff": "0000000000000000",
        "cap_bnd": "0000001fffffffff",
        "cap_net_raw_eff": false,
        "cap_net_raw_bnd": true
      }
    ],
    "selinux_packet_socket": {
      "status": "RULE_NO_CREATE",
      "allow_lines": [
        "   allow daemon init_t : packet_socket { ioctl read write getattr getopt setopt } ;"
      ],
      "has_create_perm": false
    },
    "proc_net_packet_entries": 1
  },
  "userns": {
    "max_user_namespaces": "0",
    "unprivileged_userns_clone": "UNKNOWN",
    "dmesg_restrict": "1"
  },
  "running_nginx_binary": {
    "exe_real": "/usr/sbin/nginx",
    "exe_deleted": false,
    "rpm_qf": "nginx-1.20.1-1.el7.ngx.x86_64",
    "rpm_nginx": "nginx-1.20.1-1.el7.ngx.x86_64",
    "running_binary_matches_package": true,
    "changelog_cve123633": 0,
    "changelog_cve42945": 0,
    "changelog_cve9256": 0
  },
  "nginx_config": {
    "nginx_T_lines": 181,
    "api_location_or_proxy_lines": [
      "160:    #    proxy_pass   http://127.0.0.1;"
    ]
  }
}
```

## Stage I priority notes

- **P1_sctp_exposure**: host snapshot: sctp loaded=False listeners=False addip_enable=NOT_LOADED; external SCTP exposure is checked separately from VPS
- **P2_nginx_backport_and_api_proxy**: running binary matches package=True; rpm=nginx-1.20.1-1.el7.ngx.x86_64; CVE-2026-123633 changelog hits=0; nginx -T lines=181
- **P3_worker_sctp_packet_socket**: cap_net_raw_eff=False; selinux packet_socket=RULE_NO_CREATE; selinux sctp_socket=RULE_NO_CREATE; max_user_namespaces=0
- **P4_pwnkit**: see candidates.pwnkit (requires Enforcing + unconfined_t + unpatched polkit + setuid pkexec)

## Candidates

- **pwnkit**: BLOCKED_AVC — worker httpd_t; httpd_tmp_exec=off; polkit=0.112-26.el7 vulnerable=True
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
    "main_pid": "876",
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
