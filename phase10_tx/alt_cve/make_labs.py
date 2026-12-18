#!/usr/bin/env python3
"""Phase 10 alt-CVE local lab generator (nginx 1.20.1 vulnerable-config reproductions).

Generates four minimal nginx.conf files for local-only reproduction (127.0.0.1 / --network host,
ports 19511-19514) of nginx 1.20.1 worker-crash bugs that have public PoCs:

  lab42945  CVE-2026-42945  rewrite with '?' + set $var $1   (NGINX Rift; DepthFirstDisclosures/Nginx-Rift)
  lab9256   CVE-2026-9256   rewrite overlapping captures $1$2 + redirect
  lab15176  CVE-2026-15176  alias + rewrite + $request_filename (KB-scale prefix)
  lab42533  CVE-2026-42533  regex map capture clobber ($1 used before map output var)

Run on the VPS (never against the live target):
  python3 make_labs.py /root/phase10_tx/alt_cve
  for t in 42945 9256 15176 42533; do
    docker run -d --name alt$t --network host \
      -v /root/phase10_tx/alt_cve/lab$t/nginx.conf:/etc/nginx/nginx.conf:ro nginx:1.20.1
  done
  # 1.31.9 fixed controls: same configs with nginx:1.31.9 (no crash; see CANDIDATES.md)
"""
import os
import sys

BASE = sys.argv[1] if len(sys.argv) > 1 else "/root/phase10_tx/alt_cve"
HEAD = """worker_processes 1;
error_log /var/log/nginx/error.log notice;
pid /tmp/nginx.pid;
events { worker_connections 1024; }
"""

CONF_42945 = HEAD + """http {
  access_log off;
  server {
    listen 19511;
    server_name _;
    location ~ ^/api/(.*)$ {
      rewrite ^/api/(.*)$ /internal?migrated=true;
      set $original_endpoint $1;
      return 200 "len=$original_endpoint\\n";
    }
    location / { return 200 "ok\\n"; }
  }
}
"""

CONF_9256 = HEAD + """http {
  access_log off;
  server {
    listen 19512;
    server_name _;
    location ~ ^/v/((.*))$ {
      rewrite ^/v/((.*))$ /o/$1$2 redirect;
    }
    location / { return 200 "ok\\n"; }
  }
}
"""

# CVE-2026-15176: location prefix "/" + "s"*3999 (4000), alias "/" + "a"*3997 + "/" (3999);
# rewritten URI "/x" (2) => path->len = 3999 + 2 - 4000 + 1 = 2 bytes, 3999-byte alias copy overflows.
CONF_15176 = HEAD + """http {
  access_log off;
  add_header X-Worker-PID $pid always;
  server {
    listen 19513;
    server_name _;
    location = /healthz { return 200 "ok\\n"; }
    location /%s {
      alias /%s/;
      rewrite "^/s{3999}/hit$" /x;
      return 200 $request_filename;
    }
    location / { return 200 "ok\\n"; }
  }
}
""" % ("s" * 3999, "a" * 3997)

CONF_42533 = HEAD + """http {
  access_log off;
  add_header X-Worker-PID $pid always;
  large_client_header_buffers 4 32k;
  client_header_buffer_size 16k;
  map $http_x_gadget $gadget {
    ~^(.+)$ $1;
    default "";
  }
  server {
    listen 19514;
    server_name _;
    location = /health { return 200 "ok\\n"; }
    location ~ ^/trigger/(.*)$ {
      return 200 "$1$gadget";
    }
    location / { return 200 "ok\\n"; }
  }
}
"""


def main() -> None:
    for name, conf in (
        ("lab42945", CONF_42945),
        ("lab9256", CONF_9256),
        ("lab15176", CONF_15176),
        ("lab42533", CONF_42533),
    ):
        d = os.path.join(BASE, name)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "nginx.conf"), "w", encoding="utf-8") as f:
            f.write(conf)
        print("written", os.path.join(d, "nginx.conf"))


if __name__ == "__main__":
    main()
