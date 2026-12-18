#!/bin/bash
cd /root/phase10_tx/c7lab/nginx-1.20.1
sed -n 805,845p src/http/ngx_http_core_module.c
