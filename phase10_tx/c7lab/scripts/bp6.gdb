set pagination off
set confirm off
set breakpoint pending on
break ngx_http_rewrite_handler
commands
silent
if r->uri.len > 8 && *(char*)r->uri.data == '/' && *(char*)(r->uri.data+1) == 'a' && *(char*)(r->uri.data+2) == 'p' && *(char*)(r->uri.data+3) == 'i' && *(char*)(r->uri.data+4) == '/' && *(char*)(r->uri.data+5) == 'v' && *(char*)(r->uri.data+6) == '1'
  printf "RH req=%p pool=%p uri_len=%lu\n", r, r->pool, r->uri.len
end
continue
end
break /lab/nginx-1.20.1/src/http/ngx_http_script.c:1746
commands
silent
printf "SCRIPT S=%p len=%lu req=%p pool=%p\n", e->buf.data, e->buf.len, e->request, e->request->pool
continue
end
continue
echo \n=== STOP ===\n
bt
printf "rip=%p\n", $rip
p/x ev
p/x c
p/x r
p/x c->data
p/x c->log
p/x c->fd
p/x c->read
p/x r->connection
p/x r->pool
x/16gx c
