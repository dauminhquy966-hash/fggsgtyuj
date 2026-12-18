set pagination off
set confirm off
set breakpoint pending on
set $ap = 0
break ngx_http_rewrite_handler
commands
silent
if r->uri.len > 8 && *(char*)r->uri.data == '/' && *(char*)(r->uri.data+1) == 'a' && *(char*)(r->uri.data+2) == 'p' && *(char*)(r->uri.data+3) == 'i' && *(char*)(r->uri.data+4) == '/' && *(char*)(r->uri.data+5) == 'v' && *(char*)(r->uri.data+6) == '1'
  set $ap = r->pool
  printf "RH pool=%p uri_len=%lu\n", r->pool, r->uri.len
  enable 4 5 6
end
continue
end
break /lab/nginx-1.20.1/src/http/ngx_http_script.c:1746
commands
silent
printf "SCRIPT S=%p len=%lu pool=%p\n", e->buf.data, e->buf.len, e->request->pool
disable 4 5 6
continue
end
break ngx_palloc
commands
silent
if pool == $ap
  printf "PALLOC pool=%p size=%lu\n", pool, size
end
continue
end
break ngx_pnalloc
commands
silent
if pool == $ap
  printf "PNALLOC pool=%p size=%lu\n", pool, size
end
continue
end
break ngx_pcalloc
commands
silent
if pool == $ap
  printf "PCALLOC pool=%p size=%lu\n", pool, size
end
continue
end
disable 4 5 6
continue
