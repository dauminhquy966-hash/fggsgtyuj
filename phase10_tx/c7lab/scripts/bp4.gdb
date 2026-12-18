set pagination off
set confirm off
set breakpoint pending on
break ngx_http_rewrite_handler
commands
silent
if r->uri.len > 8 && *(char*)r->uri.data == '/' && *(char*)(r->uri.data+1) == 'a' && *(char*)(r->uri.data+2) == 'p' && *(char*)(r->uri.data+3) == 'i' && *(char*)(r->uri.data+4) == '/' && *(char*)(r->uri.data+5) == 'v' && *(char*)(r->uri.data+6) == '1'
  printf "RH req=%p pool=%p cur=%p last=%p end=%p uri_len=%lu\n", r, r->pool, r->pool->current, r->pool->current->d.last, r->pool->current->d.end, r->uri.len
end
continue
end
break /lab/nginx-1.20.1/src/http/modules/ngx_http_limit_conn_module.c:304
commands
silent
printf "LIMIT req=%p pool=%p cleanup=%p cdata=%p method=%lu urilen=%lu\n", r, r->pool, r->pool->cleanup, r->pool->cleanup->data, (unsigned long)r->method, (unsigned long)r->uri.len
continue
end
break /lab/nginx-1.20.1/src/http/ngx_http_script.c:1746
commands
silent
printf "SCRIPT S=%p len=%lu req=%p pool=%p cur=%p last=%p end=%p\n", e->buf.data, e->buf.len, e->request, e->request->pool, e->request->pool->current, e->request->pool->current->d.last, e->request->pool->current->d.end
continue
end
continue
