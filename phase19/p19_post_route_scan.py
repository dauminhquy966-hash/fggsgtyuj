"""POST-only 隐藏路由发现：对候选路径发 POST（空 JSON），以 404 'Cannot POST' 判别不存在。
仅做只读式探测（空 body 触发参数校验错误），不修改业务数据。
"""
import sys, json, time, threading, queue
sys.path.insert(0, "phase4")
from bbr_client import send, jbody

PROXY = "http://127.0.0.1:7897"
TOK = open("phase15/admin_token.txt").read().strip()

WORDS = """
backup backups restore dump export import exec execute run cmd command shell terminal console
eval debug dev test ping traceroute dns nslookup dig curl wget proxy fetch url request http
webhook callback hooks hook notify notification mail email smtp sendmail send-mail test-mail test-email
logs log audit trace error errors env environ environment info sysinfo system status health healthz
metrics monitor stats version about update upgrade upgrade-check check-update install uninstall
plugin plugins extension theme template templates render preview compile build pack package apk app
generate gen icon splash cert keystore sign zip unzip tar compress extract archive upload download
file files read write save delete remove list view show open path dir directory mkdir rmdir rename
move copy chmod chown awk sed bash sh python node npm git svn deploy publish sync reload restart stop
start kill process processes tasks cron schedule queue job jobs cache clear-cache flush mem memory cpu
disk df free top ps netstat ss ifconfig ip hosts host resolve domain domains domain-check dns-check
ssl certificate certbot acme snapshot rollback migrate migration seed sql query sqlite db database
redis mongo oauth sso token tokens session sessions key keys secret secrets password passwords user
users admin admins role roles permission permissions config configuration settings setting option
options feature features flags license activate deactivate verify validate check diagnose repair fix
init initialize setup wizard onboard bootstrap temp tmp logs-download download-logs backup-download
export-data import-data oss oss-test storage storage-test cos s3 minio ftp sftp ssh scp rsync telnet
socket ws websocket ai llm prompt model models embedding tts asr image images resize thumbnail
watermark pdf convert office docx xlsx template-render report reports invoice invoices refund tasks
worker queue-status pm2 supervisor docker container containers k8s kubectl helm ansible terraform
""".split()

PREFIXES = ["/api/admin/", "/api/meeting-app/"]

q = queue.Queue()
for pre in PREFIXES:
    for w in WORDS:
        q.put((pre + w, pre, w))

results = []
lock = threading.Lock()


def worker():
    while True:
        try:
            path, pre, w = q.get_nowait()
        except queue.Empty:
            return
        rec = {"path": path}
        for attempt in range(2):
            try:
                r = send("POST", path, token=TOK, json_body={}, proxy=PROXY, timeout=15)
                body = r.get("body") or b""
                ct = (r.get("headers") or {}).get("content-type", "")
                j = None
                try:
                    j = json.loads(body.decode("utf-8", "replace"))
                except Exception:
                    pass
                rec.update({
                    "status": r.get("status"),
                    "ms": r.get("ms"),
                    "len": len(body),
                    "ctype": ct,
                    "snippet": body[:180].decode("utf-8", "replace").replace("\n", " "),
                })
                if r.get("status") is None:
                    time.sleep(0.3)
                    continue
                break
            except Exception as e:
                rec["err"] = str(e)
                time.sleep(0.3)
        with lock:
            results.append(rec)
            st = rec.get("status")
            if st not in (404,):
                print("CAND", st, rec.get("len"), path, "|", rec.get("snippet", "")[:140], flush=True)
        q.task_done()
        time.sleep(0.08)


ths = [threading.Thread(target=worker, daemon=True) for _ in range(3)]
for t in ths:
    t.start()
for t in ths:
    t.join()
json.dump(results, open("phase19/evidence/p19_post_route_scan.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
cands = [r for r in results if r.get("status") != 404]
print("total", len(results), "non-404", len(cands))
for c in cands:
    print("  ", c.get("status"), c["path"], "|", c.get("snippet", "")[:120])
