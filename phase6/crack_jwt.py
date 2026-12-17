# -*- coding: utf-8 -*-
"""Offline HS256 JWT secret cracker (hashcat -m 16500 equivalent), stdlib only."""
import base64, hashlib, hmac, json, os, sys, time, multiprocessing as mp

JWT_FILE = "jwt_sample.txt"
WORDLIST = "wordlists/rockyou.txt"
OUT = "jwt_crack_result.json"

def b64url_dec(x):
    return base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))

def load():
    tok = open(JWT_FILE, encoding="utf-8").read().strip()
    h, p, s = tok.split(".")
    signing_input = (h + "." + p).encode("ascii")
    target = b64url_dec(s)
    return tok, signing_input, target

SIGNING_INPUT = None
TARGET = None

def init(si, tg):
    global SIGNING_INPUT, TARGET
    SIGNING_INPUT = si
    TARGET = tg

def worker(args):
    start, end, idx = args
    f = open(WORDLIST, "rb")
    if start:
        f.seek(start - 1)
        f.readline()  # skip partial line
    pos = f.tell()
    count = 0
    found = None
    digest = hmac.digest
    si = SIGNING_INPUT
    tg = TARGET
    while pos < end:
        line = f.readline()
        if not line:
            break
        pos = f.tell()
        pw = line.rstrip(b"\r\n")
        if not pw:
            continue
        count += 1
        if digest(pw, si, "sha256") == tg:
            found = pw
            break
    f.close()
    return idx, count, found

def main():
    tok, si, tg = load()
    size = os.path.getsize(WORDLIST)
    nproc = min(20, os.cpu_count() or 4)
    # compute chunk boundaries on newline boundaries
    bounds = []
    for i in range(nproc + 1):
        off = size * i // nproc
        if i == 0:
            bounds.append(0)
        elif i == nproc:
            bounds.append(size)
        else:
            with open(WORDLIST, "rb") as f:
                f.seek(off)
                f.readline()
                bounds.append(f.tell())
    jobs = [(bounds[i], bounds[i + 1], i) for i in range(nproc)]
    t0 = time.time()
    total = 0
    with mp.Pool(nproc, initializer=init, initargs=(si, tg)) as pool:
        for idx, count, found in pool.imap_unordered(worker, jobs):
            total += count
            print("chunk %d done: %d candidates (%.1fs)" % (idx, count, time.time() - t0), flush=True)
            if found is not None:
                elapsed = time.time() - t0
                try:
                    secret_txt = found.decode("utf-8")
                except UnicodeDecodeError:
                    secret_txt = found.decode("latin-1")
                res = {
                    "found": True,
                    "secret": secret_txt,
                    "secret_hex": found.hex(),
                    "candidates_checked_until_hit": total,
                    "elapsed_sec": round(elapsed, 2),
                    "rate_per_sec": int(total / elapsed) if elapsed else None,
                    "wordlist": WORDLIST,
                    "wordlist_bytes": size,
                    "token_sha256_16": hashlib.sha256(tok.encode()).hexdigest()[:16],
                }
                json.dump(res, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
                print("FOUND SECRET:", repr(secret_txt), flush=True)
                pool.terminate()
                return
    elapsed = time.time() - t0
    res = {
        "found": False,
        "candidates_checked": total,
        "elapsed_sec": round(elapsed, 2),
        "rate_per_sec": int(total / elapsed) if elapsed else None,
        "wordlist": WORDLIST,
        "wordlist_bytes": size,
        "token_sha256_16": hashlib.sha256(tok.encode()).hexdigest()[:16],
    }
    json.dump(res, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(json.dumps(res, ensure_ascii=False), flush=True)

if __name__ == "__main__":
    main()
