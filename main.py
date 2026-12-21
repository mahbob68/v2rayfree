import base64, html, json, os, random, socket, subprocess, tempfile, time
import urllib.parse as up
import urllib.request as ur
from concurrent.futures import ThreadPoolExecutor

SOURCES = [
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt",
]
XRAY = os.getenv("XRAY", "./xray")
TOP = 10
PER_SOURCE = 300
TEST_URL = "https://www.gstatic.com/generate_204"
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=3000000"


def b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "ignore")


def fetch(url):
    try:
        text = ur.urlopen(url, timeout=30).read().decode("utf-8", "ignore")
        if "://" not in text:
            text = b64(text)
        links = [l.strip() for l in text.splitlines() if "://" in l and not l.startswith("#")]
        return random.sample(links, min(PER_SOURCE, len(links)))
    except Exception as e:
        print("source failed:", url, e)
        return []


def stream(net, sec, q):
    net = {"": "tcp", "raw": "tcp", "splithttp": "xhttp"}.get(net, net)
    if net not in ("tcp", "ws", "grpc", "xhttp", "httpupgrade"):
        raise ValueError("network")
    s = {"network": net, "security": sec or "none"}
    path, host = q.get("path") or "/", q.get("host", "")
    if net in ("ws", "httpupgrade", "xhttp"):
        s[net + "Settings"] = {"path": path, "host": host}
        if net == "xhttp":
            s["xhttpSettings"]["mode"] = q.get("mode", "auto")
    if net == "grpc":
        s["grpcSettings"] = {"serviceName": q.get("serviceName") or q.get("path", "")}
    sni = q.get("sni") or host
    fp = q.get("fp") or "chrome"
    if sec == "tls":
        s["tlsSettings"] = {"serverName": sni, "fingerprint": fp}
        if q.get("alpn"):
            s["tlsSettings"]["alpn"] = q["alpn"].split(",")
    if sec == "reality":
        s["realitySettings"] = {"serverName": sni, "fingerprint": fp, "publicKey": q.get("pbk", ""),
                                "shortId": q.get("sid", ""), "spiderX": q.get("spx", "")}
    return s


def parse(link):
    proto = link.split("://")[0]
    if proto == "vmess":
        j = json.loads(b64(link[8:].split("#")[0]))
        host, port = j["add"], int(j["port"])
        user = {"id": j["id"], "alterId": int(j.get("aid") or 0), "security": j.get("scy") or "auto"}
        out = {"protocol": "vmess", "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
               "streamSettings": stream(j.get("net", ""), j.get("tls", ""), j)}
        return host, port, out
    if proto == "ss":
        body = link[5:].split("#")[0].split("?")[0].rstrip("/")
        if "@" not in body:
            body = b64(body)
        cred, addr = body.rsplit("@", 1)
        cred = up.unquote(cred)
        if ":" not in cred:
            cred = b64(cred)
        method, password = cred.split(":", 1)
        host, port = addr.rsplit(":", 1)
        host, port = host.strip("[]"), int(port)
        server = {"address": host, "port": port, "method": method, "password": password}
        return host, port, {"protocol": "shadowsocks", "settings": {"servers": [server]}}
    u = up.urlsplit(link)
    q = dict(up.parse_qsl(u.query))
    host, port, secret = u.hostname, u.port, up.unquote(u.username)
    if proto == "vless":
        user = {"id": secret, "encryption": q.get("encryption", "none"), "flow": q.get("flow", "")}
        settings = {"vnext": [{"address": host, "port": port, "users": [user]}]}
    elif proto == "trojan":
        settings = {"servers": [{"address": host, "port": port, "password": secret}]}
        q.setdefault("security", "tls")
    else:
        raise ValueError("protocol")
    return host, port, {"protocol": proto, "settings": settings,
                        "streamSettings": stream(q.get("type", ""), q.get("security", ""), q)}


def tcp_check(link):
    try:
        host, port, out = parse(link)
        t = time.time()
        socket.create_connection((host, port), timeout=3).close()
        return (time.time() - t, link, out)
    except Exception:
        return None


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def real_check(item):
    _, link, out = item
    port = free_port()
    cfg = {"log": {"loglevel": "none"},
           "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks"}],
           "outbounds": [out]}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(cfg, f)
    p = subprocess.Popen([XRAY, "run", "-c", f.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1)
        r = subprocess.run(["curl", "-s", "-o", os.devnull, "-w", "%{http_code} %{time_total}",
                            "--max-time", "8", "--socks5-hostname", f"127.0.0.1:{port}", TEST_URL],
                           capture_output=True, text=True)
        code, secs = r.stdout.split()
        if code != "204":
            return None
        d = subprocess.run(["curl", "-s", "-o", os.devnull, "-w", "%{http_code} %{speed_download}",
                            "--max-time", "10", "--socks5-hostname", f"127.0.0.1:{port}", SPEED_URL],
                           capture_output=True, text=True)
        status, speed = d.stdout.split()
        mbps = float(speed) * 8 / 1_000_000
        return (-mbps, int(float(secs) * 1000), link) if status == "200" and mbps > 0 else None
    finally:
        p.kill()
        p.wait()
        os.unlink(f.name)


def send(text):
    data = up.urlencode({"chat_id": os.environ["CHAT_ID"].strip(), "text": text, "parse_mode": "HTML"}).encode()
    try:
        ur.urlopen(f"https://api.telegram.org/bot{os.environ['BOT_TOKEN'].strip()}/sendMessage", data, timeout=30)
    except ur.HTTPError as e:
        raise SystemExit("Telegram: " + e.read().decode())


def main():
    links = list({l for s in SOURCES for l in fetch(s)})
    print("collected:", len(links))
    with ThreadPoolExecutor(50) as ex:
        alive = sorted((r for r in ex.map(tcp_check, links) if r), key=lambda r: r[0])
    print("tcp alive:", len(alive))
    with ThreadPoolExecutor(4) as ex:
        good = sorted(r for r in ex.map(real_check, alive[:200]) if r)[:TOP]
    print("working:", len(good))
    if not good:
        return
    send(f"✅ {len(good)} سرور سالم (مرتب بر اساس سرعت)")
    for speed, ms, link in good:
        send(f"🚀 {-speed:.1f} Mbps | ⚡ {ms} ms\n<code>{html.escape(link)}</code>")
        time.sleep(1)


if __name__ == "__main__":
    main()
