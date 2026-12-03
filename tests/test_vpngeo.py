"""Тесты vpngeo: разбор метрик и wg dump, фильтр адресов, создание устройств и отправка точек (имитация Traccar)."""
import json, os, sys, threading, http.server, urllib.parse
import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "files", "vpngeo"))

METRICS = '''# HELP wireguard_peer_last_handshake_seconds x
wireguard_peer_last_handshake_seconds{addresses="10.255.7.2/32",id="KEYA=",interface="wg0",name="ap_ph",user="ap@example.org"} 1.7e+09
wireguard_peer_received_bytes_total{addresses="10.255.7.3/32",id="KEYB=",interface="wg0",name="lpt \\"x\\"",user="b@example.org"} 0
'''

def dump(now):
    rows = ["PRIV\tPUB\t51820\toff",
            f"KEYA=\t(none)\t203.0.113.7:40000\t10.255.7.2/32\t{now-30}\t10\t20\t25",      # публичный, активен
            f"KEYB=\t(none)\t192.168.1.5:5000\t10.255.7.3/32\t{now-30}\t1\t2\toff",       # внутренний
            f"KEYC=\t(none)\t(none)\t10.255.7.4/32\t0\t0\t0\toff",                       # не подключался
            f"KEYD=\t(none)\t198.51.100.9:1\t10.255.7.5/32\t{now-4000}\t1\t2\toff",      # давно не на связи
            f"KEYE=\t(none)\t[2001:db8::1]:51820\t10.255.7.6/32\t{now-10}\t1\t2\toff"]   # документационный v6 — не global
    return "\n".join(rows)


class FakeTraccar(http.server.BaseHTTPRequestHandler):
    groups, devices, points = [], [], []
    operator_requests = []
    def log_message(self, *a): pass
    def _json(self, code, obj, headers=()):
        b = json.dumps(obj).encode(); self.send_response(code); self.send_header("Content-Type", "application/json")
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def _body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == "/api/groups": return self._json(200, self.groups)
        if u.path == "/api/devices":
            if q.get("all") == "true": return self._json(200, self.devices)
            return self._json(200, [])                       # как у служебной учётной записи: по uniqueId не видно
        if u.path.startswith("/operator/"):
            self.operator_requests.append((u.path, self.headers.get("Authorization")))
            if u.path == "/operator/8.8.8.8":
                return self._json(200, {"success": True, "connection": {"isp": "Связь & Дом", "org": "Google"}})
            if u.path == "/operator/2606:4700::1111":
                return self._json(200, {"status": "success", "org": "Cloudflare"})
            return self._json(429, {}, [("Retry-After", "300")])
        if u.path == "/": self.points.append(q); return self._json(200, {})
        self._json(404, {})
    def do_POST(self):
        b = self._body(); b["id"] = len(self.groups) + len(self.devices) + 1
        if self.path == "/api/devices" and any(d["uniqueId"] == b["uniqueId"] for d in self.devices):
            return self._json(400, {"e": "Duplicate entry"})
        (self.groups if self.path == "/api/groups" else self.devices).append(b); self._json(200, b)
    def do_PUT(self):
        b = self._body()
        for i, d in enumerate(self.devices):
            if d["id"] == b["id"]: self.devices[i] = b
        self._json(200, b)


@pytest.fixture
def env(monkeypatch, tmp_path):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeTraccar)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    FakeTraccar.groups, FakeTraccar.devices, FakeTraccar.points = [], [], []
    FakeTraccar.operator_requests = []
    monkeypatch.setenv("TRACCAR_API_URL", base); monkeypatch.setenv("TRACCAR_TOKEN", "t")
    monkeypatch.setenv("TRACCAR_OSMAND_URLS", "http://127.0.0.1:1," + base)   # первый узел недоступен
    monkeypatch.setenv("OPERATOR_URL", "")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("KNOWN_NETS", "10.255.10.64/26 55.890059 37.415386 5 lav24int; 192.168.0.0/16 1 2 50 Дом широко;192.168.1.0/24 3 4 7 Дом узко")
    import importlib, vpngeo
    importlib.reload(vpngeo)
    yield vpngeo
    srv.shutdown()


class FakeGeo:
    def lookup(self, ip):
        return dict(lat=55.75, lon=37.61, accuracy=10000, city="Москва", region="Москва", country="Россия", cc="RU")


def test_parse_metrics(env):
    m = env.parse_metrics(METRICS)
    assert m["KEYA="]["name"] == "ap_ph" and m["KEYA="]["user"] == "ap@example.org"
    assert m["KEYB="]["name"] == 'lpt "x"'


def test_real_metrics_file(env):
    p = "/mnt/user-data/uploads/0e5699df-attachment.txt"
    if os.path.exists(p):
        m = env.parse_metrics(open(p).read())
        assert len(m) > 30 and all("name" in v for v in m.values())


def test_public_filter(env):
    assert env.is_public("203.0.113.7") is False      # TEST-NET — не global
    assert env.is_public("95.31.1.1") and env.is_public("8.8.8.8")
    for ip in ("10.1.1.1", "172.20.0.1", "192.168.0.1", "100.64.1.1", "127.0.0.1", "fd00::1", "fe80::1", "bad"):
        assert not env.is_public(ip)
    assert env.split_endpoint("[2a00:1450::1]:51820") == ("2a00:1450::1", 51820)


def test_cycle(env, monkeypatch):
    monkeypatch.setattr(env, "is_public", lambda ip: ip in ("203.0.113.7", "198.51.100.9"))   # тестовые сети — как публичные
    now = 1_800_000_000
    geo, tc, st = FakeGeo(), env.Traccar(), {}
    n = env.cycle(geo, tc, st, now=now, dump=dump(now), names=env.parse_metrics(METRICS))
    assert n == 2                                            # KEYA (GeoIP) и KEYB (192.168.1.5 — известная сеть); C, D, E — нет
    assert [g["name"] for g in FakeTraccar.groups] == ["VPN"]
    d = FakeTraccar.devices[0]
    assert d["groupId"] == FakeTraccar.groups[0]["id"]
    assert d["uniqueId"] == "wg-ap_ph" and d["name"] == "wg-ap_ph" and d["contact"] == "ap@example.org"
    assert d["attributes"]["vpnUser"] == "ap@example.org"
    p = FakeTraccar.points[0]
    assert p["id"] == d["uniqueId"] and p["extip"] == "203.0.113.7" and p["localip"] == "10.255.7.2"
    assert p["timestamp"] == str(now - 30) and "ip" not in p
    assert p["place"] == "Москва, Москва, Россия" and p["source"] == "vpn-geoip"
    k = FakeTraccar.points[1]                                # самая узкая известная сеть
    assert k["accuracy"] == "7" and k["place"] == "Дом узко" and k["source"] == "known-net"
    assert env.dist(3.0, 4.0, float(k["lat"]), float(k["lon"])) <= 7.01          # разброс не дальше точности
    assert 0 < env.dist(55.75, 37.61, float(p["lat"]), float(p["lon"])) <= 500.5  # GeoIP — до 500 м
    assert FakeTraccar.devices[1]["name"] == "wg-lpt \"x\""
    # тот же адрес — повтора нет до HEARTBEAT; новый адрес — сразу
    assert env.cycle(geo, tc, st, now=now + 60, dump=dump(now + 60), names=env.parse_metrics(METRICS)) == 0
    assert env.cycle(geo, tc, st, now=now + 60, dump=dump(now + 60).replace("203.0.113.7", "198.51.100.9", 1),
                     names=env.parse_metrics(METRICS)) == 1
    assert len(FakeTraccar.devices) == 2 and FakeTraccar.points[-1]["extip"] == "198.51.100.9"
    assert env.cycle(geo, tc, st, now=now + 60 + env.HEARTBEAT + 1,
                     dump=dump(now + 60 + env.HEARTBEAT + 1).replace("203.0.113.7", "198.51.100.9", 1),
                     names=env.parse_metrics(METRICS)) == 2     # повтор по HEARTBEAT у обоих


def test_operator_enriches_points_by_external_ip(env, monkeypatch):
    monkeypatch.setattr(env, "OPERATOR_URL", env.TRACCAR_API + "/operator/{ip}")
    env.KNOWN.extend(env.parse_known("8.8.8.8/32 3 4 7 Дом снаружи"))
    geo, tc, state = FakeGeo(), env.Traccar(), {}
    names = env.parse_metrics(METRICS)
    now = 1_800_000_000
    for ts in (now, now + env.HEARTBEAT):
        peers = dump(ts).replace("203.0.113.7", "8.8.8.8").replace("2001:db8::1", "2606:4700::1111")
        assert env.cycle(geo, tc, state, now=ts, dump=peers, names=names) == 3

    for ipv4, private, ipv6 in (FakeTraccar.points[:3], FakeTraccar.points[3:]):
        assert (ipv4["extip"], ipv4["operator"], ipv4["source"]) == ("8.8.8.8", "Связь & Дом", "known-net")
        assert private["extip"] == "192.168.1.5" and "operator" not in private
        assert (ipv6["extip"], ipv6["operator"]) == ("2606:4700::1111", "Cloudflare")
    assert FakeTraccar.operator_requests == [("/operator/8.8.8.8", None), ("/operator/2606:4700::1111", None)]


def test_operator_rate_limit_does_not_stop_points(env, monkeypatch):
    monkeypatch.setattr(env, "OPERATOR_URL", env.TRACCAR_API + "/operator/{ip}")
    tc = env.Traccar()
    now = 1_800_000_000
    started = env.time.monotonic()
    peers = dump(now).replace("203.0.113.7", "1.1.1.1").replace("2001:db8::1", "2606:4700::1111")
    assert env.cycle(FakeGeo(), tc, {}, now=now, dump=peers, names=env.parse_metrics(METRICS)) == 3
    assert all("operator" not in p for p in FakeTraccar.points)
    assert FakeTraccar.operator_requests == [("/operator/1.1.1.1", None)]
    assert tc.operators.retry_at >= started + 300


def test_ids(env):
    peers = [{"key": "K1"}, {"key": "K2"}, {"key": "K3"}, {"key": "K4"}]
    names = {"K1": {"name": "ap_ph"}, "K2": {"name": "salygin63_1"}, "K3": {"name": "salygin63_1"}}
    ids = env.unique_ids(peers, names)
    assert ids["K1"] == "wg-ap_ph"
    assert ids["K2"].startswith("wg-salygin63_1-") and ids["K3"].startswith("wg-salygin63_1-") and ids["K2"] != ids["K3"]
    assert ids["K4"].startswith("wg-") and len(ids["K4"]) == 15


def test_no_names_skip(env, monkeypatch):
    monkeypatch.setattr(env, "METRICS_URL", "http://x")
    now = 1_800_000_000
    assert env.cycle(FakeGeo(), env.Traccar(), {}, now=now, dump=dump(now), names={}) == 0 and not FakeTraccar.devices

def test_known_lookup(env):
    assert env.known("10.255.10.70")["place"] == "lav24int"
    assert env.known("192.168.1.9")["place"] == "Дом узко" and env.known("192.168.2.9")["place"] == "Дом широко"
    assert env.known("8.8.8.8") is None



def test_disconnect(env, monkeypatch):
    monkeypatch.setattr(env, "is_public", lambda ip: ip == "203.0.113.7")
    now = 1_800_000_000; geo, tc, st = FakeGeo(), env.Traccar(), {}
    env.cycle(geo, tc, st, now=now, dump=dump(now), names=env.parse_metrics(METRICS))
    uid = "wg-ap_ph"
    n = len(FakeTraccar.points)
    assert env.cycle(geo, tc, st, now=now + env.ACTIVE + 100, dump=dump(now), names=env.parse_metrics(METRICS)) == 2   # оба отключились
    assert st[uid]["online"] is False and len(FakeTraccar.points) == n                        # точек больше нет


def test_bad_token_stops_cycle(env, monkeypatch):
    monkeypatch.setattr(env, "is_public", lambda ip: ip == "203.0.113.7")
    class Bad(env.Traccar):
        def _req(self, *a, **k):
            raise env.AuthError("bad token")
    now = 1_800_000_000
    with pytest.raises(env.AuthError):
        env.cycle(FakeGeo(), Bad(), {}, now=now, dump=dump(now), names=env.parse_metrics(METRICS))


def test_jitter(env):
    pts = {env.jitter(55.75, 37.61, 500, f"dev{i}|1.2.3.4") for i in range(200)}
    assert len(pts) == 200                                   # разные устройства — разные точки
    assert max(env.dist(55.75, 37.61, a, b) for a, b in pts) <= 500.5
    assert env.jitter(55.75, 37.61, 500, "x|1") == env.jitter(55.75, 37.61, 500, "x|1")   # одно устройство не «гуляет»
    assert env.jitter(55.75, 37.61, 0, "x") == (55.75, 37.61)


def test_existing_device_not_duplicated(env, monkeypatch):
    monkeypatch.setattr(env, "is_public", lambda ip: ip == "203.0.113.7")
    FakeTraccar.devices.append({"id": 99, "uniqueId": "wg-ap_ph", "name": "old", "groupId": 0, "attributes": {}})
    now = 1_800_000_000
    env.cycle(FakeGeo(), env.Traccar(), {}, now=now, dump=dump(now), names=env.parse_metrics(METRICS))
    ap = [d for d in FakeTraccar.devices if d["uniqueId"] == "wg-ap_ph"]
    assert len(ap) == 1 and ap[0]["id"] == 99 and ap[0]["name"] == "wg-ap_ph" and ap[0]["groupId"] != 0
