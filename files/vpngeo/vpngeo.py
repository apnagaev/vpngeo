#!/usr/bin/env python3
"""vpngeo: пиры WireGuard → устройства Traccar в группе «VPN» с местом по внешнему адресу подключения.

Раз в INTERVAL секунд:
  1. `wg show <iface> dump` — внешний адрес (endpoint) и последнее рукопожатие каждого пира;
  2. метрики wg-portal (METRICS_URL) — имя пира и пользователь (по публичному ключу; необязательно);
  3. место: сначала таблица известных сетей KNOWN_NETS (самая узкая подходящая сеть, описание → place),
     иначе DB-IP Lite City для публичных адресов; внутренний адрес вне таблицы — пропускается;
  4. устройство в Traccar (создаётся при первом подключении, группа GROUP_NAME) и точка по протоколу OsmAnd
     (extip — внешний адрес, operator — провайдер по extip, localip — адрес клиента внутри WireGuard,
     place — описание сети или город);
  5. пир отключился — точки перестают уходить, статус устройства Traccar меняет сам через status.timeout.
Пир «на связи», пока рукопожатие не старше ACTIVE_SECONDS. Точка — при смене адреса и раз в HEARTBEAT секунд.
Точки разносятся по кругу: GeoIP — JITTER_GEOIP_M (500 м), известная сеть — не дальше её точности.
"""
import gzip, hashlib, ipaddress, json, logging, math, os, random, re, shutil, subprocess, sys, time, urllib.parse
from datetime import date, datetime, timedelta, timezone
import maxminddb
import requests

E = os.environ.get
IFACE = E("WG_INTERFACE", "wg0")
METRICS_URL = E("METRICS_URL", "")
TRACCAR_API = E("TRACCAR_API_URL", "").rstrip("/")             # https://track.whereit.ru
TRACCAR_TOKEN = E("TRACCAR_TOKEN", "")
OSMAND_URLS = [u.strip().rstrip("/") for u in E("TRACCAR_OSMAND_URLS", "").split(",") if u.strip()]
GROUP_NAME = E("GROUP_NAME", "VPN")
PREFIX = E("DEVICE_PREFIX", "wg-")          # префикс id и названия устройств в Traccar
INTERVAL = int(E("INTERVAL", "60"))
ACTIVE = int(E("ACTIVE_SECONDS", "300"))          # рукопожатие не старше — пир на связи
HEARTBEAT = int(E("HEARTBEAT_SECONDS", "900"))     # повтор точки при том же адресе
ACC_CITY = int(E("ACCURACY_CITY_M", "10000"))
ACC_COUNTRY = int(E("ACCURACY_COUNTRY_M", "300000"))
JITTER_GEOIP = float(E("JITTER_GEOIP_M", "500"))   # разброс точек по GeoIP, м (0 — без разброса)
DATA = E("DATA_DIR", "/data")
DBIP_URL = E("DBIP_URL", "https://download.db-ip.com/free/dbip-city-lite-{ym}.mmdb.gz")
OPERATOR_URL = E("OPERATOR_URL", "https://ipwho.is/{ip}?fields=success,connection.isp,connection.org")
KNOWN_NETS_RAW = E("KNOWN_NETS", "")       # «сеть широта долгота точность описание», записи через «;»
VERIFY = E("TRACCAR_VERIFY_TLS", "true").lower() != "false"

log = logging.getLogger("vpngeo")
HTTP = requests.Session()
if TRACCAR_TOKEN:
    HTTP.headers["Authorization"] = "Bearer " + TRACCAR_TOKEN


# ---------------------------------------------------------------- источники
LABEL = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')

def parse_metrics(text):
    """{публичный ключ: {name, user, addresses}} из метрик wg-portal."""
    peers = {}
    for line in text.splitlines():
        if not line.startswith("wireguard_peer_") or "{" not in line or "}" not in line:
            continue
        labels = dict(LABEL.findall(line[line.index("{") + 1:line.rindex("}")]))
        key = labels.get("id")
        if key:
            peers.setdefault(key, {}).update(
                {k: labels[k].replace('\\"', '"') for k in ("name", "user", "addresses") if k in labels})
    return peers


def parse_dump(text):
    """`wg show <iface> dump`: первая строка — интерфейс, дальше пиры:
    pubkey psk endpoint allowed_ips latest_handshake rx tx keepalive."""
    out = []
    for i, line in enumerate(text.strip().splitlines()):
        f = line.split("\t")
        if i == 0 or len(f) < 8:
            continue
        ip, port = split_endpoint(f[2])
        out.append(dict(key=f[0], ip=ip, port=port, allowed=f[3], handshake=int(f[4] or 0),
                        rx=int(f[5] or 0), tx=int(f[6] or 0)))
    return out


def split_endpoint(ep):
    if not ep or ep == "(none)":
        return None, None
    if ep.startswith("["):                       # [v6]:port
        host, _, port = ep[1:].partition("]:")
    else:
        host, _, port = ep.rpartition(":")
    return host, (int(port) if port.isdigit() else None)


def is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_global and not a.is_private and a not in ipaddress.ip_network("100.64.0.0/10")


def parse_known(raw):
    """[(сеть, {lat, lon, accuracy, place})], самые узкие сети первыми."""
    out = []
    for item in re.split(r"[;\n]", raw):
        f = item.split(None, 4)
        if len(f) < 4:
            continue
        try:
            net = ipaddress.ip_network(f[0], strict=False)
            out.append((net, dict(lat=float(f[1]), lon=float(f[2]), accuracy=int(float(f[3])),
                                  place=f[4].strip() if len(f) > 4 else "")))
        except ValueError:
            log.warning("известная сеть пропущена: %r", item)
    return sorted(out, key=lambda x: -x[0].prefixlen)


KNOWN = parse_known(KNOWN_NETS_RAW)


def known(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for net, info in KNOWN:
        if a.version == net.version and a in net:
            return info
    return None


def wg_dump():
    return subprocess.run(["wg", "show", IFACE, "dump"], capture_output=True, text=True, check=True, timeout=20).stdout


def metrics():
    if not METRICS_URL:
        return {}
    try:
        r = requests.get(METRICS_URL, timeout=10)
        r.raise_for_status()
        return parse_metrics(r.text)
    except Exception as e:                          # имена не обязательны — работаем без них
        log.warning("метрики недоступны: %s", e)
        return {}


# ---------------------------------------------------------------- GeoIP
class Geo:
    """DB-IP Lite City (CC BY 4.0), обновляется раз в месяц."""
    def __init__(self):
        self.path = os.path.join(DATA, "dbip-city-lite.mmdb")
        self.reader, self.month, self.cache = None, None, {}

    def refresh(self):
        """Скачать базу, если её нет или ей больше 30 дней; переоткрыть, если файл сменился."""
        age = time.time() - os.path.getmtime(self.path) if os.path.exists(self.path) else None
        if age is None or age > 30 * 86400:
            self._download()
        if not os.path.exists(self.path):
            return
        mtime = os.path.getmtime(self.path)
        if self.month != mtime:
            if self.reader:
                self.reader.close()
            self.reader, self.month, self.cache = maxminddb.open_database(self.path), mtime, {}

    def _download(self):
        d = date.today()
        prev = d.replace(day=1) - timedelta(days=1)
        for ym in (d.strftime("%Y-%m"), prev.strftime("%Y-%m")):   # база текущего месяца выходит не 1-го числа
            url = DBIP_URL.format(ym=ym)
            try:
                with requests.get(url, stream=True, timeout=120) as r:
                    r.raise_for_status()
                    tmp = self.path + ".tmp"
                    with gzip.GzipFile(fileobj=r.raw) as gz, open(tmp, "wb") as f:
                        shutil.copyfileobj(gz, f)
                os.replace(tmp, self.path)
                log.info("база GeoIP обновлена: %s", url)
                return
            except Exception as e:
                log.warning("не скачалась %s: %s", url, e)

    def lookup(self, ip):
        if ip in self.cache:
            return self.cache[ip]
        rec = self.reader.get(ip) if self.reader else None
        res = None
        if rec and rec.get("location"):
            loc = rec["location"]
            city = (rec.get("city", {}).get("names") or {})
            country = (rec.get("country", {}).get("names") or {})
            region = ((rec.get("subdivisions") or [{}])[0].get("names") or {})
            has_city = bool(city)
            res = dict(lat=round(loc["latitude"], 5), lon=round(loc["longitude"], 5),
                       accuracy=ACC_CITY if has_city else ACC_COUNTRY,
                       city=city.get("ru") or city.get("en") or "",
                       region=region.get("ru") or region.get("en") or "",
                       country=country.get("ru") or country.get("en") or "",
                       cc=(rec.get("country") or {}).get("iso_code", ""))
        self.cache[ip] = res
        return res


class OperatorLookup:
    """Провайдер по публичному IP. Кеш живёт между циклами отправки точек."""

    def __init__(self, url):
        self.url = url.strip()
        if self.url and "{ip}" not in self.url:
            log.warning("OPERATOR_URL должен содержать {ip}; поиск провайдера отключён")
            self.url = ""
        self.cache = {}
        self.retry_at = 0

    def lookup(self, ip):
        if not self.url or not is_public(ip):
            return ""
        address = ipaddress.ip_address(ip)
        if address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped
        if address.is_multicast or address.is_reserved:
            return ""
        ip = str(address).partition("%")[0]
        now = time.monotonic()
        cached, expires = self.cache.get(ip, ("", 0))
        if now < expires or now < self.retry_at:
            return cached

        try:
            # Запрос провайдера идёт отдельно от HTTP-сессии Traccar с токеном.
            response = requests.get(self.url.replace("{ip}", ip), timeout=5, allow_redirects=False)
            if response.status_code == 429 or response.headers.get("X-Rl") == "0":
                delay = response.headers.get("Retry-After") or response.headers.get("X-Ttl", "")
                self.retry_at = time.monotonic() + (max(1, int(delay)) if delay.isdecimal() else 60)
            response.raise_for_status()
            data = response.json()
        except requests.RequestException as e:
            self.retry_at = max(self.retry_at, time.monotonic() + 60)
            log.warning("поиск провайдера недоступен (%s)", type(e).__name__)
            return cached

        name = ""
        if isinstance(data, dict) and data.get("success") is not False and data.get("status") != "fail":
            connection = data.get("connection", data)  # ipwho.is или поля верхнего уровня ip-api.com
            if isinstance(connection, dict):
                for field in ("isp", "org"):
                    value = connection.get(field)
                    if isinstance(value, str) and value.strip():
                        name = value.strip()[:80]
                        break
        ttl = 7 * 86400 if name else 6 * 3600
        self.cache[ip] = (name, time.monotonic() + ttl)
        if len(self.cache) > 4096:
            self.cache.pop(next(iter(self.cache)))
        return name


# ---------------------------------------------------------------- Traccar
class AuthError(RuntimeError):
    """Токен Traccar не подходит — дальше в этом цикле пробовать бессмысленно."""


class Traccar:
    def __init__(self):
        self.group_id, self.devices = None, {}
        self.operators = OperatorLookup(OPERATOR_URL)

    def _req(self, method, path, **kw):
        r = HTTP.request(method, TRACCAR_API + path, timeout=20, verify=VERIFY, **kw)
        if r.status_code >= 400:
            first = (r.text or "").strip().splitlines()[0][:200] if r.text else ""
            if r.status_code == 401 or "SecurityRequestFilter" in r.text:
                raise AuthError(f"Traccar не принял токен ({method} {path}: HTTP {r.status_code} {first}). "
                                "Проверьте TRACCAR_TOKEN: Настройки → пользователь → токен, без пробелов и кавычек")
            raise RuntimeError(f"{method} {path}: HTTP {r.status_code} {first}")
        return r.json() if r.content else None

    def group(self):
        if self.group_id is None:
            for g in self._req("GET", "/api/groups", params={"all": "true"}) or []:
                if g.get("name") == GROUP_NAME:
                    self.group_id = g["id"]
                    break
            else:
                self.group_id = self._req("POST", "/api/groups", json={"name": GROUP_NAME})["id"]
                log.info("создана группа %s (id %s)", GROUP_NAME, self.group_id)
        return self.group_id

    def _load_all(self):
        """Все устройства (нужен администратор / служебная учётная запись). Поиск по ?uniqueId= в Traccar
        учитывает только устройства, привязанные к пользователю, а устройства служебной учётной записи
        ни к кому не привязаны — поэтому список целиком, не чаще раза в цикл."""
        self.devices = {d["uniqueId"]: d for d in self._req("GET", "/api/devices", params={"all": "true"}) or []}
        self.loaded = True

    def device(self, unique_id, name, attrs):
        d = self.devices.get(unique_id)
        if d is None and not getattr(self, "loaded", False):
            self._load_all()
            d = self.devices.get(unique_id)
        if d is None:
            body = {"name": name, "uniqueId": unique_id, "groupId": self.group(), "category": "default",
                    "contact": attrs.get("vpnUser", ""), "attributes": attrs}
            try:
                d = self._req("POST", "/api/devices", json=body)
                log.info("создано устройство %s (%s)", name, unique_id)
            except RuntimeError as e:
                if "Duplicate" not in str(e):
                    raise
                self._load_all()                    # есть, но не было в списке — перечитать
                d = self.devices.get(unique_id)
                if d is None:
                    raise
        if (d.get("name") != name or (d.get("contact") or "") != attrs.get("vpnUser", "")
                or d.get("groupId") != self.group()
                or any((d.get("attributes") or {}).get(k) != v for k, v in attrs.items())):
            d = dict(d, name=name, contact=attrs.get("vpnUser", ""), groupId=self.group(),
                     attributes={**(d.get("attributes") or {}), **attrs})
            d = self._req("PUT", f"/api/devices/{d['id']}", json=d)
            log.info("обновлено устройство %s (%s)", name, unique_id)
        self.devices[unique_id] = d
        return d

    def new_cycle(self):
        self.loaded = False                         # список устройств перечитывается при первом промахе в цикле

    def point(self, unique_id, ts, geo, extra):
        q = {"id": unique_id, "lat": geo["lat"], "lon": geo["lon"], "timestamp": int(ts),  # noqa
             "accuracy": geo["accuracy"], "valid": "true", **extra}
        operator = self.operators.lookup(q.get("extip"))
        if operator:
            q["operator"] = operator
        err = None
        for base in OSMAND_URLS:                    # https://geo.nagaev.biz или узлы Traccar; по очереди при ошибке
            try:
                r = requests.get(base + "/?" + urllib.parse.urlencode(q), timeout=10)
                if r.status_code < 400:
                    return
                err = f"HTTP {r.status_code}"
            except Exception as e:
                err = e
        raise RuntimeError(f"точка {unique_id} не принята: {err}")


# ---------------------------------------------------------------- цикл
def key_hash(pubkey, n=12):
    return hashlib.sha256(pubkey.encode()).hexdigest()[:n]


def unique_ids(peers, names):
    """uniqueId = PREFIX + имя пира в wg-portal. Если у нескольких пиров одно имя — к id добавляется
    «-» и 6 знаков хеша ключа. Пир без имени — PREFIX + 12 знаков хеша ключа."""
    count = {}
    for p in peers:
        nm = (names.get(p["key"], {}).get("name") or "").strip()
        if nm:
            count[nm] = count.get(nm, 0) + 1
    out = {}
    for p in peers:
        nm = (names.get(p["key"], {}).get("name") or "").strip()
        if not nm:
            out[p["key"]] = PREFIX + key_hash(p["key"])
        elif count[nm] > 1:
            out[p["key"]] = f"{PREFIX}{nm}-{key_hash(p['key'], 6)}"
        else:
            out[p["key"]] = PREFIX + nm
    return out


def load_state():
    try:
        with open(os.path.join(DATA, "state.json")) as f:
            return json.load(f)
    except Exception:
        return {}


def save_state(st):
    tmp = os.path.join(DATA, "state.json.tmp")
    with open(tmp, "w") as f:
        json.dump(st, f, ensure_ascii=False, indent=1)
    os.replace(tmp, os.path.join(DATA, "state.json"))


def jitter(lat, lon, radius_m, seed):
    """Сдвиг в случайную точку круга радиусом radius_m (равномерно по площади). Случайность постоянная для
    seed (устройство + адрес): разные устройства из одного города не ложатся в одну точку, а одно и то же
    устройство не «гуляет» по городу от точки к точке и не набирает пробег."""
    if radius_m <= 0:
        return lat, lon
    rnd = random.Random(seed)
    r, a = radius_m * math.sqrt(rnd.random()), 2 * math.pi * rnd.random()
    dlat = r * math.cos(a) / 111320.0
    dlon = r * math.sin(a) / (111320.0 * max(math.cos(math.radians(lat)), 0.01))
    return round(lat + dlat, 6), round(lon + dlon, 6)


def dist(lat1, lon1, lat2, lon2):
    """Расстояние, м (гаверсинус)."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    return 2 * 6371008.8 * math.asin(math.sqrt(h))


def locate(geo, ip):
    """Место по внешнему адресу: известная сеть → GeoIP (только публичные). None — пропустить."""
    k = known(ip)
    if k:
        return dict(lat=k["lat"], lon=k["lon"], accuracy=k["accuracy"], place=k["place"], cc="", source="known-net")
    if not is_public(ip):
        return None
    g = geo.lookup(ip)
    if not g:
        return None
    return dict(g, place=", ".join(x for x in (g["city"], g["region"], g["country"]) if x), source="vpn-geoip")


def cycle(geo, tc, state, now=None, dump=None, names=None):
    now = now or time.time()
    peers = parse_dump(dump if dump is not None else wg_dump())
    names = names if names is not None else metrics()
    if not names and METRICS_URL:
        log.warning("нет имён пиров — цикл пропущен, чтобы не завести устройства под временными id")
        return 0
    ids = unique_ids(peers, names)
    if hasattr(tc, "new_cycle"):
        tc.new_cycle()
    sent = 0
    for p in peers:
        uid = ids[p["key"]]
        prev = state.get(uid, {})
        active = bool(p["ip"]) and p["handshake"] and now - p["handshake"] <= ACTIVE
        if not active:
            if prev.get("online"):                  # был на связи — отключился; статус Traccar сменит сам
                prev["online"] = False
                log.info("%s: отключился", prev.get("name", uid))
                sent += 1
            continue                                # ни разу не подключался — устройство не заводим
        loc = locate(geo, p["ip"])
        if not loc:
            continue                                # внутренний адрес вне таблицы или нет в GeoIP
        # известная сеть — разброс не дальше её точности; GeoIP — JITTER_GEOIP (по умолчанию 500 м)
        radius = loc["accuracy"] if loc["source"] == "known-net" else JITTER_GEOIP
        loc["lat"], loc["lon"] = jitter(loc["lat"], loc["lon"], radius, f'{uid}|{p["ip"]}')
        if prev.get("ip") == p["ip"] and now - prev.get("sent", 0) < HEARTBEAT and prev.get("online"):
            continue
        meta = names.get(p["key"], {})
        name = PREFIX + meta["name"] if meta.get("name") else uid
        local = p["allowed"].split(",")[0].split("/")[0]
        attrs = {"vpnUser": meta.get("user", ""), "vpnAddress": local}
        try:
            tc.device(uid, name, attrs)
            tc.point(uid, p["handshake"], loc, {"extip": p["ip"], "localip": local, "port": p["port"] or "",
                                                 "place": loc["place"], "source": loc["source"],
                                                 "country": loc["cc"], "vpnUser": meta.get("user", "")})
        except AuthError:
            raise                                   # один раз на цикл, а не по каждому пиру
        except Exception as e:
            log.error("%s: %s", name, e)
            tc.devices.pop(uid, None)
            continue
        if prev.get("ip") != p["ip"] or not prev.get("online"):
            log.info("%s: %s → %s (%s)", name, prev.get("ip", "—"), p["ip"], loc["place"])
        state[uid] = {"ip": p["ip"], "sent": now, "name": name, "online": True}
        sent += 1
    return sent


def main():
    logging.basicConfig(level=E("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s", stream=sys.stdout)
    for need in ("TRACCAR_API_URL", "TRACCAR_TOKEN", "TRACCAR_OSMAND_URLS"):
        if not E(need):
            sys.exit(f"не задан {need}")
    os.makedirs(DATA, exist_ok=True)
    geo, tc, state = Geo(), Traccar(), load_state()
    log.info("старт: интерфейс %s, группа «%s», Traccar %s, известных сетей %d", IFACE, GROUP_NAME, TRACCAR_API, len(KNOWN))
    while True:
        try:
            geo.refresh()
            n = cycle(geo, tc, state)
            if n:
                save_state(state)
            with open(os.path.join(DATA, "heartbeat"), "w") as f:
                f.write(datetime.now(timezone.utc).isoformat())
        except Exception as e:
            log.error("цикл: %s", e)
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
