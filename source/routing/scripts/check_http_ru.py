#!/usr/bin/env python3
"""Check domain roots via Russian Check-Host HTTP nodes. Python 3, no dependencies."""
import argparse
import json
import re
import shutil
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, quote
from urllib.request import Request, urlopen

API = "https://check-host.net"
DOMAINS = """
selectel.ru
timeweb.cloud
cloud.vk.com
mws.ru
ihc.ru
reg.ru
ruvds.com
beget.com
smartape.ru
ddos-guard.net
cdnvideo.com
cloud.ru
landvps.ru
fornex.com
contell.ru
datahouse.ru
majordomo.ru
back.vtb.fp.f6.security
mb.vtb.ru
online.vtb.ru
vtb.ru
nuc-cdp.digital.gov.ru
esia.gosuslugi.ru
pravo.ru
spb.kassir.ru
profi.ru
iec.ru
sprinthost.ru
yaplakal.com
yclients.com
metro.spb.ru
invapi.hostkey.ru
bazr.ru
www.consultant.ru
raiffeisen.ru
tbank-online.com
alfabank.ru
sberbank.ru
vkusnoitochka.ru
rostics.ru
gosuslugi.ru
nalog.gov.ru
gov.ru
max.ru
vk.com
mvideo.ru
spb.megafon.ru
lk.megafon.ru
mediatoday.ru
mos-kino.ru
spb.mts.ru
music.mts.ru
mts.ru
remote.mts.ru
www.startup.mts.ru
dns-shop.ru
ipinfo.io
ifconfig.me
2ip.io
2ip.ru
vk.ru
ok.ru
mail.ru
finance.ozon.ru
ozon.ru
memstech.ru
mobile.vkusvill.ru
vkusvill.ru
cdek.ru
avito.ru
future.gosuslugi.ru
search.gosuslugi.ru
lk.gosuslugi.ru
dom.gosuslugi.ru
portfolio.gosuslugi.ru
sc.gosuslugi.ru
contract.gosuslugi.ru
rzd.ru
2gis.ru
government.ru
kremlin.ru
sso.kinopoisk.ru
kinopoisk.ru
widgets.kinopoisk.ru
media.mail.ru
auto.mail.ru
warface.mail.ru
corp.mail.ru
vk.mail.ru
browser.mail.ru
security.mail.ru
afisha.mail.ru
infra.mail.ru
agent.mail.ru
maps.mail.ru
yandex.net
dr2.yandex.net
egress.yandex.net
ya.ru
duma.gov.ru
sso.dzen.ru
mc.yandex.ru
wap.yandex.com
yandex.ru
csp.yandex.net
avatars.mds.yandex.net
ads.vk.ru
travel.yandex.ru
dzen.ru
id.tbank.ru
goya.rutube.ru
speller.yandex.net
analytics.vk.ru
target.vk.ru
r.vk.ru
login.vk.ru
st-ok.cdn-vk.ru
cloud.vk.ru
ord.vk.ru
rustore.ru
tinkoff.ru
yango.com
wildberries.ru
rutube.sport
rutube.ru
oneme.ru
sberpay.ru
sber.ru
id.sber.ru
finance.wb.ru
t-bank-app.ru
t-j.ru
mymts.ru
rostelecom.ru
rt.ru
yota.ru
dom.ru
tele2.ru
detmir.ru
dixy.ru
dodopizza.ru
blablacar.ru
mosmetro.ru
aeroflot.ru
aviasales.ru
taximaxim.ru
youla.ru
rzd-bonus.ru
tu-tu.ru
ozone.ru
post.itms.ru
itms.ru
nomotex.bmstu.ru
banner.consultant.ru
consultant.ru
cdnnew.video-mech.ru
santa-secret.ru
otclick-adv.ru
myrtk.mstaff.mtsretail.ru
app.check-checkclub.ru
mtsretail.ru
xn----ctbjfkqf4amni5i5a.xn--p1ai
deltarockme.com
ascon.ru
playground.ru
event.playground.ru
lenta.ru
gazeta.ru
rbc.ru
kp.ru
izbirkom.ru
auto.ru
web.max.ru
pochta.ru
tutu.ru
5ka.ru
hh.ru
wink.ru
gpb.ru
yaklass.ru
drive2.ru
forbes.ru
motivtelecom.ru
multiqr.ru multiqrpay.ru
my.games
afisha.ru
citymobil.ru
myip.ru
ip-api.ru
checkip.ru
ria.ru
bitrix24.ru
1cloud.ru
timeweb.com
fastvps.ru
drweb.ru
www.bki-ci.ru
gibdd-pay.ru
online.sbis.ru
vkvideo.ru
mobileapp.russianpost.ru
ms-edu.tatar.ru
api.nesk.ru
fda.middle-api.magnit.ru
magnit.org.ru
mobile-builds.magnit.dev
mail.kontur.ru
api.pilki.com
api.pilkinail.ru
cdn.pilki.com
cpa.pilki.com
remote-mobile-config.studilka.ru
wp.24smi.org
medi.spb.ru
radar-map.ru
"""

class ApiError(Exception):
    pass


def parse_domains(text):
    hosts = []
    for line in text.splitlines():
        for word in line.split("#", 1)[0].split():
            domain = word.rstrip(".").lower().encode("idna").decode("ascii")
            if len(domain) > 253 or not re.fullmatch(
                r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
                domain
            ):
                raise ValueError(f"Invalid domain: {word!r}")
            hosts.append(domain)
    return list(dict.fromkeys(hosts))


def api(path, params=(), *, start=False):
    url = API + path + ("?" + urlencode(params) if params else "")
    request = Request(url, headers={"Accept": "application/json",
                                    "User-Agent": "M3T-HTTP-Check/1.0"})
    # Do not silently duplicate check creation requests after an ambiguous failure.
    for attempt in range(3):
        try:
            with urlopen(request, timeout=20) as response:
                data = json.load(response)
            if not isinstance(data, dict):
                raise ApiError("API returned a non-object response")
            return data
        except HTTPError as exc:
            if exc.code == 429 and attempt < 2:
                retry = exc.headers.get("Retry-After", "")
                try:
                    wait = max(5, int(retry))
                except ValueError:
                    wait = 30 * (attempt + 1)
                print(("\n" if sys.stderr.isatty() else "") + f"Rate limited; waiting {wait}s", file=sys.stderr, flush=True)
                time.sleep(wait)
                continue
            if not start and exc.code in (500, 502, 503, 504) and attempt < 2:
                time.sleep(5 * (attempt + 1))
                continue
            raise ApiError(f"API HTTP {exc.code}: {exc.reason}") from exc
        except (URLError, TimeoutError, ValueError, OSError) as exc:
            if not start and attempt < 2:
                time.sleep(5 * (attempt + 1))
                continue
            raise ApiError(f"API request failed: {exc}") from exc
    raise ApiError("Retry limit reached")


def russian_nodes(data):
    nodes = data.get("nodes")
    if not isinstance(nodes, dict):
        raise ApiError("Node list missing or invalid")
    return sorted(name for name, info in nodes.items()
                  if isinstance(info, dict)
                  and isinstance(info.get("location"), list)
                  and info["location"]
                  and str(info["location"][0]).lower() == "ru")


def parse_node(value):
    if value is None:
        return {"state": "pending", "http_code": None}
    if not isinstance(value, list) or not value:
        return {"state": "unrecognized", "http_code": None, "raw": value}
    row = value[0]
    if not isinstance(row, list) or len(row) < 4:
        return {"state": "unrecognized", "http_code": None, "raw": value}
    try:
        code = int(row[3])
        if not 100 <= code <= 599:
            code = None
    except (TypeError, ValueError):
        code = None
    return {"state": "http_response" if code is not None else "network_error",
            "http_code": code, "elapsed_sec": row[1],
            "message": row[2],
            "ip": row[4] if len(row) > 4 else None,
            "check_host_ok": row[0]}


def summarize(nodes):
    codes = [x["http_code"] for x in nodes.values() if x["http_code"] is not None]
    if not codes:
        return "no_http_response"
    if len(codes) != len(nodes):
        return "partial_http_response"
    if all(200 <= c < 300 for c in codes):
        return "all_2xx"
    if all(300 <= c < 400 for c in codes):
        return "all_3xx"
    if all(c in (401, 403, 404, 405) for c in codes):
        return "all_401_403_404_405"
    if all(500 <= c < 600 for c in codes):
        return "all_5xx"
    return "mixed_or_other"


def check(domain, scheme, nodes, poll_interval, poll_timeout):
    target = f"{scheme}://{domain}/"
    result = {"domain": domain, "url": target, "scheme": scheme,
              "permanent_link": None, "request_id": None,
              "nodes": {n: {"state": "not_scheduled", "http_code": None} for n in nodes}}
    try:
        start = api("/check-http", [("host", target)] + [("node", n) for n in nodes],
                    start=True)
        request_id = start.get("request_id")
        if start.get("ok") != 1 or not request_id:
            raise ApiError(f"Check rejected: {start}")
        actual = start.get("nodes")
        if not isinstance(actual, dict) or not actual:
            raise ApiError("No monitoring nodes scheduled")
        if set(actual) - set(nodes):
            raise ApiError("Unexpected monitoring node returned")
        result["request_id"] = str(request_id)
        result["permanent_link"] = start.get("permanent_link")
        result["nodes"].update({n: {"state": "pending", "http_code": None}
                                for n in actual})
        deadline = time.monotonic() + poll_timeout
        while time.monotonic() < deadline:
            time.sleep(min(poll_interval, max(0, deadline - time.monotonic())))
            data = api("/check-result/" + quote(str(request_id), safe=""))
            for node in actual:
                # A missing/null result is pending, not an HTTP error.
                if data.get(node) is not None:
                    result["nodes"][node] = parse_node(data[node])
            if all(result["nodes"][n]["state"] != "pending" for n in actual):
                break
        for n in actual:
            if result["nodes"][n]["state"] == "pending":
                result["nodes"][n]["state"] = "poll_timeout"
    except ApiError as exc:
        result["api_error"] = str(exc)
    result["summary"] = summarize(result["nodes"])
    return result


def write_report(path, data):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)



class Progress:
    """Terminal progress on stderr; keep per-check stdout and JSON unchanged."""

    def __init__(self, total, enabled=True, stream=None):
        self.total = total
        self.enabled = enabled
        self.stream = sys.stderr if stream is None else stream
        self.tty = self.stream.isatty()
        self.started = time.monotonic()
        self.active = False

    @staticmethod
    def duration(seconds):
        seconds = max(0, int(seconds))
        hours, remainder = divmod(seconds, 3600)
        minutes, seconds = divmod(remainder, 60)
        return f"{hours:02d}:{minutes:02d}:{seconds:02d}"

    def clear(self):
        if self.enabled and self.tty and self.active:
            self.stream.write("\r\x1b[2K")
            self.stream.flush()
            self.active = False

    def show(self, done, current=None, *, finish=False):
        if not self.enabled or (not self.tty and current is not None):
            return
        elapsed = time.monotonic() - self.started
        eta = self.duration((elapsed / done) * (self.total - done)) if done else "--:--:--"
        ratio = done / self.total
        width = 24
        filled = int(width * ratio)
        bar = "#" * filled + "-" * (width - filled)
        line = f"[{bar}] {ratio:6.1%} {done}/{self.total} | elapsed {self.duration(elapsed)} | ETA {eta}"
        if current:
            line += f" | {current}"
        if self.tty:
            self.clear()
            columns = shutil.get_terminal_size((120, 24)).columns
            self.stream.write(line[:max(1, columns - 1)] + ("\n" if finish else ""))
            self.active = not finish
        else:
            self.stream.write(line + "\n")
        self.stream.flush()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domains", nargs="?", type=Path,
                        help="domain list file; default: embedded list from chat")
    parser.add_argument("--scheme", choices=("https", "http", "both"), default="https")
    parser.add_argument("--node", action="append", help="select an advertised Russian node; repeat as needed")
    parser.add_argument("--output", type=Path, default=Path("http_results.json"))
    parser.add_argument("--poll-interval", type=float, default=3)
    parser.add_argument("--poll-timeout", type=float, default=45)
    parser.add_argument("--delay", type=float, default=2, help="delay between domain checks")
    parser.add_argument("--no-progress", action="store_true", help="disable the progress bar")
    args = parser.parse_args()
    if args.poll_interval < 1 or args.poll_timeout < args.poll_interval or args.delay < 1:
        parser.error("Use poll interval >=1s, timeout >= interval and delay >=1s")
    progress = None
    try:
        domains = parse_domains(args.domains.read_text(encoding="utf-8-sig")
                                if args.domains else DOMAINS)
        if not domains:
            raise ValueError("Domain list is empty")
        nodes = russian_nodes(api("/nodes/hosts"))
        if args.node:
            invalid = set(args.node) - set(nodes)
            if invalid:
                raise ValueError(f"Not currently advertised as Russian nodes: {sorted(invalid)}")
            nodes = sorted(set(args.node))
        if not nodes:
            raise ApiError("No Russian nodes currently advertised; no checks started")
        schemes = ["https", "http"] if args.scheme == "both" else [args.scheme]
        tasks = [(domain, scheme) for domain in domains for scheme in schemes]
        report = {"country": "RU", "nodes": nodes, "total_checks": len(tasks), "results": []}
        if args.output.exists():
            raise ValueError(f"Output already exists: {args.output}; choose another --output")
        write_report(args.output, report)
        print(f"Russian nodes: {', '.join(nodes)}", file=sys.stderr, flush=True)
        progress = Progress(len(tasks), enabled=not args.no_progress)
        progress.show(0)
        for index, (domain, scheme) in enumerate(tasks, 1):
            progress.show(index - 1, f"{scheme}://{domain}/")
            entry = check(domain, scheme, nodes, args.poll_interval, args.poll_timeout)
            report["results"].append(entry)
            write_report(args.output, report)
            values = " | ".join(f"{n.split('.')[0]}={r['http_code'] if r['http_code'] is not None else r['state']}"
                                for n, r in entry["nodes"].items())
            progress.clear()
            print(f"[{index}/{len(tasks)}] {entry['url']} | {values} | {entry['summary']}",
                  flush=True)
            if "api_error" in entry:
                print(entry["api_error"], file=sys.stderr, flush=True)
                # Do not bombard the API after repeated rate-limit/system failures.
                if "API HTTP 429" in entry["api_error"] or "API HTTP 503" in entry["api_error"]:
                    raise ApiError("API unavailable or rate-limited; partial report saved")
            progress.show(index, finish=index == len(tasks))
            if index < len(tasks):
                time.sleep(args.delay)
        print(f"Saved {len(report['results'])} checks to {args.output}", file=sys.stderr)
        return 0
    except KeyboardInterrupt:
        if progress is not None:
            progress.clear()
        print("\nInterrupted. Completed checks remain in the output file.", file=sys.stderr)
        return 130
    except (ApiError, OSError, ValueError) as exc:
        if progress is not None:
            progress.clear()
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
