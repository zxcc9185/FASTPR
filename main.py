import asyncio
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import statistics
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

# ==============================================================================
# تنظیمات اصلی سیستم
# ==============================================================================
CONCURRENCY_STAGE1 = 220       # تعداد اتصالات همزمان برای غربالگری اولیه
CONCURRENCY_STAGE2 = 80        # تعداد اتصالات همزمان برای بنچمارک پایداری
TIMEOUT_STAGE1 = 3.0           # تایم‌اوت مرحله اول (ثانیه)
TIMEOUT_STAGE2 = 3.5           # تایم‌اوت مرحله دوم (ثانیه)
STABILITY_ROUNDS = 2           # تعداد راند تست اضافه روی generate_204
MAX_CANDIDATES = 8000          # سقف IP جهت جلوگیری از طولانی شدن اجرای اکشن
MAX_AVG_LATENCY_MS = 1500      # حداکثر میانگین پینگ قابل قبول (میلی‌ثانیه)
MAX_JITTER_MS = 450            # حداکثر نوسان مجاز (میلی‌ثانیه)
TOP_PER_COUNTRY_DETAILED = 3   # تعداد پروکسی برتر هر کشور در فایل جزئیات
MIN_VALID_COUNTRIES = 3        # حداقل کشور لازم جهت جایگزینی امن فایل خروجی

# اگر True باشد، پروکسی باید روی www.google.com هم بدون ارور SSL پاسخ دهد
# توجه: اکثر ProxyIPهای اختصاصی کلادفلر فقط دامنه‌های کلادفلر را عبور می‌دهند
REQUIRE_UNIVERSAL_SNI = False

OUTPUT_FASTEST = Path("fastest_proxies.json")
OUTPUT_DETAILED = Path("proxies_detailed.json")
OUTPUT_TXT = Path("proxies.txt")

# ==============================================================================
# منابع معتبر پروکسی (Raw Lists + DNS Pools)
# هر منبع خراب یا موقتاً غیرفعال باشد، اسکریپت بدون توقف از روی آن رد می‌شود
# ==============================================================================
PROXY_URL_SOURCES = [
    # NiREvil (روزانه و اصلی)
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/ProxyIP-Daily.md",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/ProxyIP.md",
    # FoolVPN Nautica (یکی از بزرگ‌ترین دیتابیس‌های زنده ProxyIP با فرمت CSV)
    "https://raw.githubusercontent.com/FoolVPN-ID/Nautica/main/proxyList.txt",
    # IPDB (مجموعه محبوب ProxyIP)
    "https://raw.githubusercontent.com/ymyuuu/IPDB/main/bestproxy.txt",
    "https://raw.githubusercontent.com/ymyuuu/IPDB/main/BestProxy/proxy.txt",
]

# استخرهای DNS معروف جامعه Cloudflare Worker (به‌صورت زنده به IPv4 تبدیل می‌شوند)
PROXY_DNS_SOURCES = [
    ("proxyip.fxxk.dedyn.io", 443),
    ("proxyip.us.fxxk.dedyn.io", 443),
    ("proxyip.sg.fxxk.dedyn.io", 443),
    ("proxyip.jp.fxxk.dedyn.io", 443),
    ("proxyip.hk.fxxk.dedyn.io", 443),
    ("proxyip.kr.fxxk.dedyn.io", 443),
    ("proxyip.oracle.fxxk.dedyn.io", 443),
    ("proxyip.digitalocean.fxxk.dedyn.io", 443),
    ("proxyip.vultr.fxxk.dedyn.io", 443),
    ("proxyip.multacom.fxxk.dedyn.io", 443),
    ("proxyip.aliyun.fxxk.dedyn.io", 443),
    ("proxyip.cmliussss.net", 443),
    ("bpb.yousef.isegaro.com", 443),
    ("cdn.xn--b6gac.eu.org", 443),
    ("cdn-all.xn--b6gac.eu.org", 443),
    ("edgetunnel.anycast.eu.org", 443),
]

# رنج‌های رسمی کلادفلر (برای حذف IPهای مستقیم کلادفلر که به عنوان ProxyIP خطای 1003 می‌دهند)
FALLBACK_CF_CIDRS = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]

# نگاشت کامل کدهای دوحرفی به نام کشورها
COUNTRY_MAP = {
    "AD": "Andorra", "AE": "UAE", "AF": "Afghanistan", "AG": "Antigua and Barbuda",
    "AI": "Anguilla", "AL": "Albania", "AM": "Armenia", "AO": "Angola",
    "AQ": "Antarctica", "AR": "Argentina", "AS": "American Samoa", "AT": "Austria",
    "AU": "Australia", "AW": "Aruba", "AX": "Aland Islands", "AZ": "Azerbaijan",
    "BA": "Bosnia and Herzegovina", "BB": "Barbados", "BD": "Bangladesh", "BE": "Belgium",
    "BF": "Burkina Faso", "BG": "Bulgaria", "BH": "Bahrain", "BI": "Burundi",
    "BJ": "Benin", "BL": "Saint Barthelemy", "BM": "Bermuda", "BN": "Brunei",
    "BO": "Bolivia", "BQ": "Caribbean Netherlands", "BR": "Brazil", "BS": "Bahamas",
    "BT": "Bhutan", "BV": "Bouvet Island", "BW": "Botswana", "BY": "Belarus",
    "BZ": "Belize", "CA": "Canada", "CC": "Cocos Islands", "CD": "DR Congo",
    "CF": "Central African Republic", "CG": "Republic of the Congo", "CH": "Switzerland",
    "CI": "Ivory Coast", "CK": "Cook Islands", "CL": "Chile", "CM": "Cameroon",
    "CN": "China", "CO": "Colombia", "CR": "Costa Rica", "CU": "Cuba",
    "CV": "Cape Verde", "CW": "Curacao", "CX": "Christmas Island", "CY": "Cyprus",
    "CZ": "Czech Republic", "DE": "Germany", "DJ": "Djibouti", "DK": "Denmark",
    "DM": "Dominica", "DO": "Dominican Republic", "DZ": "Algeria", "EC": "Ecuador",
    "EE": "Estonia", "EG": "Egypt", "EH": "Western Sahara", "ER": "Eritrea",
    "ES": "Spain", "ET": "Ethiopia", "FI": "Finland", "FJ": "Fiji",
    "FK": "Falkland Islands", "FM": "Micronesia", "FO": "Faroe Islands", "FR": "France",
    "GA": "Gabon", "GB": "United Kingdom", "GD": "Grenada", "GE": "Georgia",
    "GF": "French Guiana", "GG": "Guernsey", "GH": "Ghana", "GI": "Gibraltar",
    "GL": "Greenland", "GM": "Gambia", "GN": "Guinea", "GP": "Guadeloupe",
    "GQ": "Equatorial Guinea", "GR": "Greece", "GS": "South Georgia", "GT": "Guatemala",
    "GU": "Guam", "GW": "Guinea-Bissau", "GY": "Guyana", "HK": "Hong Kong",
    "HM": "Heard Island", "HN": "Honduras", "HR": "Croatia", "HT": "Haiti",
    "HU": "Hungary", "ID": "Indonesia", "IE": "Ireland", "IL": "Israel",
    "IM": "Isle of Man", "IN": "India", "IO": "British Indian Ocean Territory",
    "IQ": "Iraq", "IR": "Iran", "IS": "Iceland", "IT": "Italy", "JE": "Jersey",
    "JM": "Jamaica", "JO": "Jordan", "JP": "Japan", "KE": "Kenya",
    "KG": "Kyrgyzstan", "KH": "Cambodia", "KI": "Kiribati", "KM": "Comoros",
    "KN": "Saint Kitts and Nevis", "KP": "North Korea", "KR": "South Korea",
    "KW": "Kuwait", "KY": "Cayman Islands", "KZ": "Kazakhstan", "LA": "Laos",
    "LB": "Lebanon", "LC": "Saint Lucia", "LI": "Liechtenstein", "LK": "Sri Lanka",
    "LR": "Liberia", "LS": "Lesotho", "LT": "Lithuania", "LU": "Luxembourg",
    "LV": "Latvia", "LY": "Libya", "MA": "Morocco", "MC": "Monaco",
    "MD": "Moldova", "ME": "Montenegro", "MF": "Saint Martin", "MG": "Madagascar",
    "MH": "Marshall Islands", "MK": "North Macedonia", "ML": "Mali", "MM": "Myanmar",
    "MN": "Mongolia", "MO": "Macau", "MP": "Northern Mariana Islands",
    "MQ": "Martinique", "MR": "Mauritania", "MS": "Montserrat", "MT": "Malta",
    "MU": "Mauritius", "MV": "Maldives", "MW": "Malawi", "MX": "Mexico",
    "MY": "Malaysia", "MZ": "Mozambique", "NA": "Namibia", "NC": "New Caledonia",
    "NE": "Niger", "NF": "Norfolk Island", "NG": "Nigeria", "NI": "Nicaragua",
    "NL": "Netherlands", "NO": "Norway", "NP": "Nepal", "NR": "Nauru",
    "NU": "Niue", "NZ": "New Zealand", "OM": "Oman", "PA": "Panama",
    "PE": "Peru", "PF": "French Polynesia", "PG": "Papua New Guinea",
    "PH": "Philippines", "PK": "Pakistan", "PL": "Poland",
    "PM": "Saint Pierre and Miquelon", "PN": "Pitcairn", "PR": "Puerto Rico",
    "PS": "Palestine", "PT": "Portugal", "PW": "Palau", "PY": "Paraguay",
    "QA": "Qatar", "RE": "Reunion", "RO": "Romania", "RS": "Serbia",
    "RU": "Russia", "RW": "Rwanda", "SA": "Saudi Arabia", "SB": "Solomon Islands",
    "SC": "Seychelles", "SD": "Sudan", "SE": "Sweden", "SG": "Singapore",
    "SH": "Saint Helena", "SI": "Slovenia", "SJ": "Svalbard", "SK": "Slovakia",
    "SL": "Sierra Leone", "SM": "San Marino", "SN": "Senegal", "SO": "Somalia",
    "SR": "Suriname", "SS": "South Sudan", "ST": "Sao Tome and Principe",
    "SV": "El Salvador", "SX": "Sint Maarten", "SY": "Syria", "SZ": "Eswatini",
    "TC": "Turks and Caicos Islands", "TD": "Chad",
    "TF": "French Southern Territories", "TG": "Togo", "TH": "Thailand",
    "TJ": "Tajikistan", "TK": "Tokelau", "TL": "Timor-Leste", "TM": "Turkmenistan",
    "TN": "Tunisia", "TO": "Tonga", "TR": "Turkey", "TT": "Trinidad and Tobago",
    "TV": "Tuvalu", "TW": "Taiwan", "TZ": "Tanzania", "UA": "Ukraine",
    "UG": "Uganda", "UM": "US Outlying Islands", "US": "United States",
    "UY": "Uruguay", "UZ": "Uzbekistan", "VA": "Vatican City",
    "VC": "Saint Vincent and the Grenadines", "VE": "Venezuela",
    "VG": "British Virgin Islands", "VI": "US Virgin Islands", "VN": "Vietnam",
    "VU": "Vanuatu", "WF": "Wallis and Futuna", "WS": "Samoa", "YE": "Yemen",
    "YT": "Mayotte", "ZA": "South Africa", "ZM": "Zambia", "ZW": "Zimbabwe",
}

# الگوهای استخراج دقیق IP و پورت از فرمت‌های مختلف
RE_IP_COLON_PORT = re.compile(r"(?<!\d)(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})(?!\d)")
RE_IP_CSV_PORT = re.compile(r"(?<!\d)(\d{1,3}(?:\.\d{1,3}){3}),(\d{1,5})(?=,|\s|$)")
RE_MD_TABLE = re.compile(r"\|\s*(\d{1,3}(?:\.\d{1,3}){3})\s*\|\s*(\d{1,5})\s*\|")
RE_BARE_IP = re.compile(r"(?<!\d)(\d{1,3}(?:\.\d{1,3}){3})(?!\d)")


def build_strict_ssl_context() -> ssl.SSLContext:
    """ساخت کانتکست SSL کاملاً سخت‌گیرانه (بدون پذیرش گواهی جعلی یا نامعتبر)"""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def fetch_url_sync(url: str, timeout: int = 15) -> str:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) ProxyScanner/2.0",
            "Accept": "text/plain, text/markdown, */*",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def load_cloudflare_networks() -> List[ipaddress.IPv4Network]:
    """دریافت زنده رنج IPv4 کلادفلر جهت جلوگیری از انتخاب IPهای مستقیم کلادفلر"""
    cidrs = FALLBACK_CF_CIDRS
    try:
        raw = fetch_url_sync("https://www.cloudflare.com/ips-v4", timeout=10)
        parsed = [line.strip() for line in raw.splitlines() if "/" in line]
        if len(parsed) >= 10:
            cidrs = parsed
            print(f"[CF-CIDR] Loaded {len(cidrs)} official Cloudflare IPv4 ranges live.")
    except Exception as exc:
        print(f"[CF-CIDR] Live fetch failed ({exc}); using {len(cidrs)} built-in ranges.")
    return [ipaddress.IPv4Network(c) for c in cidrs]


def is_valid_proxy_target(
    ip_str: str, port_int: int, cf_networks: List[ipaddress.IPv4Network]
) -> bool:
    """اعتبارسنجی IP عمومی، پورت معتبر و عدم تعلق به رنج مستقیم کلادفلر"""
    if not (1 <= port_int <= 65535):
        return False
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False

    if not ip_obj.is_global:
        return False

    for net in cf_networks:
        if ip_obj in net:
            return False
    return True


def extract_candidates_from_text(
    text: str, cf_networks: List[ipaddress.IPv4Network]
) -> Set[Tuple[str, int]]:
    """استخراج هوشمند IP:PORT از متن‌های Markdown، CSV و TXT"""
    found: Set[Tuple[str, int]] = set()
    for line in text.splitlines():
        if not line.strip():
            continue
        matched_ips_in_line: Set[str] = set()

        for pattern in (RE_IP_COLON_PORT, RE_IP_CSV_PORT, RE_MD_TABLE):
            for ip_str, port_str in pattern.findall(line):
                port_int = int(port_str)
                if is_valid_proxy_target(ip_str, port_int, cf_networks):
                    found.add((ip_str, port_int))
                    matched_ips_in_line.add(ip_str)

        # استخراج IPهای بدون پورت در همان خط (پورت پیش‌فرض 443)
        for ip_str in RE_BARE_IP.findall(line):
            if ip_str not in matched_ips_in_line and is_valid_proxy_target(
                ip_str, 443, cf_networks
            ):
                found.add((ip_str, 443))

    return found


def resolve_dns_pool_sync(
    host: str, port: int, cf_networks: List[ipaddress.IPv4Network]
) -> Set[Tuple[str, int]]:
    """تبدیل دامنه‌های استخر ProxyIP به لیست IPهای زنده"""
    results: Set[Tuple[str, int]] = set()
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        for info in infos:
            ip_str = info[4][0]
            if is_valid_proxy_target(ip_str, port, cf_networks):
                results.add((ip_str, port))
    except Exception:
        pass
    return results


def load_previous_winners(
    cf_networks: List[ipaddress.IPv4Network],
) -> Set[Tuple[str, int]]:
    """بارگذاری پروکسی‌های سالم اجرای قبلی برای رقابت مجدد"""
    previous: Set[Tuple[str, int]] = set()
    for path in (OUTPUT_FASTEST, OUTPUT_DETAILED):
        if not path.exists():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            items = data if isinstance(data, list) else data.get("all_top_proxies", [])
            for entry in items:
                raw_ip = entry.get("ip", "")
                if ":" in raw_ip:
                    ip_str, port_str = raw_ip.rsplit(":", 1)
                    if port_str.isdigit() and is_valid_proxy_target(
                        ip_str, int(port_str), cf_networks
                    ):
                        previous.add((ip_str, int(port_str)))
        except Exception:
            pass
    return previous


async def collect_all_candidates(
    cf_networks: List[ipaddress.IPv4Network],
) -> List[Tuple[str, int]]:
    """دریافت موازی کاندیداها از تمام منابع URL، استخرهای DNS و خروجی قبلی"""
    priority_pool = load_previous_winners(cf_networks)
    if priority_pool:
        print(f"[CACHE] Loaded {len(priority_pool)} previously verified proxies for re-check.")

    discovered: Set[Tuple[str, int]] = set()

    async def fetch_source(url: str) -> None:
        try:
            raw = await asyncio.to_thread(fetch_url_sync, url, 15)
            extracted = extract_candidates_from_text(raw, cf_networks)
            discovered.update(extracted)
            print(f"[SOURCE OK]   {len(extracted):5d} IPs <- {url}")
        except Exception as exc:
            print(f"[SOURCE SKIP] {url} ({exc})")

    async def resolve_dns(host: str, port: int) -> None:
        ips = await asyncio.to_thread(resolve_dns_pool_sync, host, port, cf_networks)
        if ips:
            priority_pool.update(ips)
            print(f"[DNS POOL]    {len(ips):5d} IPs <- {host}")

    await asyncio.gather(
        *(fetch_source(u) for u in PROXY_URL_SOURCES),
        *(resolve_dns(h, p) for h, p in PROXY_DNS_SOURCES),
    )

    # اولویت با پروکسی‌های قبلی + استخر DNS، سپس بقیه به‌صورت تصادفی تا سقف مجاز
    remaining = list(discovered - priority_pool)
    random.shuffle(remaining)

    final_list = list(priority_pool) + remaining
    if len(final_list) > MAX_CANDIDATES:
        final_list = final_list[:MAX_CANDIDATES]

    print(
        f"[TOTAL] Ready to verify {len(final_list)} unique public non-CF candidates "
        f"(total pool: {len(priority_pool | discovered)})."
    )
    return final_list


async def _close_writer(writer: Optional[asyncio.StreamWriter]) -> None:
    if writer is None:
        return
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
    except Exception:
        pass


async def _strict_https_probe(
    host: str,
    port: int,
    sni: str,
    path: str,
    ssl_ctx: ssl.SSLContext,
    timeout: float,
    expect_body: bool = True,
) -> Optional[Tuple[int, str, float, str]]:
    """
    ارسال درخواست HTTPS با اعتبارسنجی کامل SSL/TLS.
    خروجی: (status_code, body_text, latency_ms, tls_version) یا None در صورت هرگونه خطا
    """
    writer: Optional[asyncio.StreamWriter] = None
    start = time.perf_counter()
    deadline = start + timeout

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host=host,
                port=port,
                ssl=ssl_ctx,
                server_hostname=sni,
            ),
            timeout=timeout,
        )

        ssl_obj = writer.get_extra_info("ssl_object")
        tls_version = ssl_obj.version() if ssl_obj else "TLS"

        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {sni}\r\n"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")

        writer.write(request)
        await asyncio.wait_for(writer.drain(), timeout=max(0.2, deadline - time.perf_counter()))

        chunks = bytearray()
        while len(chunks) < 8192:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                break
            chunk = await asyncio.wait_for(reader.read(2048), timeout=remaining)
            if not chunk:
                break
            chunks.extend(chunk)
            # برای درخواست‌های بدون بدنه مثل 204، به محض رسیدن انتهای هدر متوقف شو
            if not expect_body and b"\r\n\r\n" in chunks:
                break

        latency_ms = (time.perf_counter() - start) * 1000.0
        raw_text = chunks.decode("utf-8", errors="ignore")
        if "\r\n\r\n" not in raw_text:
            return None

        header_part, body_part = raw_text.split("\r\n\r\n", 1)
        first_line = header_part.splitlines()[0] if header_part else ""
        parts = first_line.split(" ")
        if len(parts) < 2 or not parts[0].startswith("HTTP/") or not parts[1].isdigit():
            return None

        status_code = int(parts[1])
        return status_code, body_part, latency_ms, tls_version
    except Exception:
        return None
    finally:
        await _close_writer(writer)


async def stage1_verify_trace(
    target: Tuple[str, int],
    ssl_ctx: ssl.SSLContext,
    sem: asyncio.Semaphore,
) -> Optional[Dict]:
    """مرحله ۱: تست Strict SSL روی کلادفلر + استخراج دقیق کشور و دیتاسنتر"""
    host, port = target
    async with sem:
        res = await _strict_https_probe(
            host=host,
            port=port,
            sni="speed.cloudflare.com",
            path="/cdn-cgi/trace",
            ssl_ctx=ssl_ctx,
            timeout=TIMEOUT_STAGE1,
            expect_body=True,
        )
        if res is None:
            return None

        status, body, latency_ms, tls_version = res
        if status != 200:
            return None

        trace_data: Dict[str, str] = {}
        for line in body.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                trace_data[k.strip()] = v.strip()

        if trace_data.get("h") != "speed.cloudflare.com":
            return None

        loc = trace_data.get("loc", "").upper()
        colo = trace_data.get("colo", "").upper()
        exit_ip = trace_data.get("ip", "")

        if len(loc) != 2 or not loc.isalpha() or loc in {"XX", "T1"} or not colo or not exit_ip:
            return None

        return {
            "host": host,
            "port": port,
            "ip": f"{host}:{port}",
            "loc": loc,
            "country": COUNTRY_MAP.get(loc, loc),
            "colo": colo,
            "tls_version": tls_version,
            "stage1_ms": latency_ms,
        }


async def stage2_benchmark_stability(
    proxy: Dict,
    ssl_ctx: ssl.SSLContext,
    sem: asyncio.Semaphore,
) -> Optional[Dict]:
    """
    مرحله ۲: راستی‌آزمایی چندباره روی cp.cloudflare.com/generate_204 با Strict SSL
    محاسبه میانگین پینگ، جیتر و بررسی اختیاری Universal SNI
    """
    host = proxy["host"]
    port = proxy["port"]
    samples = [proxy["stage1_ms"]]

    async with sem:
        for _ in range(STABILITY_ROUNDS):
            res = await _strict_https_probe(
                host=host,
                port=port,
                sni="cp.cloudflare.com",
                path="/generate_204",
                ssl_ctx=ssl_ctx,
                timeout=TIMEOUT_STAGE2,
                expect_body=False,
            )
            if res is None or res[0] != 204:
                return None
            samples.append(res[2])

        # بررسی اختیاری پشتیبانی از دامنه‌های غیرکلادفلری (Universal SNI)
        universal_sni = False
        g_res = await _strict_https_probe(
            host=host,
            port=port,
            sni="www.google.com",
            path="/generate_204",
            ssl_ctx=ssl_ctx,
            timeout=2.5,
            expect_body=False,
        )
        if g_res is not None and g_res[0] in (200, 204, 301, 302):
            universal_sni = True

        if REQUIRE_UNIVERSAL_SNI and not universal_sni:
            return None

        avg_ms = round(statistics.mean(samples), 1)
        jitter_ms = round(max(samples) - min(samples), 1)

        if avg_ms > MAX_AVG_LATENCY_MS or jitter_ms > MAX_JITTER_MS:
            return None

        # امتیاز کیفیت: هرچه کمتر، سریع‌تر و پایدارتر
        score = round(avg_ms + (0.5 * jitter_ms), 1)

        return {
            "country": proxy["country"],
            "loc": proxy["loc"],
            "ip": proxy["ip"],
            "colo": proxy["colo"],
            "avg_latency_ms": avg_ms,
            "jitter_ms": jitter_ms,
            "score": score,
            "tls_version": proxy["tls_version"],
            "universal_sni": universal_sni,
        }


def write_github_summary(
    total_candidates: int,
    stage1_passed: int,
    stage2_passed: int,
    best_by_country: List[Dict],
    elapsed_sec: float,
) -> None:
    """تولید داشبورد زیبای Markdown در صفحه Summary گیت‌هاب اکشن"""
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_file:
        return

    lines = [
        "## ProxyIP Verification Report",
        "",
        f"- **Candidates Scanned:** `{total_candidates}`",
        f"- **Stage 1 Passed (Strict SSL + CF Trace):** `{stage1_passed}`",
        f"- **Stage 2 Passed (Multi-Round Stability):** `{stage2_passed}`",
        f"- **Countries Covered:** `{len(best_by_country)}`",
        f"- **Execution Time:** `{elapsed_sec:.1f}s`",
        "",
        "| Country | Proxy IP | Colo | Avg Ping | Jitter | TLS | Universal SNI |",
        "|---|---|---:|---:|---:|---|---|",
    ]
    for item in sorted(best_by_country, key=lambda x: x["score"])[:25]:
        sni_badge = "Yes" if item["universal_sni"] else "CF-Only"
        lines.append(
            f"| {item['country']} ({item['loc']}) | `{item['ip']}` | {item['colo']} | "
            f"{item['avg_latency_ms']} ms | {item['jitter_ms']} ms | "
            f"{item['tls_version']} | {sni_badge} |"
        )

    with open(summary_file, "a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


async def async_main() -> None:
    started_at = time.perf_counter()
    ssl_ctx = build_strict_ssl_context()
    cf_networks = await asyncio.to_thread(load_cloudflare_networks)

    candidates = await collect_all_candidates(cf_networks)
    if not candidates:
        print("[ERROR] No candidates collected from any source. Keeping existing files.")
        return

    # --- مرحله ۱: غربالگری سریع با Strict SSL ---
    print(f"\n[STAGE 1] Running strict TLS + CF trace check ({CONCURRENCY_STAGE1} async workers)...")
    sem1 = asyncio.Semaphore(CONCURRENCY_STAGE1)
    s1_results = await asyncio.gather(
        *(stage1_verify_trace(c, ssl_ctx, sem1) for c in candidates)
    )
    alive_stage1 = [r for r in s1_results if r is not None]
    print(f"[STAGE 1] Verified clean SSL proxies: {len(alive_stage1)} / {len(candidates)}")

    if not alive_stage1:
        print("[ERROR] Zero proxies passed Stage 1. Aborting write to protect existing data.")
        return

    # --- مرحله ۲: بنچمارک پایداری و فیلتر جیتر ---
    print(f"\n[STAGE 2] Running multi-round HTTP 204 stability benchmark ({CONCURRENCY_STAGE2} async workers)...")
    sem2 = asyncio.Semaphore(CONCURRENCY_STAGE2)
    s2_results = await asyncio.gather(
        *(stage2_benchmark_stability(p, ssl_ctx, sem2) for p in alive_stage1)
    )
    verified_proxies = [r for r in s2_results if r is not None]
    print(f"[STAGE 2] Final rock-solid proxies: {len(verified_proxies)} / {len(alive_stage1)}")

    # دسته‌بندی بر اساس کشور و انتخاب بهترین‌ها بر اساس Score
    by_country: Dict[str, List[Dict]] = {}
    for p in verified_proxies:
        by_country.setdefault(p["country"], []).append(p)

    if len(by_country) < MIN_VALID_COUNTRIES and OUTPUT_FASTEST.exists():
        print(
            f"[SAFEGUARD] Only {len(by_country)} countries found (min {MIN_VALID_COUNTRIES}). "
            "Preserving previous fastest_proxies.json."
        )
        return

    fastest_output: List[Dict] = []
    detailed_top_all: List[Dict] = []
    best_detailed_list: List[Dict] = []

    print("\n================ BEST PROXY PER COUNTRY ================")
    for country in sorted(by_country.keys()):
        ranked = sorted(by_country[country], key=lambda x: x["score"])
        best = ranked[0]
        best_detailed_list.append(best)
        detailed_top_all.extend(ranked[:TOP_PER_COUNTRY_DETAILED])

        fastest_output.append({
            "country": best["country"],
            "ip": best["ip"],
        })
        print(
            f"{country:24s} | {best['ip']:21s} | "
            f"Ping: {best['avg_latency_ms']:5.1f}ms | Jitter: {best['jitter_ms']:4.1f}ms | "
            f"Colo: {best['colo']} | {best['tls_version']}"
        )

    # ذخیره فایل اصلی (سازگار ۱۰۰٪ با نسخه قبلی)
    OUTPUT_FASTEST.write_text(
        json.dumps(fastest_output, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    # ذخیره فایل کامل با آمار، پینگ، جیتر و ۳ پروکسی برتر هر کشور
    detailed_payload = {
        "updated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "stats": {
            "candidates_scanned": len(candidates),
            "stage1_passed": len(alive_stage1),
            "stage2_passed": len(verified_proxies),
            "countries_count": len(fastest_output),
        },
        "best_per_country": best_detailed_list,
        "all_top_proxies": detailed_top_all,
    }
    OUTPUT_DETAILED.write_text(
        json.dumps(detailed_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    # ذخیره فایل متنی ساده مرتب‌شده از سریع‌ترین به کندترین
    txt_lines = [p["ip"] for p in sorted(best_detailed_list, key=lambda x: x["score"])]
    OUTPUT_TXT.write_text("\n".join(txt_lines) + "\n", encoding="utf-8")

    elapsed = time.perf_counter() - started_at
    write_github_summary(
        total_candidates=len(candidates),
        stage1_passed=len(alive_stage1),
        stage2_passed=len(verified_proxies),
        best_by_country=best_detailed_list,
        elapsed_sec=elapsed,
    )
    print(f"\n[DONE] Saved {len(fastest_output)} countries in {elapsed:.1f}s.")


if __name__ == "__main__":
    asyncio.run(async_main())
