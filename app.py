import json
import os
import re
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse, unquote, urljoin
from flask import Flask, render_template, request, jsonify
import requests
from bs4 import BeautifulSoup
from PIL import Image
from pyzbar import pyzbar

app = Flask(__name__)

# Reuse HTTP session for faster TCP/TLS handshakes
HTTP_SESSION = requests.Session()
HTTP_SESSION.headers.update({
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
})

AI_MEMORY_FILE = os.environ.get('AI_MEMORY_FILE', 'ai_knowledge.json')

SHORTENER_DOMAINS = {
    'bit.ly', 't.co', 'goo.gl', 'ow.ly', 'me-qr.com',
    'tinyurl.com', 'lnkiy.in', 'is.gd', 'buff.ly', 'cutt.ly', 'rebrand.ly'
}

TRUSTED_STORE_DOMAINS = {
    'apps.apple.com',
    'itunes.apple.com',
    'play.google.com',
    'appgallery.huawei.com',
    'appgallery.cloud.huawei.com'
}

KNOWN_BRANDS = {
    'absher': '.gov.sa',
    'nafath': '.gov.sa',
    'moe': '.gov.sa',
    'energy': '.gov.sa',
    'moh': '.gov.sa',
    'moi': '.gov.sa',
    'zatca': '.gov.sa',
    'stc': '.com.sa',
    'alrajhi': '.com.sa',
    'alahli': '.com.sa',
    'alinma': '.com.sa',
    'riyadbank': '.com.sa',
    'aramco': '.com'
}

# Local entities knowledge base (Government, Banking, Local platforms)
LOCAL_GOV_DOMAINS = {
    'absher.sa', 'my.gov.sa', 'nafath.sa', 'zatca.gov.sa',
    'moi.gov.sa', 'moh.gov.sa', 'moe.gov.sa', 'spa.gov.sa',
    'balady.gov.sa', 'qiwa.sa', 'muqeem.sa', 'hrsd.gov.sa',
    'tawakkalna.sa', 'nca.gov.sa', 'sdaia.gov.sa'
}

LOCAL_BANKING_DOMAINS = {
    'alrajhibank.com.sa', 'alahli.com', 'snb.com', 'alinma.com',
    'riyadbank.com', 'albiladbank.com', 'aljazirabank.com',
    'sab.com', 'bsf.com.sa', 'anb.com.sa', 'mada.com.sa'
}

LOCAL_ENTITIES_DOMAINS = {
    'ksu.edu.sa', 'kau.edu.sa', 'kfupm.edu.sa', 'jahez.net',
    'hungerstation.com', 'marsool.com', 'noon.com', 'amazon.sa',
    'jarir.com', 'extra.com', 'haraj.com.sa', 'elm.sa', 'thiqah.sa'
}

ATTACK_SIGNATURES = {
    'Credential Harvesting / Phishing': {
        'keywords': (
            'login', 'signin', 'sign-in', 'verify-account', 'update-kyc',
            'account-suspended', 'unlock-account', 'urgent-verify', 'password', 'otp'
        ),
        'ar_label': 'تصيد وسحب بيانات دخول (Credential Harvesting)',
        'en_label': 'Credential Harvesting / Phishing'
    },
    'Fake Reward / Scam Bait': {
        'keywords': (
            'free-gift', 'claim-reward', 'bonus', 'win-prize', 'gift-card',
            'tax-refund', 'violation-pay', 'mokhalafa', 'wallet-connect'
        ),
        'ar_label': 'استدراج احتيالي أو جوائز/مخالفات وهمية (Scam Bait)',
        'en_label': 'Scam Bait / Fraudulent Offer'
    },
    'Malicious Payload / Dropper': {
        'keywords': ('.exe', '.apk', '.scr', '.bat', '.cmd', '.vbs', '.ps1', '.msi'),
        'ar_label': 'توزيع ملفات أو برمجيات مشبوهة (Malicious Dropper)',
        'en_label': 'Suspicious File / Dropper'
    }
}

SUSPICIOUS_TLDS = {'.xyz', '.top', '.club', '.online', '.site', '.info', '.biz', '.click', '.link', '.zip', '.mov'}
DANGEROUS_FILE_EXTS = ('.exe', '.apk', '.bat', '.cmd', '.scr', '.vbs', '.ps1', '.msi', '.iso', '.zip', '.rar')
IP_PATTERN = re.compile(r'^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$')
MAX_HTML_BYTES = 150 * 1024


class SelfLearningAIEngine:
    """
    Self-learning AI module that inspects page content, classifies attack patterns
    and local entities, and updates its learned memory across scans.
    """
    def __init__(self, memory_path: str):
        self.memory_path = memory_path
        self.state = self._load_state()

    def _default_state(self):
        return {
            'total_scans': 0,
            'learned_domains': {},
            'attack_counts': {},
            'learned_keywords': {}
        }

    def _load_state(self):
        try:
            if os.path.exists(self.memory_path):
                with open(self.memory_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        base = self._default_state()
                        base.update(data)
                        return base
        except Exception:
            pass
        return self._default_state()

    def _save_state(self):
        try:
            parent_dir = os.path.dirname(self.memory_path)
            if parent_dir:
                os.makedirs(parent_dir, exist_ok=True)
            with open(self.memory_path, 'w', encoding='utf-8') as f:
                json.dump(self.state, f, ensure_ascii=False, indent=2)
        except Exception:
            # Safe fallback on read-only or ephemeral cloud environments
            pass

    def record_and_learn(self, domain: str, url: str, score: int, detected_attacks: list, entity_type: str):
        self.state['total_scans'] = int(self.state.get('total_scans', 0)) + 1

        learned_domains = self.state.setdefault('learned_domains', {})
        entry = learned_domains.get(domain, {
            'scans': 0,
            'avg_score': score,
            'entity_type': entity_type,
            'risk_label': 'safe',
            'last_seen': ''
        })
        prev_scans = int(entry.get('scans', 0))
        prev_avg = float(entry.get('avg_score', score))
        new_scans = prev_scans + 1
        new_avg = round(((prev_avg * prev_scans) + score) / new_scans, 1)

        if score >= 80:
            risk_label = 'safe'
        elif score >= 50:
            risk_label = 'suspicious'
        else:
            risk_label = 'malicious'

        entry.update({
            'scans': new_scans,
            'avg_score': new_avg,
            'entity_type': entity_type,
            'risk_label': risk_label,
            'last_url': url[:200],
            'last_seen': datetime.now(timezone.utc).isoformat()
        })
        learned_domains[domain] = entry

        attack_counts = self.state.setdefault('attack_counts', {})
        for atk in detected_attacks:
            attack_counts[atk] = int(attack_counts.get(atk, 0)) + 1

        self._save_state()
        return new_scans, new_avg


AI_ENGINE = SelfLearningAIEngine(AI_MEMORY_FILE)


def resolve_lang(explicit_lang=None) -> str:
    if explicit_lang:
        val = str(explicit_lang).strip().lower()
        if val in ('ar', 'en'):
            return val
    accept_lang = request.headers.get('Accept-Language', '').lower()
    if accept_lang.startswith('en'):
        return 'en'
    return 'ar'


def msg(lang: str, ar_text: str, en_text: str) -> str:
    return en_text if lang == 'en' else ar_text


def normalize_url(raw_url: str) -> str:
    url = raw_url.strip()
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    return url


def check_dns_resolution(hostname: str) -> bool:
    try:
        socket.getaddrinfo(hostname, None)
        return True
    except Exception:
        return False


def has_punycode(text: str) -> bool:
    return bool(re.search(r'(^|[.@/])xn--', text.lower()))


def matches_domain_set(hostname: str, domain_set: set) -> bool:
    host = (hostname or '').lower().split(':')[0]
    return any(host == d or host.endswith('.' + d) for d in domain_set)


def classify_local_entity(hostname: str) -> str:
    host = (hostname or '').lower().split(':')[0]
    if host.endswith('.gov.sa') or '.gov.' in host or matches_domain_set(host, LOCAL_GOV_DOMAINS):
        return 'government'
    if matches_domain_set(host, LOCAL_BANKING_DOMAINS):
        return 'banking'
    if host.endswith(('.edu.sa', '.org.sa', '.com.sa')) or matches_domain_set(host, LOCAL_ENTITIES_DOMAINS):
        return 'local_entity'
    if any(host == s or host.endswith('.' + s) for s in TRUSTED_STORE_DOMAINS):
        return 'app_store'
    return 'general'


def get_registered_label(hostname: str) -> str:
    parts = [p for p in hostname.split('.') if p]
    if len(parts) >= 2:
        if hostname.endswith(('.gov.sa', '.edu.sa', '.org.sa', '.com.sa', '.net.sa', '.med.sa')) and len(parts) >= 3:
            return parts[-3]
        return parts[-2]
    return hostname


def inspect_page_with_ai(url: str, domain: str, path_lower: str, query_lower: str, html_text: str, entity_type: str, lang: str = 'ar'):
    """
    AI Content & Attack Analyzer:
    Inspects URL structure + fetched page HTML to detect attack types,
    recognize local/official entities, and produce an honest AI assessment
    aligned with the actual security findings.
    """
    ai_deductions = 0
    ai_notes = []
    detected_attacks = []

    is_trusted_local = entity_type in ('government', 'banking', 'local_entity', 'app_store')
    combined_url = f"{domain}{path_lower}?{query_lower}".lower()

    # 1. Check attack signatures across URL & page content
    lower_html = html_text.lower() if html_text else ''
    for atk_key, spec in ATTACK_SIGNATURES.items():
        matched = [kw for kw in spec['keywords'] if kw in combined_url]
        if not matched and lower_html:
            matched = [kw for kw in spec['keywords'] if kw in lower_html and len(kw) >= 6]

        if matched and not is_trusted_local:
            detected_attacks.append(atk_key)
            ai_deductions += 20
            label = spec['en_label'] if lang == 'en' else spec['ar_label']
            ai_notes.append(msg(
                lang,
                f"الذكاء الاصطناعي — رصد نمط هجوم محتمل ({label}): ظهرت مؤشرات مرتبطة بـ ({', '.join(matched[:3])}).",
                f"AI Threat Detection ({label}): Indicators matching ({', '.join(matched[:3])}) were observed."
            ))

    # 2. Page DOM/content inspection after fetching the site
    external_links_count = 0
    has_login_form = False
    page_title = ''
    if html_text:
        soup = BeautifulSoup(html_text, 'html.parser')
        title_tag = soup.find('title')
        if title_tag and title_tag.string:
            page_title = title_tag.string.strip()[:80]

        has_password_input = bool(soup.find('input', {'type': 'password'}))
        has_otp_cue = ('otp' in lower_html or 'رمز التحقق' in html_text or 'verification code' in lower_html)
        if has_password_input and has_otp_cue and not is_trusted_local:
            if 'Credential Harvesting / Phishing' not in detected_attacks:
                detected_attacks.append('Credential Harvesting / Phishing')
            ai_deductions += 20
            ai_notes.append(msg(
                lang,
                "الذكاء الاصطناعي — تحليل محتوى الصفحة: الصفحة تحتوي على حقول دخول ورموز تحقق خارج نطاق محلي/رسمي معروف.",
                "AI Page Inspection: The fetched page combines login/password fields with verification cues outside a known local/official domain."
            ))

        for link_tag in soup.find_all('a', href=True):
            href = link_tag['href'].strip()
            abs_href = urljoin(url, href)
            link_host = urlparse(abs_href).netloc.lower().split(':')[0]
            if link_host and link_host != domain and not link_host.endswith('.' + domain):
                external_links_count += 1

        if external_links_count >= 25 and not is_trusted_local:
            ai_deductions += 10
            ai_notes.append(msg(
                lang,
                f"الذكاء الاصطناعي — روابط خارجية كثيرة: تم رصد {external_links_count} رابطاً خارجياً داخل محتوى الصفحة.",
                f"AI Page Inspection: Detected {external_links_count} external links inside the page content."
            ))

    # 3. Local entity recognition note
    entity_names = {
        'government': ('جهة حكومية محلية', 'Local Government Entity'),
        'banking': ('جهة بنكية/مالية محلية', 'Local Banking/Financial Entity'),
        'local_entity': ('جهة محلية معتمدة', 'Recognized Local Entity'),
        'app_store': ('متجر تطبيقات رسمي', 'Official App Store'),
        'general': ('نطاق عام', 'General Domain')
    }
    ent_ar, ent_en = entity_names.get(entity_type, entity_names['general'])

    if html_text:
        title_info_ar = f" (العنوان: {page_title})" if page_title else ""
        title_info_en = f" (Title: {page_title})" if page_title else ""
        ai_notes.append(msg(
            lang,
            f"الذكاء الاصطناعي — فحص الموقع وتصنيف الجهة: تم الدخول وفحص محتوى الصفحة؛ التصنيف: {ent_ar}{title_info_ar}.",
            f"AI Site Inspection & Entity Classification: Fetched and inspected page content; Category: {ent_en}{title_info_en}."
        ))
    else:
        ai_notes.append(msg(
            lang,
            f"الذكاء الاصطناعي — تصنيف الجهة: التصنيف الحالي للرابط هو ({ent_ar}).",
            f"AI Entity Classification: Current entity classification is ({ent_en})."
        ))

    return ai_deductions, ai_notes, detected_attacks


def analyze_html_sandbox(html_content: str, final_domain: str, entity_type: str, lang: str = 'ar'):
    """
    Fast Stateless HTML Sandbox:
    Inspects HTML statically via BeautifulSoup without executing scripts.
    """
    deductions = 0
    findings = []
    soup = BeautifulSoup(html_content, 'html.parser')
    is_official = entity_type in ('government', 'banking', 'local_entity', 'app_store') or final_domain.endswith(('.edu.sa', '.org.sa', '.com.sa'))

    # 1. Password fields on non-official domains
    if soup.find('input', {'type': 'password'}) and not is_official:
        deductions += 25
        findings.append(msg(
            lang,
            "حقل كلمة مرور على نطاق عام: الصفحة تطلب كلمة مرور خارج نطاق رسمي معروف؛ لا تدخل بيانات حساسة إلا بعد التحقق من مصدر الرابط.",
            "Password field on generic domain: This page requests a password outside a verified official domain; avoid entering credentials unless trusted."
        ))

    # 2. Forms submitting to a different external domain
    for form in soup.find_all('form'):
        action = form.get('action', '').strip()
        if action.startswith(('http://', 'https://')):
            action_domain = urlparse(action).netloc.lower().split(':')[0]
            if action_domain and action_domain != final_domain and not action_domain.endswith('.' + final_domain):
                deductions += 35
                findings.append(msg(
                    lang,
                    f"إرسال بيانات لنطاق خارجي ({action_domain}): النموذج يرسل المدخلات لخادم مختلف عن نطاق الصفحة؛ تجنب إدخال أي بيانات هنا.",
                    f"External form submission ({action_domain}): Form data is sent to a different external domain; do not submit sensitive details."
                ))
                break

    # 3. Hidden iframes
    for iframe in soup.find_all('iframe'):
        style = iframe.get('style', '').replace(' ', '').lower()
        if 'display:none' in style or 'visibility:hidden' in style or iframe.get('width') == '0' or iframe.get('height') == '0':
            deductions += 25
            findings.append(msg(
                lang,
                "إطار مخفي (Hidden Iframe): توجد نافذة مضمنة مخفية داخل الصفحة قد تُستخدم للتحميل أو التتبع الخفي.",
                "Hidden Iframe detected: An invisible embedded frame was found in the page structure."
            ))
            break

    # 4. Obfuscated inline scripts
    for script in soup.find_all('script'):
        script_text = script.string or ''
        if any(pattern in script_text for pattern in ('eval(atob(', 'String.fromCharCode(', 'unescape(')):
            deductions += 25
            findings.append(msg(
                lang,
                "كود جافا سكريبت مموه: الصفحة تحتوي على دوال فك تشفير/تمويه شائعة في إخفاء السلوك البرمجي.",
                "Obfuscated JavaScript detected: The page contains encoding/obfuscation patterns often used to conceal script behavior."
            ))
            break

    # 5. Meta refresh auto-redirect
    meta_refresh = soup.find('meta', attrs={'http-equiv': re.compile(r'^refresh$', re.I)})
    if meta_refresh and 'url=' in meta_refresh.get('content', '').lower():
        deductions += 20
        findings.append(msg(
            lang,
            "إعادة توجيه تلقائية (Meta Refresh): الصفحة تحوّل المستخدم تلقائياً إلى وجهة أخرى.",
            "Automatic Meta Refresh redirect: The page automatically redirects visitors to another destination."
        ))

    return deductions, findings


def evaluate_url_nca(raw_url: str, lang: str = 'ar'):
    """
    Integrated Multi-Layer Risk Scoring + Page Inspection + Self-Learning AI.
    """
    score = 100
    warnings = []

    url = normalize_url(raw_url)
    decoded_url = unquote(url)
    parsed = urlparse(url)
    domain = parsed.netloc.lower().split(':')[0]
    path_lower = parsed.path.lower()
    query_lower = parsed.query.lower()

    if not domain or '.' not in domain:
        return (
            0,
            msg(lang, "رابط غير صالح", "Invalid URL"),
            [msg(lang, "صيغة الرابط غير صحيحة؛ تأكد من كتابة اسم النطاق بشكل صحيح.", "Invalid URL format; please check the domain name.")],
            url,
            msg(lang, "لم يتم الفحص", "Not scanned")
        )

    is_ip = bool(IP_PATTERN.match(domain))
    source_entity = classify_local_entity(domain)
    is_trusted_source = source_entity in ('government', 'banking', 'local_entity', 'app_store')

    # 1. Lexical & structural checks
    if path_lower.endswith(DANGEROUS_FILE_EXTS):
        score -= 40
        warnings.append(msg(
            lang,
            "ملف قابل للتنفيذ أو مضغوط مباشرة: لا تشغّل الملف بعد تحميله إلا إذا كنت واثقاً تماماً من مصدره.",
            "Direct executable or archive file: Do not run downloaded files unless you completely trust the source."
        ))

    if '@' in decoded_url:
        score -= 35
        warnings.append(msg(
            lang,
            "وجود رمز (@) في الرابط: يُستخدم أحياناً للتمويه وإيهام المستخدم بنطاق مختلف عن الوجهة الفعلية.",
            "Deceptive '@' symbol in URL: Often used to obscure the actual destination domain."
        ))

    if has_punycode(decoded_url):
        score -= 35
        warnings.append(msg(
            lang,
            "ترميز Punycode (xn--): قد يُستخدم لتقليد حروف متشابهة بصرياً؛ تحقق من عنوان الموقع يدوياً.",
            "Punycode encoding (xn--): May be used for homograph domain spoofing; verify the domain carefully."
        ))

    if is_ip:
        score -= 40
        warnings.append(msg(
            lang,
            "عنوان IP مباشر بدل اسم نطاق: الروابط المباشرة بأرقام IP شائعة في الصفحات غير الموثوقة أو المؤقتة.",
            "Direct IP address used instead of a domain name: Frequently associated with untrusted or temporary hosts."
        ))
    elif domain.count('.') >= 3 and not domain.endswith('.sa') and not is_trusted_source:
        score -= 15
        warnings.append(msg(
            lang,
            "نطاقات فرعية متعددة: كثرة النطاقات الفرعية قد تُستخدم لإخفاء النطاق الأساسي.",
            "Multiple subdomains detected: Excessive subdomains may be used to mask the primary domain."
        ))

    if not is_ip and not is_trusted_source and any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score -= 20
        warnings.append(msg(
            lang,
            "امتداد نطاق عالي المخاطر: هذا الامتداد يظهر بكثرة في الروابط المشبوهة؛ تعامل مع محتواه بحذر.",
            "High-risk top-level domain (TLD): This domain extension is commonly abused in suspicious campaigns."
        ))

    # 2. Brand impersonation check
    if not is_ip and not is_trusted_source:
        reg_label = get_registered_label(domain)
        for brand, expected_suffix in KNOWN_BRANDS.items():
            if brand in reg_label and not domain.endswith(expected_suffix):
                score -= 45
                warnings.append(msg(
                    lang,
                    f"احتمال انتحال جهة ({brand}): النطاق لا ينتهي بالامتداد المتوقع ({expected_suffix})؛ افتح الموقع الرسمي مباشرة من المتصفح.",
                    f"Potential brand impersonation ({brand}): Domain does not end with the official suffix ({expected_suffix})."
                ))

    # 3. Shortener check
    is_shortener = any(domain == s or domain.endswith('.' + s) for s in SHORTENER_DOMAINS)
    if is_shortener:
        score -= 15
        warnings.append(msg(
            lang,
            "رابط مختصر: الوجهة النهائية مخفية خلف خدمة اختصار؛ تأكد من موثوقية مرسل الرابط.",
            "Shortened URL: The final destination is hidden behind a URL shortener; verify the sender."
        ))

    # 4. DNS check
    if not check_dns_resolution(domain):
        score -= 35
        warnings.append(msg(
            lang,
            "تعذر حل اسم النطاق عبر DNS: النطاق قد يكون غير مسجل أو معطلاً أو كُتب بشكل خاطئ.",
            "DNS resolution failed: The domain may be unregistered, inactive, or mistyped."
        ))
        score = max(0, min(100, score))
        AI_ENGINE.record_and_learn(domain, url, score, ['DNS Unreachable'], source_entity)
        status = (
            msg(lang, "الموقع خطير ومشبوه جداً", "The website is dangerous and highly suspicious")
            if score < 50
            else msg(lang, "الموقع مشبوه ويحتاج الحذر", "The website is suspicious; proceed with caution")
        )
        return score, status, warnings, url, msg(lang, "تعذر الوصول (DNS)", "Unreachable (DNS)")

    if url.startswith('http://'):
        score -= 35
        warnings.append(msg(
            lang,
            "اتصال غير مشفر (HTTP): البيانات المرسلة لا تمر عبر HTTPS؛ لا تدخل كلمات مرور أو بيانات بنكية.",
            "Unencrypted HTTP connection: Traffic is not protected by HTTPS; never enter passwords or sensitive data."
        ))

    # 5. Fetch site, trace redirects, and run HTML Sandbox
    redirect_info = msg(lang, "مباشر (لا توجد إعادة توجيه)", "Direct (No redirects)")
    final_url = url
    final_domain = domain
    html_text = ''

    try:
        with HTTP_SESSION.get(url, timeout=(1.5, 2.0), allow_redirects=True, stream=True) as response:
            final_url = response.url
            final_domain = urlparse(final_url).netloc.lower().split(':')[0]

            if len(response.history) > 0:
                redirect_info = msg(
                    lang,
                    f"تم التتبع عبر {len(response.history)} قفزة إلى: {final_domain}",
                    f"Traced across {len(response.history)} hop(s) to: {final_domain}"
                )
                dest_entity = classify_local_entity(final_domain)
                is_dest_trusted = dest_entity in ('government', 'banking', 'local_entity', 'app_store')
                if (
                    not is_shortener
                    and not is_trusted_source
                    and not is_dest_trusted
                    and final_domain != domain
                    and not final_domain.endswith('.' + domain)
                ):
                    score -= 20
                    warnings.append(msg(
                        lang,
                        f"تغيير النطاق بعد التوجيه: انتقل الرابط من ({domain}) إلى ({final_domain})؛ راجع الوجهة النهائية قبل التفاعل.",
                        f"Cross-domain redirect detected: Redirected from ({domain}) to ({final_domain}); verify the final destination."
                    ))

            content_type = response.headers.get('Content-Type', '')
            if 'text/html' in content_type.lower():
                raw_html = response.raw.read(MAX_HTML_BYTES, decode_content=True)
                html_text = raw_html.decode(response.encoding or 'utf-8', errors='ignore')
                final_entity = classify_local_entity(final_domain)
                sandbox_deductions, sandbox_findings = analyze_html_sandbox(html_text, final_domain, final_entity, lang)
                score -= sandbox_deductions
                warnings.extend(sandbox_findings)

    except requests.exceptions.SSLError:
        if not is_ip and url.startswith('https://'):
            score -= 25
            warnings.append(msg(
                lang,
                "مشكلة في شهادة SSL/TLS: تعذر التحقق من شهادة الأمان للخادم؛ يُنصح بعدم متابعة العمليات الحساسة.",
                "SSL/TLS certificate issue: Unable to verify the server's security certificate."
            ))
    except requests.exceptions.RequestException:
        pass

    final_entity = classify_local_entity(final_domain)
    ai_deductions, ai_notes, detected_attacks = inspect_page_with_ai(
        final_url, final_domain, path_lower, query_lower, html_text, final_entity, lang
    )
    score -= ai_deductions
    warnings.extend(ai_notes)

    score = max(0, min(100, score))

    scans_count, avg_score = AI_ENGINE.record_and_learn(final_domain, final_url, score, detected_attacks, final_entity)
    warnings.append(msg(
        lang,
        f"الذكاء الاصطناعي — التعلم الذاتي: تم تحديث سجل النطاق ({scans_count} فحص، متوسط الأمان {avg_score}%؛ إجمالي فحوصات النظام {AI_ENGINE.state['total_scans']}).",
        f"AI Self-Learning: Updated domain memory ({scans_count} scan(s), avg score {avg_score}%; total system scans {AI_ENGINE.state['total_scans']})."
    ))

    if score >= 80:
        status = msg(lang, "الموقع يبدو آمن", "The website appears safe")
    elif score >= 50:
        status = msg(lang, "الموقع مشبوه ويحتاج الحذر", "The website is suspicious; proceed with caution")
    else:
        status = msg(lang, "الموقع خطير ومشبوه جداً", "The website is dangerous and highly suspicious")

    return score, status, warnings, final_url, redirect_info


@app.route('/')
def home():
    return render_template('index.html')


@app.route('/scan', methods=['POST'])
def scan():
    data = request.get_json(silent=True) or {}
    lang = resolve_lang(data.get('lang'))

    if 'url' not in data:
        return jsonify({'error': msg(lang, 'الرجاء إرسال الرابط بشكل صحيح', 'Please provide a valid URL')}), 400

    raw_url = str(data.get('url', '')).strip()
    if not raw_url:
        return jsonify({'error': msg(lang, 'حقل الرابط فارغ', 'URL field is empty')}), 400

    score, status, warnings, final_url, redirect_info = evaluate_url_nca(raw_url, lang)

    return jsonify({
        'url': final_url,
        'score': score,
        'status': status,
        'warnings': warnings,
        'redirect_info': redirect_info
    })


@app.route('/scan-qr', methods=['POST'])
def scan_qr():
    lang = resolve_lang(request.form.get('lang'))

    if 'file' not in request.files:
        return jsonify({'error': msg(lang, 'لم يتم إرفاق صورة الباركود', 'No QR image attached')}), 400

    file = request.files['file']
    if not file or file.filename == '':
        return jsonify({'error': msg(lang, 'لم يتم اختيار ملف صالح', 'No valid file selected')}), 400

    try:
        with Image.open(file.stream) as image:
            rgb_image = image.convert('RGB')
            decoded_objects = pyzbar.decode(rgb_image)

        if not decoded_objects:
            return jsonify({'error': msg(lang, 'تعذر قراءة رمز QR من الصورة المرفوعة', 'Could not decode QR code from the uploaded image')}), 400

        extracted_url = decoded_objects[0].data.decode('utf-8').strip()
        score, status, warnings, final_url, redirect_info = evaluate_url_nca(extracted_url, lang)

        return jsonify({
            'success': True,
            'extracted_url': final_url,
            'score': score,
            'status': status,
            'warnings': warnings,
            'redirect_info': redirect_info
        })
    except Exception as e:
        return jsonify({'error': msg(lang, f'خطأ في معالجة الصورة: {str(e)}', f'Error processing image: {str(e)}')}), 500


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)
