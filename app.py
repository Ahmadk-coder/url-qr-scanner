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

TRUSTED_GLOBAL_DOMAINS = {
    'youtube.com',
    'youtu.be',
    'google.com',
    'github.com',
    'microsoft.com'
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
        'ar_label': 'تصيد وسحب بيانات دخول',
        'en_label': 'Credential Harvesting / Phishing'
    },
    'Fake Reward / Scam Bait': {
        'keywords': (
            'free-gift', 'claim-reward', 'bonus', 'win-prize', 'gift-card',
            'tax-refund', 'violation-pay', 'mokhalafa', 'wallet-connect'
        ),
        'ar_label': 'استدراج أو عروض وهمية',
        'en_label': 'Scam Bait / Fraudulent Offer'
    },
    'Malicious Payload / Dropper': {
        'keywords': ('.exe', '.apk', '.scr', '.bat', '.cmd', '.vbs', '.ps1', '.msi'),
        'ar_label': 'تحميل ملفات مشبوهة',
        'en_label': 'Suspicious File / Dropper'
    }
}

SUSPICIOUS_TLDS = {'.xyz', '.top', '.club', '.online', '.site', '.info', '.biz', '.click', '.link', '.zip', '.mov'}
DANGEROUS_FILE_EXTS = ('.exe', '.apk', '.bat', '.cmd', '.scr', '.vbs', '.ps1', '.msi', '.iso', '.zip', '.rar')
IP_PATTERN = re.compile(r'^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$')
MAX_HTML_BYTES = 150 * 1024


class SelfLearningAIEngine:
    """
    Background self-learning memory across scans.
    """
    def __init__(self, memory_path: str):
        self.memory_path = memory_path
        self.state = self._load_state()

    def _default_state(self):
        return {
            'total_scans': 0,
            'learned_domains': {},
            'attack_counts': {}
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
    if matches_domain_set(host, TRUSTED_GLOBAL_DOMAINS):
        return 'trusted_platform'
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
    Inspects URL & fetched page content for attack patterns and entity cues
    without adding noisy wording to the UI.
    """
    ai_deductions = 0
    ai_notes = []
    detected_attacks = []

    is_trusted_local = entity_type in ('government', 'banking', 'local_entity', 'app_store', 'trusted_platform')
    combined_url = f"{domain}{path_lower}?{query_lower}".lower()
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
                f"مؤشر ({label}): الرابط أو الصفحة تحتوي على كلمات شائعة في الاستدراج أو التصيد؛ تحقق من مصدر الرابط.",
                f"Threat indicator ({label}): URL or page contains common phishing/scam terms; verify the source."
            ))

    if html_text and not is_trusted_local:
        soup = BeautifulSoup(html_text, 'html.parser')
        has_password_input = bool(soup.find('input', {'type': 'password'}))
        has_otp_cue = ('otp' in lower_html or 'رمز التحقق' in html_text or 'verification code' in lower_html)
        if has_password_input and has_otp_cue:
            if 'Credential Harvesting / Phishing' not in detected_attacks:
                detected_attacks.append('Credential Harvesting / Phishing')
            ai_deductions += 20
            ai_notes.append(msg(
                lang,
                "طلب بيانات دخول ورمز تحقق: الصفحة تطلب بيانات حساسة خارج جهة رسمية أو محلية معروفة.",
                "Credential and verification prompt: Page asks for sensitive login/OTP data outside a known official or local site."
            ))

        external_links_count = 0
        for link_tag in soup.find_all('a', href=True):
            abs_href = urljoin(url, link_tag['href'].strip())
            link_host = urlparse(abs_href).netloc.lower().split(':')[0]
            if link_host and link_host != domain and not link_host.endswith('.' + domain):
                external_links_count += 1

        if external_links_count >= 25:
            ai_deductions += 10
            ai_notes.append(msg(
                lang,
                f"روابط خارجية كثيرة ({external_links_count}): الصفحة تحتوي على عدد كبير من الروابط الخارجية.",
                f"Many external links ({external_links_count}): Page contains a high number of external links."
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
    is_official = (
        entity_type in ('government', 'banking', 'local_entity', 'app_store', 'trusted_platform')
        or final_domain.endswith(('.edu.sa', '.org.sa', '.com.sa'))
    )

    if soup.find('input', {'type': 'password'}) and not is_official:
        deductions += 25
        findings.append(msg(
            lang,
            "حقل كلمة مرور على نطاق عام: لا تدخل بيانات حساسة إلا بعد التحقق من مصدر الرابط.",
            "Password field on generic domain: Avoid entering sensitive credentials unless the source is verified."
        ))

    for form in soup.find_all('form'):
        action = form.get('action', '').strip()
        if action.startswith(('http://', 'https://')):
            action_domain = urlparse(action).netloc.lower().split(':')[0]
            if action_domain and action_domain != final_domain and not action_domain.endswith('.' + final_domain):
                deductions += 35
                findings.append(msg(
                    lang,
                    f"إرسال بيانات لنطاق خارجي ({action_domain}): النموذج يرسل البيانات لخادم مختلف عن نطاق الصفحة.",
                    f"External form submission ({action_domain}): Form sends data to a different domain."
                ))
                break

    for iframe in soup.find_all('iframe'):
        style = iframe.get('style', '').replace(' ', '').lower()
        if 'display:none' in style or 'visibility:hidden' in style or iframe.get('width') == '0' or iframe.get('height') == '0':
            deductions += 25
            findings.append(msg(
                lang,
                "إطار مخفي داخل الصفحة: قد يُستخدم للتحميل أو التتبع الخفي.",
                "Hidden iframe detected: May be used for hidden loading or tracking."
            ))
            break

    for script in soup.find_all('script'):
        script_text = script.string or ''
        if any(pattern in script_text for pattern in ('eval(atob(', 'String.fromCharCode(', 'unescape(')):
            deductions += 25
            findings.append(msg(
                lang,
                "كود برمجي مموه في الصفحة: يحتوي على أنماط إخفاء شائعة في الروابط المشبوهة.",
                "Obfuscated script detected: Contains encoding patterns common in suspicious pages."
            ))
            break

    meta_refresh = soup.find('meta', attrs={'http-equiv': re.compile(r'^refresh$', re.I)})
    if meta_refresh and 'url=' in meta_refresh.get('content', '').lower():
        deductions += 20
        findings.append(msg(
            lang,
            "إعادة توجيه تلقائية: الصفحة تحوّلك تلقائياً إلى رابط آخر.",
            "Automatic redirect: The page redirects automatically to another destination."
        ))

    return deductions, findings


def evaluate_url_nca(raw_url: str, lang: str = 'ar'):
    """
    Multi-Layer Risk Scoring + Page Inspection + Background Self-Learning.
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
    is_trusted_source = source_entity in ('government', 'banking', 'local_entity', 'app_store', 'trusted_platform')

    if path_lower.endswith(DANGEROUS_FILE_EXTS):
        score -= 40
        warnings.append(msg(
            lang,
            "ملف قابل للتنفيذ أو مضغوط مباشرة: لا تشغّل الملف إلا إذا كنت واثقاً من مصدره.",
            "Direct executable or archive file: Do not run unless you trust the source."
        ))

    if '@' in decoded_url:
        score -= 35
        warnings.append(msg(
            lang,
            "وجود رمز (@) في الرابط: يُستخدم أحياناً للتمويه وإخفاء الوجهة الفعلية.",
            "Deceptive '@' symbol in URL: Often used to mask the real destination."
        ))

    if has_punycode(decoded_url):
        score -= 35
        warnings.append(msg(
            lang,
            "ترميز Punycode (xn--): قد يُستخدم لتقليد حروف متشابهة بصرياً.",
            "Punycode encoding (xn--): May be used for lookalike domains."
        ))

    if is_ip:
        score -= 40
        warnings.append(msg(
            lang,
            "عنوان IP مباشر بدل اسم نطاق: شائع في الصفحات غير الموثوقة أو المؤقتة.",
            "Direct IP address instead of a domain name: Common in untrusted or temporary hosts."
        ))
    elif domain.count('.') >= 3 and not domain.endswith('.sa') and not is_trusted_source:
        score -= 15
        warnings.append(msg(
            lang,
            "نطاقات فرعية متعددة: قد تُستخدم لإخفاء النطاق الأساسي.",
            "Multiple subdomains: May be used to mask the main domain."
        ))

    if not is_ip and not is_trusted_source and any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score -= 20
        warnings.append(msg(
            lang,
            "امتداد نطاق عالي المخاطر: يظهر بكثرة في الروابط المشبوهة.",
            "High-risk domain extension: Commonly seen in suspicious links."
        ))

    if not is_ip and not is_trusted_source:
        reg_label = get_registered_label(domain)
        for brand, expected_suffix in KNOWN_BRANDS.items():
            if brand in reg_label and not domain.endswith(expected_suffix):
                score -= 45
                warnings.append(msg(
                    lang,
                    f"احتمال انتحال جهة ({brand}): النطاق لا ينتهي بالامتداد المتوقع ({expected_suffix}).",
                    f"Possible brand impersonation ({brand}): Domain does not end with ({expected_suffix})."
                ))

    is_shortener = any(domain == s or domain.endswith('.' + s) for s in SHORTENER_DOMAINS)
    if is_shortener:
        score -= 15
        warnings.append(msg(
            lang,
            "رابط مختصر: الوجهة النهائية مخفية خلف رابط مختصر.",
            "Shortened URL: Final destination is hidden behind a shortener."
        ))

    if not check_dns_resolution(domain):
        score -= 35
        warnings.append(msg(
            lang,
            "تعذر الوصول للنطاق (DNS): النطاق قد يكون غير مسجل أو مكتوباً بشكل خاطئ.",
            "DNS lookup failed: Domain may be unregistered or mistyped."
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
            "اتصال غير مشفر (HTTP): لا تدخل كلمات مرور أو بيانات حساسة.",
            "Unencrypted HTTP connection: Do not enter passwords or sensitive data."
        ))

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
                is_dest_trusted = dest_entity in ('government', 'banking', 'local_entity', 'app_store', 'trusted_platform')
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
                        f"تغيير النطاق بعد التوجيه: انتقل من ({domain}) إلى ({final_domain}).",
                        f"Redirected to another domain: Moved from ({domain}) to ({final_domain})."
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
                "مشكلة في شهادة الأمان (SSL): يُنصح بعدم متابعة العمليات الحساسة.",
                "SSL certificate issue: Avoid proceeding with sensitive actions."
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
    AI_ENGINE.record_and_learn(final_domain, final_url, score, detected_attacks, final_entity)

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
