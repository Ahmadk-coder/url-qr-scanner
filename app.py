import os
import re
import socket
from urllib.parse import urlparse, unquote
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

# AI Knowledge Base: Gov, Banking, Local, and Phishing/Fraud patterns
AI_GOV_DOMAINS = {
    'absher.sa', 'my.gov.sa', 'nafath.sa', 'zatca.gov.sa',
    'moi.gov.sa', 'moh.gov.sa', 'moe.gov.sa', 'spa.gov.sa',
    'balady.gov.sa', 'qiwa.sa', 'muqeem.sa', 'hrsd.gov.sa'
}

AI_BANKING_DOMAINS = {
    'alrajhibank.com.sa', 'alahli.com', 'snb.com', 'alinma.com',
    'riyadbank.com', 'albiladbank.com', 'aljazirabank.com',
    'sab.com', 'bsf.com.sa', 'anb.com.sa', 'mada.com.sa', 'apple.com'
}

AI_LOCAL_DOMAINS = {
    'ksu.edu.sa', 'kau.edu.sa', 'kfupm.edu.sa', 'jahez.net',
    'hungerstation.com', 'marsool.com', 'noon.com', 'amazon.sa',
    'jarir.com', 'extra.com', 'haraj.com.sa'
}

AI_PHISHING_KEYWORDS = {
    'free-gift', 'claim-reward', 'bonus', 'wallet-connect', 'verify-account',
    'update-kyc', 'account-suspended', 'unlock-account', 'urgent-verify',
    'win-prize', 'gift-card', 'tax-refund', 'violation-pay', 'mokhalafa'
}

AI_KNOWN_PHISHING_URLS = set()

SUSPICIOUS_TLDS = {'.xyz', '.top', '.club', '.online', '.site', '.info', '.biz', '.click', '.link', '.zip', '.mov'}
DANGEROUS_FILE_EXTS = ('.exe', '.apk', '.bat', '.cmd', '.scr', '.vbs', '.ps1', '.msi', '.iso', '.zip', '.rar')
IP_PATTERN = re.compile(r'^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$')
MAX_HTML_BYTES = 150 * 1024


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


def is_gov_domain(hostname: str) -> bool:
    host = (hostname or '').lower().split(':')[0]
    return host.endswith('.gov.sa') or '.gov.' in host or matches_domain_set(host, AI_GOV_DOMAINS)


def is_trusted_store_domain(hostname: str) -> bool:
    host = (hostname or '').lower().split(':')[0]
    return any(host == s or host.endswith('.' + s) for s in TRUSTED_STORE_DOMAINS)


def is_trusted_banking_domain(hostname: str) -> bool:
    return matches_domain_set(hostname, AI_BANKING_DOMAINS)


def is_trusted_local_domain(hostname: str) -> bool:
    host = (hostname or '').lower().split(':')[0]
    return host.endswith('.edu.sa') or host.endswith('.org.sa') or matches_domain_set(host, AI_LOCAL_DOMAINS)


def get_registered_label(hostname: str) -> str:
    parts = [p for p in hostname.split('.') if p]
    if len(parts) >= 2:
        if hostname.endswith(('.gov.sa', '.edu.sa', '.org.sa', '.com.sa', '.net.sa', '.med.sa')) and len(parts) >= 3:
            return parts[-3]
        return parts[-2]
    return hostname


def evaluate_ai_risk(url: str, domain: str, path_lower: str, html_text: str = '', lang: str = 'ar'):
    """
    Integrated AI Risk Layer:
    Works alongside structural heuristics, redirect tracing, and HTML sandbox.
    Provides a clear AI assessment score (0-100) and deduction/status notes.
    """
    ai_deductions = 0
    ai_notes = []

    normalized_lower = url.lower().strip()
    is_gov = is_gov_domain(domain)
    is_bank = is_trusted_banking_domain(domain)
    is_local = is_trusted_local_domain(domain)
    is_store = is_trusted_store_domain(domain)
    is_trusted = is_gov or is_bank or is_local or is_store

    # 1. Explicit fraud/phishing URLs list
    if normalized_lower in AI_KNOWN_PHISHING_URLS or domain in AI_KNOWN_PHISHING_URLS:
        ai_deductions += 60
        ai_notes.append(msg(
            lang,
            "تصنيف ذكاء اصطناعي (احتيال معروف): هذا الرابط أو النطاق مصنف ضمن قائمة الروابط الاحتيالية المسجلة.",
            "AI classification (Known fraud): This URL or domain matches recorded fraudulent/phishing patterns."
        ))

    # 2. Phishing/fraud keywords in URL path or query
    combined_url = f"{domain}{path_lower}".lower()
    matched_fraud_terms = [kw for kw in AI_PHISHING_KEYWORDS if kw in combined_url]
    if matched_fraud_terms and not is_trusted:
        ai_deductions += 25
        ai_notes.append(msg(
            lang,
            f"مؤشر ذكاء اصطناعي (نمط احتيالي): رصد عبارات شائعة في صفحات الاستدراج ({', '.join(matched_fraud_terms[:3])})؛ تأكد من مصدر الرابط.",
            f"AI indicator (Fraud pattern): Detected common phishing terms ({', '.join(matched_fraud_terms[:3])}); verify the source."
        ))

    # 3. Sensitive credential + OTP prompts outside official sites
    if html_text and not is_trusted:
        lower_html = html_text.lower()
        asks_password = ('type="password"' in lower_html or "type='password'" in lower_html or 'كلمة المرور' in html_text)
        asks_otp = ('otp' in lower_html or 'رمز التحقق' in html_text or 'verification code' in lower_html)
        if asks_password and asks_otp:
            ai_deductions += 25
            ai_notes.append(msg(
                lang,
                "مؤشر ذكاء اصطناعي (سحب بيانات حساسة): الصفحة تجمع بين طلب كلمة المرور ورمز التحقق خارج جهة موثوقة.",
                "AI indicator (Credential harvest): Page combines password and verification code prompts outside a trusted domain."
            ))

    ai_score = max(0, min(100, 100 - ai_deductions))

    # Clear positive AI assessment when no fraud signals are triggered
    if ai_deductions == 0:
        if is_gov:
            ai_notes.append(msg(
                lang,
                "الذكاء الاصطناعي (100%): النطاق حكومي معتمد وتقييمه قوي وكويس ولا توجد مؤشرات احتيال.",
                "AI assessment (100%): Verified government domain rated strong and clean with no fraud indicators."
            ))
        elif is_bank:
            ai_notes.append(msg(
                lang,
                "الذكاء الاصطناعي (100%): النطاق بنكي/مالي معتمد وتقييمه قوي وكويس ولا توجد مؤشرات احتيال.",
                "AI assessment (100%): Verified banking/financial domain rated strong and clean with no fraud indicators."
            ))
        elif is_local:
            ai_notes.append(msg(
                lang,
                "الذكاء الاصطناعي (100%): النطاق محلي معتمد وتقييمه قوي وكويس ولا توجد مؤشرات احتيال.",
                "AI assessment (100%): Verified local domain rated strong and clean with no fraud indicators."
            ))
        elif is_store:
            ai_notes.append(msg(
                lang,
                "الذكاء الاصطناعي (100%): النطاق تابع لمتجر تطبيقات رسمي وتقييمه قوي وكويس ولا توجد مؤشرات احتيال.",
                "AI assessment (100%): Official app store domain rated strong and clean with no fraud indicators."
            ))
        else:
            ai_notes.append(msg(
                lang,
                f"الذكاء الاصطناعي ({ai_score}%): التقييم قوي وكويس ولم تُرصد أنماط احتيال في هذا الفحص.",
                f"AI assessment ({ai_score}%): Strong and clean rating with no fraud patterns detected in this scan."
            ))

    return ai_deductions, ai_notes


def analyze_html_sandbox(html_content: str, final_domain: str, lang: str = 'ar'):
    """
    Fast Stateless HTML Sandbox:
    Inspects HTML statically via BeautifulSoup without executing scripts.
    """
    deductions = 0
    findings = []
    soup = BeautifulSoup(html_content, 'html.parser')

    # 1. Password fields on non-official domains
    if soup.find('input', {'type': 'password'}):
        is_official = (
            is_gov_domain(final_domain)
            or is_trusted_banking_domain(final_domain)
            or is_trusted_local_domain(final_domain)
            or final_domain.endswith(('.edu.sa', '.org.sa', '.com.sa'))
        )
        if not is_official:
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
    Fast & Accurate Multi-Layer Risk Scoring Model + Integrated AI Layer.
    """
    score = 100
    warnings = []

    url = normalize_url(raw_url)
    decoded_url = unquote(url)
    parsed = urlparse(url)
    domain = parsed.netloc.lower().split(':')[0]
    path_lower = parsed.path.lower()

    if not domain or '.' not in domain:
        return (
            0,
            msg(lang, "رابط غير صالح", "Invalid URL"),
            [msg(lang, "صيغة الرابط غير صحيحة؛ تأكد من كتابة اسم النطاق بشكل صحيح.", "Invalid URL format; please check the domain name.")],
            url,
            msg(lang, "لم يتم الفحص", "Not scanned")
        )

    is_ip = bool(IP_PATTERN.match(domain))
    is_gov_source = is_gov_domain(domain)
    is_store_source = is_trusted_store_domain(domain)
    is_bank_source = is_trusted_banking_domain(domain)
    is_local_source = is_trusted_local_domain(domain)
    is_trusted_category = is_gov_source or is_store_source or is_bank_source or is_local_source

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
    elif domain.count('.') >= 3 and not domain.endswith('.sa') and not is_trusted_category:
        score -= 15
        warnings.append(msg(
            lang,
            "نطاقات فرعية متعددة: كثرة النطاقات الفرعية قد تُستخدم لإخفاء النطاق الأساسي.",
            "Multiple subdomains detected: Excessive subdomains may be used to mask the primary domain."
        ))

    if not is_ip and not is_trusted_category and any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score -= 20
        warnings.append(msg(
            lang,
            "امتداد نطاق عالي المخاطر: هذا الامتداد يظهر بكثرة في الروابط المشبوهة؛ تعامل مع محتواه بحذر.",
            "High-risk top-level domain (TLD): This domain extension is commonly abused in suspicious campaigns."
        ))

    # 2. Brand impersonation check
    if not is_ip and not is_trusted_category:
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

    # 5. Fast Redirect, Static HTML Sandbox & AI Risk inspection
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
                is_dest_trusted = (
                    is_gov_domain(final_domain)
                    or is_trusted_store_domain(final_domain)
                    or is_trusted_banking_domain(final_domain)
                    or is_trusted_local_domain(final_domain)
                )
                if (
                    not is_shortener
                    and not is_trusted_category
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
                sandbox_deductions, sandbox_findings = analyze_html_sandbox(html_text, final_domain, lang)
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

    ai_deductions, ai_notes = evaluate_ai_risk(final_url, final_domain, path_lower, html_text, lang)
    score -= ai_deductions
    warnings.extend(ai_notes)

    score = max(0, min(100, score))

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
