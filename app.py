import os
import re
import socket
from urllib.parse import urlparse, unquote
from flask import Flask, render_template, request, jsonify
import requests
from bs4 import BeautifulSoup
from PIL import Image
from pyzbar import pyzbar
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion

app = Flask(__name__)

HTTP_SESSION = requests.Session()
HTTP_SESSION.headers.update({
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
})

SHORTENER_DOMAINS = {
    'bit.ly', 't.co', 'goo.gl', 'ow.ly', 'me-qr.com',
    'tinyurl.com', 'lnkiy.in', 'is.gd', 'buff.ly', 'cutt.ly', 'rebrand.ly'
}

TRUSTED_APP_STORES = {'apps.apple.com', 'play.google.com'}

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

SUSPICIOUS_TLDS = {'.xyz', '.top', '.club', '.online', '.site', '.info', '.biz', '.click', '.link', '.zip', '.mov'}
DANGEROUS_FILE_EXTS = ('.exe', '.apk', '.bat', '.cmd', '.scr', '.vbs', '.ps1', '.msi', '.iso', '.zip', '.rar')
SUSPICIOUS_CONTENT_KEYWORDS = (
    'verify your account', 'account suspended', 'update payment', 'confirm password',
    'تحديث البيانات', 'توثيق الحساب', 'إيقاف الحساب', 'تحديث البطاقة', 'جائزة مجانية'
)
IP_PATTERN = re.compile(r'^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$')
BROKEN_PERCENT_ENCODING = re.compile(r'%(?![0-9A-Fa-f]{2})')
MAX_HTML_BYTES = 150 * 1024


def build_url_ai_model():
    """
    Expanded ML classifier (Word + Char TF-IDF + Logistic Regression) trained
    on diverse safe vs. suspicious/phishing URL & page patterns.
    """
    training_samples = [
        # --- Safe / Legitimate patterns (label = 0) ---
        ("https ksu edu sa home university portal", 0),
        ("https www ksu edu sa admissions students", 0),
        ("https absher gov sa portal login services", 0),
        ("https www absher gov sa individuals main", 0),
        ("https nafath gov sa app authentication", 0),
        ("https www moe gov sa education services", 0),
        ("https www moh gov sa health awareness", 0),
        ("https zatca gov sa taxes e-invoicing", 0),
        ("https www stc com sa personal fiber", 0),
        ("https www alrajhibank com sa accounts cards", 0),
        ("https www alahli com personal banking", 0),
        ("https www bankalinma com retail services", 0),
        ("https www riyadbank com personal", 0),
        ("https www aramco com sustainability energy", 0),
        ("https www google com search web", 0),
        ("https developer google com docs security", 0),
        ("https github com open source repository", 0),
        ("https docs python org 3 library", 0),
        ("https learn microsoft com en-us security", 0),
        ("https www wikipedia org wiki cybersecurity", 0),
        ("https www cloudflare com learning security", 0),
        ("https owasp org www-project-top-ten", 0),
        ("https www un org en global issues", 0),
        ("https www who int health topics", 0),
        ("https www bbc com news technology", 0),
        ("https www reuters com technology", 0),
        ("https www nature com articles", 0),
        ("https stackoverflow com questions python", 0),
        ("https pypi org project flask", 0),
        ("https render com docs deploy", 0),
        ("https arabicv com articles career advice resume tips", 0),
        ("https www arabicv com jobs career guide", 0),
        ("https example org clean page information", 0),
        ("https portal gov sa official announcements", 0),
        ("https services edu sa academic calendar", 0),
        ("https library ksu edu sa digital catalog", 0),
        ("https support apple com security", 0),
        ("https support google com accounts answer", 0),
        ("https www linkedin com learning topics", 0),
        ("https www coursera org courses cybersecurity", 0),
        ("https apps apple com app store official download", 0),
        ("https play google com store apps official", 0),

        # --- Suspicious / Phishing / Deceptive / Malformed patterns (label = 1) ---
        ("http 192 168 1 1 login verify account", 1),
        ("http 185 220 101 4 update security token", 1),
        ("https absher-verify xyz login password reset", 1),
        ("https absher-update online confirm national id", 1),
        ("https nafath-login top verify mobile app", 1),
        ("https nafath-security site urgent validation", 1),
        ("https alrajhi-update club confirm card pin", 1),
        ("https stc-billing info pay overdue invoice now", 1),
        ("https zatca-refund click claim tax refund", 1),
        ("https aramco-bonus link free reward claim", 1),
        ("http bit ly free prize claim reward now", 1),
        ("https tinyurl com urgent account unlock", 1),
        ("https me-qr com scan menu payment redirect", 1),
        ("https cutt ly claim gift card today", 1),
        ("https xn-- punycode account suspended urgent", 1),
        ("https xn--80ak6aa92e com login verify", 1),
        ("https download free update apk exe setup", 1),
        ("http install android security patch apk", 1),
        ("https windows update tool exe download", 1),
        ("https archive invoice document zip exe", 1),
        ("http account update payment card required", 1),
        ("https verify your account immediately suspended", 1),
        ("https confirm password billing failed action required", 1),
        ("https تحديث البيانات توثيق الحساب عاجل", 1),
        ("https إيقاف الحساب تحديث البطاقة البنكية", 1),
        ("https جائزة مجانية اربح الآن اضغط هنا", 1),
        ("https login redirect token session verify external", 1),
        ("https broken encoding %d9 %88 %d8 query malformed", 1),
        ("https suspicious online click claim gift now", 1),
        ("https free nitro steam gift claim login", 1),
        ("https netflix payment declined update billing", 1),
        ("https paypal resolution center limit restored", 1),
        ("https dhl parcel delivery fee customs payment", 1),
        ("https saudi post spl delivery address update", 1),
        ("https webmail login session expired enter password", 1),
        ("https secure-auth token redirect phishing lure", 1),
        ("https fake-bank portal credentials harvest", 1),
        ("https prize-winner claim reward credit card", 1),
        ("https urgent-notice account locked verify identity", 1),
        ("https suspicious-redirect external form submit", 1),
    ]

    texts = [x[0] for x in training_samples]
    labels = [x[1] for x in training_samples]

    vectorizer = FeatureUnion([
        ('word_tfidf', TfidfVectorizer(ngram_range=(1, 2), lowercase=True, sublinear_tf=True)),
        ('char_tfidf', TfidfVectorizer(analyzer='char_wb', ngram_range=(3, 5), lowercase=True, sublinear_tf=True)),
    ])
    features = vectorizer.fit_transform(texts)

    classifier = LogisticRegression(max_iter=1000, C=1.5, random_state=42)
    classifier.fit(features, labels)
    return vectorizer, classifier


AI_VECTORIZER, AI_CLASSIFIER = build_url_ai_model()


def build_ai_feature_text(url: str, page_summary: str = "") -> str:
    parsed = urlparse(url)
    tokens = re.findall(r'[a-zA-Z0-9\u0600-\u06FF]+|xn--|%[0-9a-fA-F]{0,2}', url.lower())
    host_parts = parsed.netloc.lower().replace('.', ' ').replace('-', ' ')
    path_parts = parsed.path.lower().replace('/', ' ').replace('-', ' ').replace('_', ' ')
    query_parts = parsed.query.lower().replace('&', ' ').replace('=', ' ').replace('%', ' ')
    combined = f"{parsed.scheme} {host_parts} {path_parts} {query_parts} {' '.join(tokens)} {page_summary.lower()}"
    return combined.strip()


def predict_ai_risk(url: str, page_summary: str = "") -> float:
    text = build_ai_feature_text(url, page_summary)
    vec = AI_VECTORIZER.transform([text])
    prob_phishing = float(AI_CLASSIFIER.predict_proba(vec)[0][1])
    return round(prob_phishing, 3)


def is_trusted_store(hostname: str) -> bool:
    clean_host = (hostname or '').lower().split(':')[0]
    return any(clean_host == s or clean_host.endswith('.' + s) for s in TRUSTED_APP_STORES)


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


def has_broken_encoding(raw_url: str) -> bool:
    return bool(BROKEN_PERCENT_ENCODING.search(raw_url))


def analyze_html_sandbox(html_content: str, final_domain: str, lang: str = 'ar'):
    deductions = 0
    findings = []
    soup = BeautifulSoup(html_content, 'html.parser')

    title_text = soup.title.string.strip() if soup.title and soup.title.string else ""
    visible_text = ' '.join(list(soup.stripped_strings)[:80])
    page_summary = f"{title_text} {visible_text}"[:600]

    if soup.find('input', {'type': 'password'}):
        is_official = final_domain.endswith(('.gov.sa', '.edu.sa', '.org.sa', '.com.sa')) or is_trusted_store(final_domain)
        if not is_official:
            deductions += 25
            findings.append(msg(
                lang,
                "حقل كلمة مرور على نطاق عام: الصفحة تطلب كلمة مرور خارج نطاق رسمي معروف؛ لا تدخل بيانات حساسة إلا بعد التحقق من مصدر الرابط.",
                "Password field on generic domain: This page requests a password outside a verified official domain; avoid entering credentials unless trusted."
            ))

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

    meta_refresh = soup.find('meta', attrs={'http-equiv': re.compile(r'^refresh$', re.I)})
    if meta_refresh and 'url=' in meta_refresh.get('content', '').lower():
        deductions += 20
        findings.append(msg(
            lang,
            "إعادة توجيه تلقائية (Meta Refresh): الصفحة تحوّل المستخدم تلقائياً إلى وجهة أخرى.",
            "Automatic Meta Refresh redirect: The page automatically redirects visitors to another destination."
        ))

    lower_text = visible_text.lower()
    if lower_text and any(kw in lower_text for kw in SUSPICIOUS_CONTENT_KEYWORDS):
        deductions += 20
        findings.append(msg(
            lang,
            "محتوى نصي مشبوه: رصد عبارات شائعة في رسائل التصيد أو طلبات التحقق العاجلة داخل الصفحة.",
            "Suspicious page text: Detected phrasing commonly associated with phishing or urgent verification prompts."
        ))

    return deductions, findings, page_summary


def evaluate_url_nca(raw_url: str, lang: str = 'ar'):
    score = 100
    warnings = []
    content_inspected = False
    page_summary = ""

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

    if has_broken_encoding(url):
        score -= 25
        warnings.append(msg(
            lang,
            "ترميز رابط غير مكتمل أو مقطوع (%): يحتوي الرابط على تسلسل ترميز ناقص أو غير صالح قد يشير إلى رابط مبتور أو مشبوه.",
            "Incomplete or broken URL encoding (%): The URL contains an incomplete or malformed percent-encoding sequence."
        ))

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
    elif domain.count('.') >= 3 and not domain.endswith('.sa') and not is_trusted_store(domain):
        score -= 15
        warnings.append(msg(
            lang,
            "نطاقات فرعية متعددة: كثرة النطاقات الفرعية قد تُستخدم لإخفاء النطاق الأساسي.",
            "Multiple subdomains detected: Excessive subdomains may be used to mask the primary domain."
        ))

    if not is_ip and any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
        deduction = 5 if is_trusted_store(domain) else 20
        score -= deduction
        warnings.append(msg(
            lang,
            "امتداد نطاق يُستخدم أحياناً في روابط التحويل أو الروابط المشبوهة؛ تعامل مع محتواه بحذر.",
            "Domain extension sometimes used in redirect or suspicious links; handle with caution."
        ))

    if not is_ip:
        for brand, expected_suffix in KNOWN_BRANDS.items():
            if brand in domain and not domain.endswith(expected_suffix):
                score -= 45
                warnings.append(msg(
                    lang,
                    f"احتمال انتحال جهة ({brand}): النطاق لا ينتهي بالامتداد المتوقع ({expected_suffix})؛ افتح الموقع الرسمي مباشرة من المتصفح.",
                    f"Potential brand impersonation ({brand}): Domain does not end with the official suffix ({expected_suffix})."
                ))

    is_shortener = any(domain == s or domain.endswith('.' + s) for s in SHORTENER_DOMAINS)
    if is_shortener:
        score -= 15
        warnings.append(msg(
            lang,
            "رابط مختصر: الوجهة النهائية مخفية خلف خدمة اختصار؛ تأكد من موثوقية مرسل الرابط.",
            "Shortened URL: The final destination is hidden behind a URL shortener; verify the sender."
        ))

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

    redirect_info = msg(lang, "مباشر (لا توجد إعادة توجيه)", "Direct (No redirects)")
    final_url = url
    final_domain = domain

    try:
        with HTTP_SESSION.get(url, timeout=(2.0, 3.0), allow_redirects=True, stream=True) as response:
            final_url = response.url
            final_domain = urlparse(final_url).netloc.lower().split(':')[0]
            trusted_store_involved = is_trusted_store(domain) or is_trusted_store(final_domain)

            if response.status_code >= 400 and not trusted_store_involved:
                score -= 15
                warnings.append(msg(
                    lang,
                    f"استجابة خادم غير طبيعية (HTTP {response.status_code}): تعذر الوصول إلى صفحة سليمة بشكل مباشر.",
                    f"Abnormal server response (HTTP {response.status_code}): Unable to load a normal page directly."
                ))

            if len(response.history) > 0:
                redirect_info = msg(
                    lang,
                    f"تم التتبع عبر {len(response.history)} قفزة إلى: {final_domain}",
                    f"Traced across {len(response.history)} hop(s) to: {final_domain}"
                )
                if final_domain != domain and not final_domain.endswith('.' + domain):
                    redirect_deduction = 5 if trusted_store_involved else 20
                    score -= redirect_deduction
                    warnings.append(msg(
                        lang,
                        f"تغيير النطاق بعد التوجيه: انتقل الرابط من ({domain}) إلى ({final_domain})؛ راجع الوجهة النهائية قبل التفاعل.",
                        f"Cross-domain redirect detected: Redirected from ({domain}) to ({final_domain}); verify the final destination."
                    ))

            content_type = response.headers.get('Content-Type', '')
            if 'text/html' in content_type.lower():
                raw_html = response.raw.read(MAX_HTML_BYTES, decode_content=True)
                html_text = raw_html.decode(response.encoding or 'utf-8', errors='ignore')
                sandbox_deductions, sandbox_findings, page_summary = analyze_html_sandbox(html_text, final_domain, lang)
                score -= sandbox_deductions
                warnings.extend(sandbox_findings)
                content_inspected = True

    except requests.exceptions.SSLError:
        if not is_ip and url.startswith('https://'):
            score -= 25
            warnings.append(msg(
                lang,
                "مشكلة في شهادة SSL/TLS: تعذر التحقق من شهادة الأمان للخادم؛ يُنصح بعدم متابعة العمليات الحساسة.",
                "SSL/TLS certificate issue: Unable to verify the server's security certificate."
            ))
    except requests.exceptions.RequestException:
        if not is_trusted_store(domain):
            score -= 15
            warnings.append(msg(
                lang,
                "تعذر إتمام الفحص المباشر لمحتوى الصفحة: قد يكون الخادم بطيئاً أو يقيّد الفحص الآلي؛ تعامل مع الرابط بحذر.",
                "Could not complete live page inspection: The server may be slow or blocking automated requests; proceed with caution."
            ))

    ai_risk = predict_ai_risk(final_url, page_summary)
    if ai_risk >= 0.65 and not is_trusted_store(final_domain):
        ai_deduction = int(round(ai_risk * 25))
        score -= ai_deduction
        warnings.append(msg(
            lang,
            f"مؤشر ذكاء اصطناعي (احتمالية خطورة {int(ai_risk * 100)}%): رصد نموذج التعلم الآلي أنماطاً قريبة من الروابط أو الصفحات المشبوهة.",
            f"AI risk indicator ({int(ai_risk * 100)}% probability): ML model detected patterns similar to suspicious URLs or pages."
        ))

    if not content_inspected and score > 85 and not is_trusted_store(final_domain):
        score = 85

    score = max(0, min(100, score))

    if score >= 80:
        status = msg(lang, "الموقع يبدو آمن", "The website appears safe")
    elif score >= 50:
        status = msg(lang, "الموقع مشبوه ويحتاج الحذر", "The website is suspicious; proceed with caution")
    else:
        status = msg(lang, "الموقع خطير ومشبوه جداً", "The website is dangerous and highly suspicious")

    if not warnings:
        warnings.append(msg(
            lang,
            "لا توجد مؤشرات خطورة واضحة في الفحص الهيكلي أو السلوكي أو نموذج الذكاء الاصطناعي؛ مع ذلك يُنصح دائماً بالتحقق من مصدر الرابط قبل إدخال أي بيانات.",
            "No obvious structural, behavioral, or AI risk indicators were detected; however, always verify the source before entering sensitive data."
        ))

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
        image = Image.open(file.stream)
        decoded_objects = pyzbar.decode(image)

        if not decoded_objects:
            return jsonify({'error': msg(lang, 'تعذر قراءة رمز QR من الصورة المرفوعة', 'Could not decode QR code from the uploaded image')}), 400

        extracted_url = decoded_objects[0].data.decode('utf-8', errors='replace').strip()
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
