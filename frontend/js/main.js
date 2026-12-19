/**
 * SOC AI - MyTriv
 * Bilingual (EN/ID) + light/dark theme + real scanner integration.
 */

'use strict';

const API_BASE = '/api';
const CIRCUMFERENCE = 2 * Math.PI * 54; // score ring r=54

// ---------------------------------------------------------------- i18n
const I18N = {
  en: {
    'nav.home': 'Home', 'nav.scanner': 'Scanner', 'nav.features': 'Features', 'nav.owasp': 'OWASP',
    'nav.nist': 'NIST', 'nav.api': 'API', 'nav.pricing': 'Pricing', 'nav.cta': 'Scan for Free',

    'hero.badge': 'Passive Scan · Real Results',
    'hero.title1': 'Know Your Attack Surface',
    'hero.title2': 'Before They Do',
    'hero.subtitle': 'Scan a website for real: TLS certificate, security headers, cookie flags, mixed content, OWASP Top 10 mapping, NIST CSF indicators and prioritized recommendations. No signup, no active exploitation.',
    'chip.tls': 'TLS Inspection', 'chip.owasp': 'OWASP Mapping', 'chip.nist': 'NIST Indicators', 'chip.ai': 'AI Recommendations',

    'scan.title': 'Website Security Scanner',
    'scan.subtitle': 'Passive analysis of what your site exposes publicly',
    'scan.live': 'live API',
    'scan.placeholder': 'https://your-website.com',
    'scan.button': 'Start Security Scan',
    'scan.hint': 'Only public http/https sites on ports 80/443. Private, local and metadata addresses are blocked.',

    'stage.validate': 'Validate', 'stage.fetch': 'Fetch', 'stage.analyze': 'Analyze', 'stage.report': 'Report',
    'progress.validating': 'Validating target...',
    'progress.fetching': 'Fetching page & TLS certificate...',
    'progress.analyzing': 'Analyzing headers, cookies and content...',
    'progress.building': 'Building report...',
    'progress.done': 'Scan complete',

    'results.download': 'Download JSON Report', 'results.rescan': 'Scan Another',
    'results.findings': 'Findings', 'results.owasp': 'OWASP Top 10 Mapping',
    'results.nist': 'NIST CSF Indicators', 'results.nistNote': '(surface-level heuristic)',
    'results.tech': 'TLS & Security Headers', 'results.recs': 'Recommendations',

    'features.kicker': 'Capabilities',
    'features.title': 'What the scan actually checks',
    'features.subtitle': 'Honest, evidence-based analysis - not a random score generator.',
    'features.f1.title': 'TLS & Certificate',
    'features.f1.desc': 'Protocol version, trusted chain, expiry countdown and issuer of the certificate actually served.',
    'features.f1.tag': 'Real evidence',
    'features.f2.title': 'Security Headers',
    'features.f2.desc': 'HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy and more.',
    'features.f3.title': 'Cookie Flags',
    'features.f3.desc': 'Secure, HttpOnly and SameSite on every cookie the server sets - the usual session-hijack weak spots.',
    'features.f4.title': 'Content Checks',
    'features.f4.desc': 'Mixed content, insecure form actions, password fields over HTTP and technology disclosure.',
    'features.f5.title': 'OWASP Top 10 Mapping',
    'features.f5.desc': 'Every finding is grouped under its OWASP 2021 category with severity and a concrete fix.',
    'features.f6.title': 'AI Recommendations',
    'features.f6.desc': 'Prioritized remediation advice - rule-based by default, LLM-assisted when the AI service is configured.',
    'features.f6.tag': 'Optional AI',

    'owasp.kicker': 'OWASP Top 10 · 2021',
    'owasp.title': 'Comprehensive Vulnerability Coverage',
    'owasp.subtitle': 'The scanner maps observed weaknesses to these categories.',
    'owasp.a01.t': 'Broken Access Control', 'owasp.a01.d': 'CORS misconfigurations and exposure of resources that should require authorization.',
    'owasp.a02.t': 'Cryptographic Failures', 'owasp.a02.d': 'Plain HTTP, expired or untrusted certificates, mixed content, insecure form targets.',
    'owasp.a03.t': 'Injection', 'owasp.a03.d': 'Related to unsafe content handling; deeper checks require active testing which is out of scope.',
    'owasp.a04.t': 'Insecure Design', 'owasp.a04.d': 'Security.txt / disclosure policy presence and missing defense layers.',
    'owasp.a05.t': 'Security Misconfiguration', 'owasp.a05.d': 'Missing headers, verbose banners, weak CSP, permissive settings.',
    'owasp.a06.t': 'Vulnerable Components', 'owasp.a06.d': 'Version disclosure in headers makes component fingerprinting easier.',
    'owasp.a07.t': 'Auth Failures', 'owasp.a07.d': 'Cookie flags, password forms over HTTP.',
    'owasp.a08.t': 'Data Integrity Failures', 'owasp.a08.d': 'Mixed content and unverified third-party resources.',
    'owasp.a09.t': 'Logging Failures', 'owasp.a09.d': 'Observable monitoring headers and disclosure channels.',
    'owasp.a10.t': 'SSRF', 'owasp.a10.d': 'Not tested against the target - and this scanner itself blocks SSRF targets.',

    'nist.kicker': 'NIST CSF',
    'nist.title': 'NIST Cybersecurity Framework Indicators',
    'nist.subtitle': 'Derived from what is observable externally - honest indicators, not certification.',
    'nist.identify': 'Asset awareness: HTTPS, valid trust chain, live host.',
    'nist.protect': 'Hardening: headers, cookie flags, no severe exposures.',
    'nist.detect': 'Defense-in-depth signals: CSP, nosniff, referrer policy, no banners.',
    'nist.respond': 'Disclosure readiness: security.txt, HSTS, CSP.',
    'nist.recover': 'Resilience: cert runway, HSTS persistence, HTTPS redirects.',

    'api.kicker': 'API Integration',
    'api.title': 'A real, working REST API',
    'api.subtitle': 'Same engine that powers the scanner above.',
    'api.health.desc': 'Service status and version.',
    'api.scan.desc': 'Run a passive scan. Body:',
    'api.note': 'Rate limited per IP. Response includes score, grade, findings, OWASP groups, NIST indicators, TLS and headers.',

    'pricing.kicker': 'Pricing',
    'pricing.title': 'Simple plans',
    'pricing.subtitle': 'During the open beta, scans are free.',
    'pricing.free.title': 'Free', 'pricing.free.per': '/ beta',
    'pricing.free.i1': 'Unlimited manual scans (rate-limited)', 'pricing.free.i2': 'Full findings + OWASP mapping',
    'pricing.free.i3': 'NIST indicators', 'pricing.free.i4': 'JSON report download', 'pricing.free.cta': 'Scan Now',
    'pricing.pro.badge': 'Soon', 'pricing.pro.title': 'Pro', 'pricing.pro.per': '/ month',
    'pricing.pro.i1': 'Higher rate limits', 'pricing.pro.i2': 'Scan history & saved reports',
    'pricing.pro.i3': 'API keys', 'pricing.pro.i4': 'Priority AI analysis', 'pricing.pro.cta': 'See API',
    'pricing.ent.title': 'Enterprise', 'pricing.ent.price': 'Custom',
    'pricing.ent.i1': 'Dedicated instance', 'pricing.ent.i2': 'Custom checks & integrations',
    'pricing.ent.i3': 'Support & SLA', 'pricing.ent.cta': 'Contact',

    'footer.blurb': 'Passive website security analysis by MyTriv. Built for defenders.',
    'footer.product': 'Product', 'footer.frameworks': 'Frameworks',
    'footer.owasp': 'OWASP Top 10', 'footer.nist': 'NIST CSF', 'footer.status': 'API Status',
    'footer.copy': '© 2026 SOC AI · MyTriv. All rights reserved.',
    'footer.note': 'Passive scanning only - never exploits the target.',

    'sev.critical': 'critical', 'sev.high': 'high', 'sev.medium': 'medium', 'sev.low': 'low', 'sev.info': 'info',
    'meta.grade': 'grade {g}',
    'meta.redirect': 'redirect', 'meta.redirects': 'redirects',
    'meta.scanned': 'scanned {date}',
    'missing': 'missing',
    'tls.title': 'TLS', 'tls.protocol': 'Protocol', 'tls.chain': 'Trusted chain', 'tls.issuer': 'Issuer',
    'tls.validUntil': 'Valid until', 'tls.daysLeft': 'Days left', 'tls.notUsed': 'not used (HTTP)',
    'yes': 'yes', 'no': 'no',
    'headers.title': 'Security Headers',
    'cookies.title': 'Cookies',
    'cookies.none': 'no cookies set by this response',
    'cookies.empty': '(no Set-Cookie)',
    'cookie.noFlag': 'no {flag}',
    'recs.threat': 'Threat level: {level}',
    'recs.modeRules': 'rules-based',
    'findings.none': 'No findings from this passive check. Still run periodic pentests.',
    'owasp.none': 'No OWASP category triggered.',
    'recs.none': 'No additional recommendations.',
    'count.finding': '{n} finding', 'count.findings': '{n} findings',
    'error.fallback': 'Scan failed',
  },
  id: {
    'nav.home': 'Beranda', 'nav.scanner': 'Scanner', 'nav.features': 'Fitur', 'nav.owasp': 'OWASP',
    'nav.nist': 'NIST', 'nav.api': 'API', 'nav.pricing': 'Harga', 'nav.cta': 'Scan Gratis',

    'hero.badge': 'Scan Pasif · Hasil Nyata',
    'hero.title1': 'Kenali Permukaan Seranganmu',
    'hero.title2': 'Sebelum Mereka Datang',
    'hero.subtitle': 'Pindai website secara nyata: sertifikat TLS, header keamanan, flag cookie, mixed content, pemetaan OWASP Top 10, indikator NIST CSF, dan rekomendasi berprioritas. Tanpa daftar, tanpa eksploitasi aktif.',
    'chip.tls': 'Inspeksi TLS', 'chip.owasp': 'Pemetaan OWASP', 'chip.nist': 'Indikator NIST', 'chip.ai': 'Rekomendasi AI',

    'scan.title': 'Scanner Keamanan Website',
    'scan.subtitle': 'Analisa pasif atas apa yang situsmu tampilkan ke publik',
    'scan.live': 'API live',
    'scan.placeholder': 'https://website-kamu.com',
    'scan.button': 'Mulai Scan Keamanan',
    'scan.hint': 'Hanya situs http/https publik di port 80/443. Alamat privat, lokal, dan metadata diblokir.',

    'stage.validate': 'Validasi', 'stage.fetch': 'Ambil', 'stage.analyze': 'Analisa', 'stage.report': 'Laporan',
    'progress.validating': 'Memvalidasi target...',
    'progress.fetching': 'Mengambil halaman & sertifikat TLS...',
    'progress.analyzing': 'Menganalisa header, cookie, dan konten...',
    'progress.building': 'Menyusun laporan...',
    'progress.done': 'Scan selesai',

    'results.download': 'Unduh Laporan JSON', 'results.rescan': 'Scan Lain',
    'results.findings': 'Temuan', 'results.owasp': 'Pemetaan OWASP Top 10',
    'results.nist': 'Indikator NIST CSF', 'results.nistNote': '(heuristik permukaan)',
    'results.tech': 'TLS & Header Keamanan', 'results.recs': 'Rekomendasi',

    'features.kicker': 'Kapabilitas',
    'features.title': 'Apa yang benar-benar dicek',
    'features.subtitle': 'Analisa jujur berbasis bukti - bukan generator skor acak.',
    'features.f1.title': 'TLS & Sertifikat',
    'features.f1.desc': 'Versi protokol, rantai tepercaya, hitung mundur kedaluwarsa, dan penerbit sertifikat yang benar-benar disajikan.',
    'features.f1.tag': 'Bukti nyata',
    'features.f2.title': 'Header Keamanan',
    'features.f2.desc': 'HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, dan lainnya.',
    'features.f3.title': 'Flag Cookie',
    'features.f3.desc': 'Secure, HttpOnly, dan SameSite di setiap cookie yang dikirim server - titik lemah pembajakan sesi yang biasa.',
    'features.f4.title': 'Pemeriksaan Konten',
    'features.f4.desc': 'Mixed content, action form tidak aman, field password di HTTP, dan kebocoran teknologi.',
    'features.f5.title': 'Pemetaan OWASP Top 10',
    'features.f5.desc': 'Setiap temuan dikelompokkan ke kategori OWASP 2021 dengan severity dan perbaikan konkret.',
    'features.f6.title': 'Rekomendasi AI',
    'features.f6.desc': 'Saran remediasi berprioritas - berbasis aturan secara default, dibantu LLM bila layanan AI dikonfigurasi.',
    'features.f6.tag': 'AI opsional',

    'owasp.kicker': 'OWASP Top 10 · 2021',
    'owasp.title': 'Cakupan Kerentanan Menyeluruh',
    'owasp.subtitle': 'Scanner memetakan kelemahan yang teramati ke kategori ini.',
    'owasp.a01.t': 'Kontrol Akses Rusak', 'owasp.a01.d': 'Salah konfigurasi CORS dan tereksposnya resource yang seharusnya butuh otorisasi.',
    'owasp.a02.t': 'Kegagalan Kriptografi', 'owasp.a02.d': 'HTTP polos, sertifikat kedaluwarsa/tidak tepercaya, mixed content, target form tidak aman.',
    'owasp.a03.t': 'Injeksi', 'owasp.a03.d': 'Terkait penanganan konten tidak aman; pemeriksaan lebih dalam butuh pengujian aktif yang di luar cakupan.',
    'owasp.a04.t': 'Desain Tidak Aman', 'owasp.a04.d': 'Keberadaan security.txt / kebijakan pelaporan, dan lapisan pertahanan yang hilang.',
    'owasp.a05.t': 'Salah Konfigurasi Keamanan', 'owasp.a05.d': 'Header hilang, banner verbose, CSP lemah, pengaturan permisif.',
    'owasp.a06.t': 'Komponen Rentan', 'owasp.a06.d': 'Bocornya versi di header memudahkan fingerprint komponen.',
    'owasp.a07.t': 'Kegagalan Autentikasi', 'owasp.a07.d': 'Flag cookie, form password di HTTP.',
    'owasp.a08.t': 'Kegagalan Integritas Data', 'owasp.a08.d': 'Mixed content dan resource pihak ketiga tanpa verifikasi.',
    'owasp.a09.t': 'Kegagalan Logging', 'owasp.a09.d': 'Header monitoring yang teramati dan kanal pelaporan.',
    'owasp.a10.t': 'SSRF', 'owasp.a10.d': 'Tidak diuji ke target - dan scanner ini sendiri memblokir target SSRF.',

    'nist.kicker': 'NIST CSF',
    'nist.title': 'Indikator NIST Cybersecurity Framework',
    'nist.subtitle': 'Diturunkan dari yang bisa diamati dari luar - indikator jujur, bukan sertifikasi.',
    'nist.identify': 'Kesadaran aset: HTTPS, rantai tepercaya, host hidup.',
    'nist.protect': 'Pengerasan: header, flag cookie, tidak ada eksposur berat.',
    'nist.detect': 'Sinyal pertahanan berlapis: CSP, nosniff, referrer policy, tanpa banner.',
    'nist.respond': 'Kesiapan pelaporan: security.txt, HSTS, CSP.',
    'nist.recover': 'Ketahanan: sisa masa sertifikat, persistensi HSTS, redirect HTTPS.',

    'api.kicker': 'Integrasi API',
    'api.title': 'REST API yang benar-benar berfungsi',
    'api.subtitle': 'Mesin yang sama dengan scanner di atas.',
    'api.health.desc': 'Status layanan dan versi.',
    'api.scan.desc': 'Jalankan scan pasif. Body:',
    'api.note': 'Dibatasi per IP. Respons berisi skor, grade, temuan, grup OWASP, indikator NIST, TLS, dan header.',

    'pricing.kicker': 'Harga',
    'pricing.title': 'Paket sederhana',
    'pricing.subtitle': 'Selama open beta, scan gratis.',
    'pricing.free.title': 'Gratis', 'pricing.free.per': '/ beta',
    'pricing.free.i1': 'Scan manual tanpa batas (dibatasi rate)', 'pricing.free.i2': 'Temuan lengkap + pemetaan OWASP',
    'pricing.free.i3': 'Indikator NIST', 'pricing.free.i4': 'Unduh laporan JSON', 'pricing.free.cta': 'Scan Sekarang',
    'pricing.pro.badge': 'Segera', 'pricing.pro.title': 'Pro', 'pricing.pro.per': '/ bulan',
    'pricing.pro.i1': 'Rate limit lebih tinggi', 'pricing.pro.i2': 'Riwayat scan & laporan tersimpan',
    'pricing.pro.i3': 'API key', 'pricing.pro.i4': 'Analisa AI prioritas', 'pricing.pro.cta': 'Lihat API',
    'pricing.ent.title': 'Enterprise', 'pricing.ent.price': 'Kustom',
    'pricing.ent.i1': 'Instance khusus', 'pricing.ent.i2': 'Pemeriksaan & integrasi kustom',
    'pricing.ent.i3': 'Dukungan & SLA', 'pricing.ent.cta': 'Kontak',

    'footer.blurb': 'Analisa keamanan website pasif oleh MyTriv. Dibuat untuk para defender.',
    'footer.product': 'Produk', 'footer.frameworks': 'Framework',
    'footer.owasp': 'OWASP Top 10', 'footer.nist': 'NIST CSF', 'footer.status': 'Status API',
    'footer.copy': '© 2026 SOC AI · MyTriv. Seluruh hak dilindungi.',
    'footer.note': 'Hanya scan pasif - tidak pernah mengeksploitasi target.',

    'sev.critical': 'kritis', 'sev.high': 'tinggi', 'sev.medium': 'sedang', 'sev.low': 'rendah', 'sev.info': 'info',
    'meta.grade': 'grade {g}',
    'meta.redirect': 'pengalihan', 'meta.redirects': 'pengalihan',
    'meta.scanned': 'dipindai {date}',
    'missing': 'kosong',
    'tls.title': 'TLS', 'tls.protocol': 'Protokol', 'tls.chain': 'Rantai tepercaya', 'tls.issuer': 'Penerbit',
    'tls.validUntil': 'Berlaku sampai', 'tls.daysLeft': 'Sisa hari', 'tls.notUsed': 'tidak dipakai (HTTP)',
    'yes': 'ya', 'no': 'tidak',
    'headers.title': 'Header Keamanan',
    'cookies.title': 'Cookie',
    'cookies.none': 'tidak ada cookie dari respons ini',
    'cookies.empty': '(tidak ada Set-Cookie)',
    'cookie.noFlag': 'tanpa {flag}',
    'recs.threat': 'Tingkat ancaman: {level}',
    'recs.modeRules': 'berbasis aturan',
    'findings.none': 'Tidak ada temuan dari pemeriksaan pasif ini. Tetap lakukan pentest berkala.',
    'owasp.none': 'Tidak ada kategori OWASP yang terpicu.',
    'recs.none': 'Tidak ada rekomendasi tambahan.',
    'count.finding': '{n} temuan', 'count.findings': '{n} temuan',
    'error.fallback': 'Scan gagal',
  },
};

let lang = document.documentElement.getAttribute('lang') || 'en';

function t(key, vars) {
  const dict = I18N[lang] || I18N.en;
  const str = dict[key] !== undefined ? dict[key] : (I18N.en[key] !== undefined ? I18N.en[key] : key);
  return vars
    ? String(str).replace(/\{(\w+)\}/g, (m, k) => (vars[k] !== undefined ? String(vars[k]) : m))
    : str;
}

// ---------------------------------------------------------------- theme + language
function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  try { localStorage.setItem('soc_theme', theme); } catch (e) {}
  document.querySelectorAll('[data-theme-icon]').forEach((icon) => {
    // Show the theme you would switch TO.
    icon.className = theme === 'dark' ? 'fas fa-sun' : 'fas fa-moon';
  });
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme') || 'dark';
  applyTheme(current === 'dark' ? 'light' : 'dark');
}

function applyLang(next) {
  lang = next === 'id' ? 'id' : 'en';
  document.documentElement.setAttribute('lang', lang);
  try { localStorage.setItem('soc_lang', lang); } catch (e) {}
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    el.textContent = t(el.getAttribute('data-i18n'));
  });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
    el.placeholder = t(el.getAttribute('data-i18n-placeholder'));
  });
  document.querySelectorAll('[data-lang-label]').forEach((el) => {
    el.textContent = lang.toUpperCase();
  });
  updateApiCode(currentTab);
  refreshReportLanguage();
}

function toggleLang() {
  applyLang(lang === 'id' ? 'en' : 'id');
}

// ---------------------------------------------------------------- helpers
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

const esc = (value) =>
  String(value === null || value === undefined ? '' : value).replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]),
  );

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ---------------------------------------------------------------- nav
const navbar = $('.navbar');
window.addEventListener('scroll', () => {
  if (!navbar) return;
  navbar.style.boxShadow = window.scrollY > 60 ? '0 8px 30px rgba(0,0,0,.2)' : 'none';
});

const hamburger = $('.hamburger');
if (hamburger) {
  hamburger.addEventListener('click', () => {
    hamburger.classList.toggle('active');
    let menu = $('.mobile-menu');
    if (!menu) {
      menu = document.createElement('div');
      menu.className = 'mobile-menu';
      const navMenu = $('.nav-menu');
      menu.innerHTML = `
        <ul class="nav-menu-mobile">${navMenu ? navMenu.innerHTML : ''}</ul>
        <div class="mobile-tools">
          <button type="button" class="icon-btn js-lang"><i class="fas fa-language"></i> <span data-lang-label>${lang.toUpperCase()}</span></button>
          <button type="button" class="icon-btn js-theme"><i class="fas fa-sun" data-theme-icon></i></button>
        </div>`;
      document.body.appendChild(menu);
      menu.querySelector('.js-lang').addEventListener('click', toggleLang);
      menu.querySelector('.js-theme').addEventListener('click', toggleTheme);
      applyTheme(document.documentElement.getAttribute('data-theme') || 'dark');
    }
    menu.classList.toggle('open', hamburger.classList.contains('active'));
    menu.querySelectorAll('a').forEach((a) =>
      a.addEventListener('click', () => {
        menu.classList.remove('open');
        hamburger.classList.remove('active');
      }),
    );
  });
}

$('#themeToggle')?.addEventListener('click', toggleTheme);
$('#langToggle')?.addEventListener('click', toggleLang);

// Smooth scroll for in-page anchors
document.addEventListener('click', (e) => {
  const a = e.target.closest('a[href^="#"]');
  if (!a) return;
  const id = a.getAttribute('href');
  if (id.length < 2) return;
  const target = document.querySelector(id);
  if (!target) return;
  e.preventDefault();
  target.scrollIntoView({ behavior: 'smooth', block: 'start' });
});

// Reveal-on-scroll (only when the browser supports it and motion is welcome)
const revealTargets = '.feature-card, .owasp-item, .nist-function, .price-card';
if ('IntersectionObserver' in window && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) entry.target.classList.add('animate-in');
      }
    },
    { threshold: 0.08, rootMargin: '0px 0px -40px 0px' },
  );
  $$(revealTargets).forEach((el) => observer.observe(el));
} else {
  $$(revealTargets).forEach((el) => el.classList.add('animate-in'));
}

// ---------------------------------------------------------------- API preview tabs
const API_EXAMPLES = {
  json: `{
  "success": true,
  "lang": "en",
  "scan_id": "scan_1f8c2d9a4b7e0c11",
  "timestamp": "2026-12-13T02:20:00.000Z",
  "target": "https://example.com",
  "final_url": "https://example.com/",
  "status_code": 200,
  "security_score": 85,
  "grade": "B",
  "summary": { "critical": 0, "high": 0, "medium": 3, "low": 3, "info": 1 },
  "owasp": [
    { "category": "A05", "name": "Security Misconfiguration", "findings": ["..."] }
  ],
  "nist": { "identify": 90, "protect": 82, "detect": 15, "respond": 20, "recover": 70 },
  "tls": { "protocol": "TLSv1.3", "authorized": true, "days_left": 71 },
  "headers": { "strict-transport-security": null, "content-security-policy": null },
  "ai": { "mode": "rules", "threat_level": "medium", "recommendations": ["..."] }
}`,
  curl: `# Health check
curl https://soc.mytriv.com/api/health

# Run a scan (English output)
curl -X POST https://soc.mytriv.com/api/scan \\
  -H "Content-Type: application/json" \\
  -d '{"url": "https://example.com", "lang": "en"}'

# Indonesian output
curl -X POST https://soc.mytriv.com/api/scan \\
  -H "Content-Type: application/json" \\
  -d '{"url": "https://example.com", "lang": "id"}'`,
  python: `import requests

BASE = "https://soc.mytriv.com/api"

# Health check
print(requests.get(f"{BASE}/health").json())

# Run a scan (lang: "en" or "id")
report = requests.post(
    f"{BASE}/scan",
    json={"url": "https://example.com", "lang": "en"},
    timeout=40,
).json()

print("score:", report["security_score"], report["grade"])
for finding in report["findings"]:
    print(f'- {finding["severity"]}: {finding["title"]}')`,
};

let currentTab = 'json';

function updateApiCode(type) {
  currentTab = type || currentTab;
  const el = $('#apiCode');
  if (el && API_EXAMPLES[currentTab]) el.textContent = API_EXAMPLES[currentTab];
}
$$('.preview-tabs .tab').forEach((tab) => {
  tab.addEventListener('click', () => {
    $$('.preview-tabs .tab').forEach((x) => x.classList.remove('active'));
    tab.classList.add('active');
    updateApiCode(tab.dataset.tab);
  });
});

// ---------------------------------------------------------------- scanner
const scanForm = $('#scanForm');
const scanBtn = $('#scanBtn');
const scanProgress = $('#scanProgress');
const scanResults = $('#scanResults');
const scanError = $('#scanError');
const targetInput = $('#targetUrl');

let lastReport = null;
let lastUrl = null;
const reportCache = new Map(); // `${lang}|${url}` -> report

const STAGE_KEYS = ['progress.validating', 'progress.fetching', 'progress.analyzing', 'progress.building'];

function setStage(index, pct, done) {
  const stages = $$('#scanProgress .stage');
  stages.forEach((s, i) => {
    s.classList.toggle('active', i === index && !done);
    s.classList.toggle('done', i < index || done);
  });
  const fill = $('#scanProgress .progress-fill');
  const pctEl = $('#scanProgress .progress-percentage');
  const textEl = $('#scanProgress .progress-text');
  if (fill) fill.style.width = `${pct}%`;
  if (pctEl) pctEl.textContent = `${pct}%`;
  if (textEl) textEl.textContent = done ? t('progress.done') : t(STAGE_KEYS[Math.min(index, STAGE_KEYS.length - 1)]);
}

async function runScan(url) {
  scanError.classList.add('hidden');
  scanResults.classList.add('hidden');
  scanProgress.classList.remove('hidden');
  scanBtn.disabled = true;
  setStage(0, 8, false);

  let phase = 0;
  let pct = 8;
  const ticker = setInterval(() => {
    pct = Math.min(pct + 4 + Math.random() * 5, 90);
    phase = Math.min(3, Math.floor((pct / 100) * 4));
    setStage(phase, Math.round(pct), false);
  }, 450);

  try {
    const res = await fetch(`${API_BASE}/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, lang }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.success) {
      throw new Error(data.error || `${t('error.fallback')} (HTTP ${res.status})`);
    }
    clearInterval(ticker);
    setStage(3, 100, true);
    await sleep(350);
    lastReport = data;
    lastUrl = url;
    reportCache.set(`${lang}|${url}`, data);
    renderReport(data);
    scanProgress.classList.add('hidden');
    scanResults.classList.remove('hidden');
    scanResults.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (err) {
    clearInterval(ticker);
    scanProgress.classList.add('hidden');
    scanError.innerHTML = `<i class="fas fa-circle-exclamation"></i><span>${esc(err.message || t('error.fallback'))}</span>`;
    scanError.classList.remove('hidden');
  } finally {
    scanBtn.disabled = false;
  }
}

if (scanForm) {
  scanForm.addEventListener('submit', (e) => {
    e.preventDefault();
    let url = targetInput.value.trim();
    if (!url) return;
    if (!/^https?:\/\//i.test(url)) url = 'https://' + url;
    runScan(url);
  });
}

$('#rescanBtn')?.addEventListener('click', () => {
  scanResults.classList.add('hidden');
  targetInput.focus();
  targetInput.select();
});

$('#downloadReport')?.addEventListener('click', () => {
  if (!lastReport) return;
  const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `${lastReport.scan_id || 'soc-report'}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
});

// Re-render (or re-scan) the visible report when the language changes.
function refreshReportLanguage() {
  if (!lastReport || !lastUrl || scanResults.classList.contains('hidden')) return;
  const cached = reportCache.get(`${lang}|${lastUrl}`);
  if (cached) {
    lastReport = cached;
    renderReport(cached);
  } else if (!scanBtn.disabled) {
    runScan(lastUrl);
  }
}

// ---------------------------------------------------------------- rendering
const HEADER_LABELS = {
  'strict-transport-security': 'HSTS',
  'content-security-policy': 'CSP',
  'x-frame-options': 'X-Frame-Options',
  'x-content-type-options': 'X-Content-Type-Options',
  'referrer-policy': 'Referrer-Policy',
  'permissions-policy': 'Permissions-Policy',
  server: 'Server',
  'x-powered-by': 'X-Powered-By',
  'access-control-allow-origin': 'CORS Allow-Origin',
};

const GOOD_WHEN_PRESENT = new Set([
  'strict-transport-security',
  'content-security-policy',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
]);

function scoreColor(score) {
  if (score >= 80) return 'var(--green)';
  if (score >= 60) return 'var(--amber)';
  return 'var(--red)';
}

function renderReport(d) {
  // Score ring
  const fill = $('.score-fill');
  const scoreNumber = $('.score-number');
  const gradeEl = $('.score-grade');
  const score = Number(d.security_score) || 0;
  if (scoreNumber) scoreNumber.textContent = String(score);
  if (gradeEl) gradeEl.textContent = t('meta.grade', { g: d.grade || '-' });
  if (fill) {
    fill.style.stroke = scoreColor(score);
    fill.style.strokeDasharray = String(CIRCUMFERENCE);
    requestAnimationFrame(() => {
      fill.style.strokeDashoffset = String(CIRCUMFERENCE - (score / 100) * CIRCUMFERENCE);
    });
  }

  // Target + meta
  const target = $('#resultTarget');
  if (target) target.textContent = d.final_url || d.target || '-';
  const sub = $('#resultSub');
  if (sub) {
    const n = (d.redirects || []).length;
    const redirectWord = n === 1 ? t('meta.redirect') : t('meta.redirects');
    sub.textContent = `HTTP ${d.status_code} · ${d.duration_ms} ms · ${n} ${redirectWord} · ${t('meta.scanned', { date: new Date(d.timestamp).toLocaleString() })}`;
  }

  // Summary chips
  const summary = $('#summaryGrid');
  if (summary) {
    const s = d.summary || {};
    summary.innerHTML = ['critical', 'high', 'medium', 'low', 'info']
      .map((k) => `<span class="summary-chip ${k}"><span class="count">${Number(s[k]) || 0}</span> ${esc(t('sev.' + k))}</span>`)
      .join('');
  }

  // Findings
  const findingsList = $('#findingsList');
  const findings = Array.isArray(d.findings) ? d.findings : [];
  const findingsCount = $('#findingsCount');
  if (findingsCount) findingsCount.textContent = String(findings.length);
  if (findingsList) {
    findingsList.innerHTML = findings.length
      ? findings
          .map(
            (f) => `
        <div class="finding-item ${esc(f.severity)}">
          <div class="finding-head">
            <span class="finding-sev">${esc(t('sev.' + f.severity))}</span>
            <span class="finding-title">${esc(f.title)}</span>
            <span class="finding-owasp">${esc(f.owasp)}</span>
          </div>
          <p class="finding-detail">${esc(f.detail)}</p>
          ${f.evidence ? `<div class="finding-evidence">${esc(f.evidence)}</div>` : ''}
          <p class="finding-fix"><i class="fas fa-wrench"></i> ${esc(f.recommendation)}</p>
        </div>`,
          )
          .join('')
      : `<p class="muted-note">${esc(t('findings.none'))}</p>`;
  }

  // OWASP groups
  const owaspEl = $('#owaspResults');
  if (owaspEl) {
    const groups = Array.isArray(d.owasp) ? d.owasp : [];
    owaspEl.innerHTML = groups.length
      ? groups
          .map(
            (g) => `
        <div class="owasp-group">
          <div class="owasp-group-head">
            <span class="code">${esc(g.category)}</span>
            <span>${esc(g.name)}</span>
            <span class="num">${esc(t(g.findings.length === 1 ? 'count.finding' : 'count.findings', { n: g.findings.length }))}</span>
          </div>
          <ul>${g.findings.map((f) => `<li>${esc(f.title)} <span class="muted-note">(${esc(t('sev.' + f.severity))})</span></li>`).join('')}</ul>
        </div>`,
          )
          .join('')
      : `<p class="muted-note">${esc(t('owasp.none'))}</p>`;
  }

  // NIST bars
  const nistEl = $('#nistResults');
  if (nistEl) {
    const order = ['identify', 'protect', 'detect', 'respond', 'recover'];
    const nist = d.nist || {};
    nistEl.innerHTML = order
      .map(
        (k) => `
      <div class="nist-item">
        <span class="function-name">${k}</span>
        <div class="nist-track"><div class="nist-bar" data-value="${Number(nist[k]) || 0}"></div></div>
        <span class="function-value">${Number(nist[k]) || 0}%</span>
      </div>`,
      )
      .join('');
    requestAnimationFrame(() => {
      $$('#nistResults .nist-bar').forEach((bar) => {
        bar.style.width = `${bar.dataset.value}%`;
      });
    });
  }

  // TLS + headers + cookies
  const techEl = $('#techResults');
  if (techEl) {
    const tls = d.tls;
    const tlsRows = tls
      ? [
          [t('tls.protocol'), tls.protocol || '-', tls.protocol === 'TLSv1.3' ? 'ok' : tls.protocol === 'TLSv1.2' ? 'warn' : 'bad'],
          [t('tls.chain'), tls.authorized ? t('yes') : t('no'), tls.authorized ? 'ok' : 'bad'],
          [t('tls.issuer'), tls.issuer || '-', 'none'],
          [t('tls.validUntil'), tls.valid_to || '-', 'none'],
          [t('tls.daysLeft'), tls.days_left !== null && tls.days_left !== undefined ? String(tls.days_left) : '-', tls.days_left > 30 ? 'ok' : tls.days_left >= 0 ? 'warn' : 'bad'],
        ]
      : [[t('tls.title'), t('tls.notUsed'), 'bad']];

    const headerRows = Object.entries(d.headers || {}).map(([key, value]) => {
      const present = value !== null && value !== undefined && value !== '';
      const cls = GOOD_WHEN_PRESENT.has(key) ? (present ? 'ok' : 'bad') : present ? 'warn' : 'ok';
      const shown = present ? String(value).slice(0, 160) : t('missing');
      return [HEADER_LABELS[key] || key, shown, cls];
    });

    const cookies = Array.isArray(d.cookies) ? d.cookies : [];
    const cookieRows = cookies.length
      ? cookies.map((c) => [
          c.name,
          `${c.secure ? 'Secure' : t('cookie.noFlag', { flag: 'Secure' })} · ${c.httpOnly ? 'HttpOnly' : t('cookie.noFlag', { flag: 'HttpOnly' })} · ${c.sameSite || t('cookie.noFlag', { flag: 'SameSite' })}`,
          c.secure && c.httpOnly ? 'ok' : 'warn',
        ])
      : [[t('cookies.empty'), t('cookies.none'), 'none']];

    const rows = (list) =>
      list
        .map(
          (r) => `
        <div class="tech-row">
          <span class="k">${esc(r[0])}</span>
          <span class="v ${esc(r[2] || 'none')}">${esc(r[1])}</span>
        </div>`,
        )
        .join('');

    techEl.innerHTML = `
      <div class="tech-card">
        <h5><i class="fas fa-lock"></i> ${esc(t('tls.title'))}</h5>
        ${rows(tlsRows)}
      </div>
      <div class="tech-card">
        <h5><i class="fas fa-table-columns"></i> ${esc(t('headers.title'))}</h5>
        ${rows(headerRows)}
      </div>
      <div class="tech-card" style="grid-column: 1 / -1;">
        <h5><i class="fas fa-cookie-bite"></i> ${esc(t('cookies.title'))}</h5>
        ${rows(cookieRows)}
      </div>`;
  }

  // Recommendations
  const aiEl = $('#aiResults');
  const aiMode = $('#aiMode');
  const ai = d.ai || {};
  if (aiMode) aiMode.textContent = ai.mode === 'ai' ? `AI${ai.model ? ' · ' + ai.model : ''}` : t('recs.modeRules');
  if (aiEl) {
    const recs = Array.isArray(ai.recommendations) ? ai.recommendations : [];
    const threat = ai.threat_level
      ? `<p class="muted-note" style="margin-bottom:8px">${esc(t('recs.threat', { level: ai.threat_level }))}${ai.summary ? ' · ' + esc(ai.summary) : ''}</p>`
      : '';
    const cards = recs.length
      ? recs
          .map(
            (r) => `
        <div class="ai-rec-item">
          <div class="ai-rec-icon"><i class="fas fa-lightbulb"></i></div>
          <div class="ai-rec-content">
            <h5>${esc(r.title)}</h5>
            ${r.description ? `<p>${esc(r.description)}</p>` : ''}
          </div>
          ${r.priority ? `<span class="ai-prio ${esc(r.priority)}">${esc(t('sev.' + r.priority) || r.priority)}</span>` : ''}
        </div>`,
          )
          .join('')
      : `<p class="muted-note">${esc(t('recs.none'))}</p>`;
    aiEl.innerHTML = threat + cards;
  }
}

// ---------------------------------------------------------------- init
applyTheme(document.documentElement.getAttribute('data-theme') || 'dark');
applyLang(lang);

console.log('SOC AI loaded - bilingual, themed, real scanner API wired');
