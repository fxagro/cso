'use strict';
/**
 * MyTriv SOC Scanner API
 * Passive website security scanner with strict SSRF protection.
 * Node built-ins only - no external dependencies.
 * Bilingual output (en/id) via the `lang` request field.
 */

const http = require('http');
const https = require('https');
const dns = require('dns');
const net = require('net');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 3025);
const HOST = process.env.HOST || '127.0.0.1';
const MAX_BODY_BYTES = 512 * 1024;
const REQUEST_TIMEOUT_MS = Number(process.env.REQUEST_TIMEOUT_MS || 10000);
const MAX_REDIRECTS = 5;
const MAX_TARGETS_IN_FLIGHT = 3;

// ---------------------------------------------------------------------------
// i18n catalog
// ---------------------------------------------------------------------------

const LANGS = ['en', 'id'];
const pickLang = (v) => (LANGS.includes(String(v || '').toLowerCase()) ? String(v).toLowerCase() : 'en');

function fmt(tpl, vars) {
  return String(tpl).replace(/\{(\w+)\}/g, (m, k) => (vars && vars[k] !== undefined ? String(vars[k]) : m));
}

const T = {
  // findings: title / detail / rec
  'transport-plain-http': {
    en: { title: 'Unencrypted connection (HTTP)', detail: 'The final page is served over plain HTTP without TLS, so data can be read or modified in transit.', rec: 'Enable HTTPS with a valid certificate and redirect all HTTP traffic to HTTPS.' },
    id: { title: 'Koneksi tidak terenkripsi (HTTP)', detail: 'Halaman akhir disajikan lewat HTTP tanpa TLS, sehingga data bisa dibaca atau diubah di tengah jalan.', rec: 'Aktifkan HTTPS dengan sertifikat valid dan redirect semua trafik HTTP ke HTTPS.' },
  },
  'tls-expired': {
    en: { title: 'TLS certificate has expired', detail: 'Certificate expired on {validTo}.', rec: 'Renew the TLS certificate immediately and set up auto-renewal (e.g. certbot timer).' },
    id: { title: 'Sertifikat TLS sudah kedaluwarsa', detail: 'Sertifikat berakhir pada {validTo}.', rec: 'Perbarui sertifikat TLS segera dan pasang auto-renewal (mis. certbot timer).' },
  },
  'tls-expiring': {
    en: { title: 'TLS certificate expires soon', detail: 'The certificate expires in {days} days.', rec: 'Make sure auto-renewal runs before the certificate expires.' },
    id: { title: 'Sertifikat TLS hampir kedaluwarsa', detail: 'Sertifikat tersisa {days} hari lagi.', rec: 'Pastikan auto-renewal berjalan sebelum sertifikat kedaluwarsa.' },
  },
  'tls-old-protocol': {
    en: { title: 'Outdated TLS protocol', detail: 'Negotiated {protocol}.', rec: 'Disable TLS 1.0/1.1 and use TLS 1.2+ (ideally 1.3).' },
    id: { title: 'Protokol TLS usang', detail: 'Negosiasi memakai {protocol}.', rec: 'Nonaktifkan TLS 1.0/1.1 dan gunakan TLS 1.2+ (idealnya 1.3).' },
  },
  'tls-untrusted': {
    en: { title: 'TLS certificate is not trusted', detail: 'The certificate chain does not validate against trusted roots.', rec: 'Use a certificate from a trusted public CA (such as Let\'s Encrypt).' },
    id: { title: 'Sertifikat TLS tidak dipercaya', detail: 'Rantai sertifikat tidak lolos validasi ke root tepercaya.', rec: 'Gunakan sertifikat dari CA publik tepercaya (seperti Let\'s Encrypt).' },
  },
  'hdr-hsts-missing': {
    en: { title: 'HSTS header is missing', detail: 'Without Strict-Transport-Security, browsers may downgrade to HTTP.', rec: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains.' },
    id: { title: 'Header HSTS tidak ada', detail: 'Tanpa Strict-Transport-Security, browser bisa turun ke HTTP.', rec: 'Tambahkan Strict-Transport-Security: max-age=31536000; includeSubDomains.' },
  },
  'hdr-hsts-short': {
    en: { title: 'HSTS max-age is too short', detail: 'max-age is less than 180 days.', rec: 'Use a max-age of at least 31536000 (1 year).' },
    id: { title: 'HSTS max-age terlalu pendek', detail: 'max-age kurang dari 180 hari.', rec: 'Gunakan max-age minimal 31536000 (1 tahun).' },
  },
  'hdr-csp-missing': {
    en: { title: 'Content-Security-Policy is missing', detail: 'Without CSP, XSS and script injection are easier to exploit.', rec: "Set a strict CSP, e.g. default-src 'self'; object-src 'none'; base-uri 'none'." },
    id: { title: 'Content-Security-Policy tidak ada', detail: 'Tanpa CSP, XSS dan injeksi script lebih mudah dieksploitasi.', rec: "Terapkan CSP yang ketat, mis. default-src 'self'; object-src 'none'; base-uri 'none'." },
  },
  'hdr-csp-weak': {
    en: { title: 'CSP uses unsafe-inline/unsafe-eval', detail: 'unsafe-* directives weaken CSP XSS protection.', rec: 'Avoid unsafe-inline/unsafe-eval; use nonces or hashes for scripts.' },
    id: { title: 'CSP memakai unsafe-inline/unsafe-eval', detail: 'Direktif unsafe-* melemahkan proteksi XSS dari CSP.', rec: 'Hindari unsafe-inline/unsafe-eval; pakai nonce atau hash untuk script.' },
  },
  'hdr-xfo-missing': {
    en: { title: 'Clickjacking protection is missing', detail: 'Neither X-Frame-Options nor a CSP frame-ancestors directive is set.', rec: "Add X-Frame-Options: DENY (or frame-ancestors 'none' in CSP)." },
    id: { title: 'Proteksi clickjacking tidak ada', detail: 'Tidak ada X-Frame-Options maupun frame-ancestors di CSP.', rec: "Tambahkan X-Frame-Options: DENY (atau frame-ancestors 'none' di CSP)." },
  },
  'hdr-xcto-missing': {
    en: { title: 'X-Content-Type-Options is missing', detail: 'Browsers may sniff MIME types and execute mislabeled files.', rec: 'Add X-Content-Type-Options: nosniff.' },
    id: { title: 'X-Content-Type-Options tidak ada', detail: 'Browser bisa menebak MIME type dan menjalankan file yang salah tipe.', rec: 'Tambahkan X-Content-Type-Options: nosniff.' },
  },
  'hdr-referrer-missing': {
    en: { title: 'Referrer-Policy is missing', detail: 'Full URLs (including tokens in query strings) may leak to other sites via Referer.', rec: 'Add Referrer-Policy: strict-origin-when-cross-origin.' },
    id: { title: 'Referrer-Policy tidak ada', detail: 'URL lengkap (termasuk token di query) bisa bocor ke situs lain lewat Referer.', rec: 'Tambahkan Referrer-Policy: strict-origin-when-cross-origin.' },
  },
  'hdr-permissions-missing': {
    en: { title: 'Permissions-Policy is missing', detail: 'Sensitive browser features (camera, microphone, geolocation) are not restricted.', rec: 'Add Permissions-Policy to restrict unused features.' },
    id: { title: 'Permissions-Policy tidak ada', detail: 'Fitur browser sensitif (kamera, mikrofon, geolokasi) tidak dibatasi.', rec: 'Tambahkan Permissions-Policy untuk membatasi fitur yang tidak dipakai.' },
  },
  'info-server-banner': {
    en: { title: 'Server version is exposed', detail: 'The Server header may hint at software versions to an attacker.', rec: 'Hide the version (server_tokens off on nginx).' },
    id: { title: 'Versi server terekspos', detail: 'Header Server bisa memberi petunjuk versi software untuk penyerang.', rec: 'Sembunyikan versi (server_tokens off pada nginx).' },
  },
  'info-powered-by': {
    en: { title: 'Backend technology is exposed', detail: 'The X-Powered-By header leaks the framework in use.', rec: 'Disable the X-Powered-By header.' },
    id: { title: 'Teknologi backend terekspos', detail: 'Header X-Powered-By membocorkan framework yang dipakai.', rec: 'Matikan header X-Powered-By.' },
  },
  'cors-wildcard-credentials': {
    en: { title: 'CORS wildcard with credentials', detail: 'Access-Control-Allow-Origin: * together with credentials lets other sites read authenticated responses.', rec: 'Restrict origins to a trusted allowlist and never combine wildcard with credentials.' },
    id: { title: 'CORS wildcard dengan credentials', detail: 'Access-Control-Allow-Origin: * bersama credentials memungkinkan situs lain membaca respons terautentikasi.', rec: 'Batasi origin ke daftar domain tepercaya dan jangan gabungkan wildcard dengan credentials.' },
  },
  'cookie-not-secure': {
    en: { title: 'Cookie "{name}" without Secure flag', detail: 'The cookie can be sent over unencrypted connections.', rec: 'Add the Secure attribute to the cookie.' },
    id: { title: 'Cookie "{name}" tanpa flag Secure', detail: 'Cookie bisa terkirim lewat koneksi yang tidak terenkripsi.', rec: 'Tambahkan atribut Secure pada cookie.' },
  },
  'cookie-not-httponly': {
    en: { title: 'Cookie "{name}" without HttpOnly flag', detail: 'The cookie can be read by JavaScript if XSS occurs.', rec: 'Add the HttpOnly attribute to session cookies.' },
    id: { title: 'Cookie "{name}" tanpa flag HttpOnly', detail: 'Cookie bisa dibaca JavaScript bila ada XSS.', rec: 'Tambahkan atribut HttpOnly pada cookie sesi.' },
  },
  'cookie-no-samesite': {
    en: { title: 'Cookie "{name}" without SameSite', detail: 'The cookie may be sent on cross-site requests (CSRF).', rec: 'Add SameSite=Lax or Strict.' },
    id: { title: 'Cookie "{name}" tanpa SameSite', detail: 'Cookie bisa ikut terkirim pada request lintas situs (CSRF).', rec: 'Tambahkan SameSite=Lax atau Strict.' },
  },
  'mixed-content': {
    en: { title: 'Mixed content (HTTP resources on an HTTPS page)', detail: 'Resources are loaded over HTTP and could be modified by an attacker.', rec: 'Load all resources over HTTPS.' },
    id: { title: 'Mixed content (resource HTTP di halaman HTTPS)', detail: 'Resource dimuat lewat HTTP sehingga bisa dimodifikasi penyerang.', rec: 'Muat semua resource lewat HTTPS.' },
  },
  'form-http-action': {
    en: { title: 'Form submits data over HTTP', detail: 'Form data (possibly including passwords) is sent unencrypted.', rec: 'Change the form action to HTTPS.' },
    id: { title: 'Form mengirim data ke HTTP', detail: 'Data form (bisa termasuk password) dikirim tanpa enkripsi.', rec: 'Ubah action form ke HTTPS.' },
  },
  'password-over-http': {
    en: { title: 'Password input on an HTTP page', detail: 'The password form is served without TLS.', rec: 'Require HTTPS for every page that contains a login form.' },
    id: { title: 'Input password di halaman HTTP', detail: 'Form password disajikan tanpa TLS.', rec: 'Wajibkan HTTPS untuk semua halaman yang memuat form login.' },
  },
  'http-5xx': {
    en: { title: 'Server responded {status}', detail: 'Server errors can leak stack traces or internal details.', rec: 'Make sure error pages do not expose internal details.' },
    id: { title: 'Server membalas {status}', detail: 'Error server bisa membocorkan stack trace atau detail internal.', rec: 'Pastikan halaman error tidak menampilkan detail internal.' },
  },
  // API errors
  'err-invalid-json': { en: 'Invalid JSON body.', id: 'Body JSON tidak valid.' },
  'err-url-required': { en: 'Field "url" is required (max 2048 characters).', id: 'Field "url" wajib diisi (maks 2048 karakter).' },
  'err-invalid-url': { en: 'Invalid URL.', id: 'URL tidak valid.' },
  'err-only-http': { en: 'Only http and https URLs are allowed.', id: 'Hanya URL http dan https yang diizinkan.' },
  'err-credentials': { en: 'URLs with embedded credentials are not allowed.', id: 'URL dengan kredensial tertanam tidak diizinkan.' },
  'err-bad-port': { en: 'Only ports 80 and 443 are allowed.', id: 'Hanya port 80 dan 443 yang diizinkan.' },
  'err-dns': { en: 'DNS lookup failed for {host}.', id: 'Gagal resolve DNS untuk {host}.' },
  'err-blocked-target': { en: 'Target resolves to a non-public address and is not allowed.', id: 'Target mengarah ke alamat non-publik dan tidak diizinkan.' },
  'err-too-many-redirects': { en: 'Too many redirects.', id: 'Terlalu banyak redirect.' },
  'err-timeout': { en: 'The target did not respond in time.', id: 'Target tidak merespons tepat waktu.' },
  'err-unreachable': { en: 'Could not reach the target.', id: 'Tidak bisa menghubungi target.' },
  'err-rate-limited': { en: 'Too many scans. Try again shortly.', id: 'Terlalu banyak scan. Coba lagi sebentar.' },
  'err-busy': { en: 'Server is busy. Try again.', id: 'Server sedang sibuk. Coba lagi.' },
  'err-scan-timeout': { en: 'Scan timed out.', id: 'Scan timeout.' },
};

function tr(lang, key, vars) {
  const entry = T[key];
  if (!entry) return key;
  const val = entry[lang] !== undefined ? entry[lang] : entry.en;
  return typeof val === 'string' ? fmt(val, vars) : val;
}

class ScanError extends Error {
  constructor(code, vars) {
    super(code);
    this.code = code;
    this.vars = vars || {};
  }
}

// ---------------------------------------------------------------------------
// SSRF guard
// ---------------------------------------------------------------------------

function ipv4ToInt(ip) {
  return ip.split('.').reduce((acc, part) => ((acc << 8) >>> 0) + (Number(part) & 255), 0) >>> 0;
}

const BLOCKED_V4 = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
  ['224.0.0.0', 4], ['240.0.0.0', 4],
].map(([base, bits]) => [ipv4ToInt(base), bits]);

function isBlockedIPv4(ip) {
  const n = ipv4ToInt(ip);
  return BLOCKED_V4.some(([base, bits]) => (n >>> (32 - bits)) === (base >>> (32 - bits)));
}

function isBlockedIP(ip) {
  if (net.isIPv4(ip)) return isBlockedIPv4(ip);
  if (!net.isIPv6(ip)) return true;
  const low = ip.toLowerCase();
  if (low === '::' || low === '::1') return true;
  const mapped = low.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isBlockedIPv4(mapped[1]);
  if (/^f[cd]/.test(low)) return true;             // fc00::/7 unique local
  if (/^fe[89ab]/.test(low)) return true;          // fe80::/10 link local
  if (/^ff/.test(low)) return true;                // multicast
  if (low.startsWith('2001:db8')) return true;     // documentation
  if (low.startsWith('64:ff9b')) return true;      // NAT64
  return false;
}

function resolvePublic(hostname) {
  return new Promise((resolve, reject) => {
    dns.lookup(hostname, { all: true, verbatim: true }, (err, addrs) => {
      if (err || !addrs || !addrs.length) {
        return reject(new ScanError('err-dns', { host: hostname }));
      }
      for (const a of addrs) {
        if (isBlockedIP(a.address)) {
          return reject(new ScanError('err-blocked-target'));
        }
      }
      const chosen = addrs.find((a) => a.family === 4) || addrs[0];
      resolve(chosen);
    });
  });
}

// ---------------------------------------------------------------------------
// Bounded, pinned HTTP client
// ---------------------------------------------------------------------------

function requestOnce(urlObj, pinned, timeoutMs) {
  return new Promise((resolve, reject) => {
    const isHttps = urlObj.protocol === 'https:';
    const mod = isHttps ? https : http;
    let settled = false;
    const done = (fn, val) => {
      if (settled) return;
      settled = true;
      fn(val);
    };

    const req = mod.request(
      {
        method: 'GET',
        host: urlObj.hostname,
        port: urlObj.port || (isHttps ? 443 : 80),
        path: (urlObj.pathname || '/') + (urlObj.search || ''),
        headers: {
          'User-Agent': 'MyTriv-SOC-Scanner/1.0 (+https://soc.mytriv.com)',
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en',
          Connection: 'close',
        },
        // Pin the connection to the address we validated (defeats DNS rebinding).
        lookup: (host, opts, cb) => {
          if (opts && opts.all) return cb(null, [{ address: pinned.address, family: pinned.family }]);
          return cb(null, pinned.address, pinned.family);
        },
        servername: isHttps ? urlObj.hostname : undefined,
        rejectUnauthorized: false, // scanner inspects the cert instead of failing
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        let size = 0;
        let truncated = false;
        const socket = res.socket;
        const tlsInfo = isHttps && socket
          ? {
              protocol: socket.getProtocol ? socket.getProtocol() : null,
              authorized: socket.authorized === true,
              authorizationError: socket.authorizationError || null,
              cert: (() => {
                try {
                  const c = socket.getPeerCertificate(true) || {};
                  return c && c.subject ? {
                    subject: c.subject,
                    issuer: c.issuer,
                    valid_from: c.valid_from,
                    valid_to: c.valid_to,
                    serialNumber: c.serialNumber,
                  } : null;
                } catch (e) {
                  return null;
                }
              })(),
            }
          : null;

        res.on('data', (chunk) => {
          size += chunk.length;
          if (size <= MAX_BODY_BYTES) chunks.push(chunk);
          else if (!truncated) {
            truncated = true;
            res.destroy();
          }
        });
        res.on('end', () => done(resolve, {
          statusCode: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
          truncated,
          tlsInfo,
        }));
        res.on('error', (e) => done(reject, e));
      },
    );

    req.on('timeout', () => {
      req.destroy(new ScanError('err-timeout'));
    });
    req.on('error', (e) => done(reject, e instanceof ScanError ? e : new ScanError('err-unreachable')));
    req.end();
  });
}

async function safeFetch(inputUrl, opts = {}) {
  const timeoutMs = opts.timeoutMs || REQUEST_TIMEOUT_MS;
  let urlObj;
  try {
    urlObj = new URL(inputUrl);
  } catch (e) {
    throw new ScanError('err-invalid-url');
  }

  const redirects = [];
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    if (urlObj.protocol !== 'http:' && urlObj.protocol !== 'https:') {
      throw new ScanError('err-only-http');
    }
    if (urlObj.username || urlObj.password) {
      throw new ScanError('err-credentials');
    }
    const port = urlObj.port ? Number(urlObj.port) : (urlObj.protocol === 'https:' ? 443 : 80);
    if (port !== 80 && port !== 443) {
      throw new ScanError('err-bad-port');
    }
    const pinned = await resolvePublic(urlObj.hostname);
    const res = await requestOnce(urlObj, pinned, timeoutMs);
    if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location) {
      let next;
      try {
        next = new URL(res.headers.location, urlObj);
      } catch (e) {
        throw new ScanError('err-invalid-url');
      }
      redirects.push({ status: res.statusCode, from: urlObj.href, to: next.href });
      urlObj = next;
      continue;
    }
    return { ...res, finalUrl: urlObj.href, redirects, address: pinned.address };
  }
  throw new ScanError('err-too-many-redirects');
}

// ---------------------------------------------------------------------------
// Analysis
// ---------------------------------------------------------------------------

const SEVERITY_WEIGHT = { critical: 18, high: 8, medium: 4, low: 1, info: 0 };

const OWASP_NAMES = {
  A01: 'Broken Access Control',
  A02: 'Cryptographic Failures',
  A03: 'Injection',
  A04: 'Insecure Design',
  A05: 'Security Misconfiguration',
  A06: 'Vulnerable and Outdated Components',
  A07: 'Identification and Authentication Failures',
  A08: 'Software and Data Integrity Failures',
  A09: 'Security Logging and Monitoring Failures',
  A10: 'Server-Side Request Forgery (SSRF)',
};

function analyze(res, target, lang) {
  const findings = [];
  const h = res.headers || {};
  const isHttps = res.finalUrl.startsWith('https:');
  const body = res.body || '';
  const lower = body.toLowerCase();

  const add = (id, severity, owasp, opts = {}) => {
    findings.push({
      id,
      title: tr(lang, id).title,
      severity,
      owasp,
      detail: tr(lang, id).detail,
      evidence: opts.evidence || null,
      recommendation: tr(lang, id).rec,
    });
  };

  // Transport security
  if (!isHttps) add('transport-plain-http', 'critical', 'A02', { evidence: res.finalUrl });

  const t = res.tlsInfo;
  if (isHttps && t && t.cert && t.cert.valid_to) {
    const expires = new Date(t.cert.valid_to).getTime();
    const daysLeft = Math.floor((expires - Date.now()) / 86400000);
    if (daysLeft < 0) {
      add('tls-expired', 'critical', 'A02', {
        evidence: t.cert.issuer && t.cert.issuer.CN ? 'Issuer: ' + t.cert.issuer.CN : null,
        vars: { validTo: t.cert.valid_to },
      });
    } else if (daysLeft < 30) {
      add('tls-expiring', 'medium', 'A02', { vars: { days: daysLeft } });
    }
    if (/^(TLSv1(\.1)?|TLSv1\.0|SSLv3)$/.test(t.protocol || '')) {
      add('tls-old-protocol', 'high', 'A02', { vars: { protocol: t.protocol } });
    }
    if (t.authorized === false) {
      add('tls-untrusted', 'high', 'A02', { evidence: t.authorizationError || null });
    }
  }

  // Security headers
  if (!h['strict-transport-security']) {
    add('hdr-hsts-missing', isHttps ? 'medium' : 'low', 'A05');
  } else {
    const maxAge = Number((h['strict-transport-security'].match(/max-age=(\d+)/i) || [])[1] || 0);
    if (maxAge < 15552000) add('hdr-hsts-short', 'low', 'A05', { evidence: h['strict-transport-security'] });
  }

  const csp = h['content-security-policy'];
  if (!csp) add('hdr-csp-missing', 'medium', 'A05');
  else if (/unsafe-inline|unsafe-eval/i.test(csp)) add('hdr-csp-weak', 'low', 'A05');

  const xfo = h['x-frame-options'];
  const hasFrameAncestors = csp && /frame-ancestors/i.test(csp);
  if (!xfo && !hasFrameAncestors) add('hdr-xfo-missing', 'medium', 'A05');

  if (!h['x-content-type-options']) add('hdr-xcto-missing', 'low', 'A05');
  if (!h['referrer-policy']) add('hdr-referrer-missing', 'low', 'A05');
  if (!h['permissions-policy'] && !h['feature-policy']) add('hdr-permissions-missing', 'info', 'A05');
  if (h['server']) add('info-server-banner', 'low', 'A05', { evidence: 'Server: ' + h['server'] });
  if (h['x-powered-by']) add('info-powered-by', 'low', 'A05', { evidence: 'X-Powered-By: ' + h['x-powered-by'] });

  // CORS
  const acao = h['access-control-allow-origin'];
  const acac = h['access-control-allow-credentials'];
  if (acao === '*' && String(acac).toLowerCase() === 'true') {
    add('cors-wildcard-credentials', 'high', 'A01');
  }

  // Cookies
  const setCookies = h['set-cookie'] || [];
  const cookies = [];
  for (const raw of setCookies) {
    const [pair, ...attrs] = raw.split(';');
    const name = pair.split('=')[0].trim();
    const attrStr = attrs.join(';').toLowerCase();
    cookies.push({
      name,
      secure: /(^|;|\s)secure(\s|;|$)/.test(attrStr),
      httpOnly: /(^|;|\s)httponly(\s|;|$)/.test(attrStr),
      sameSite: (/samesite=([a-z]+)/.exec(attrStr) || [])[1] || null,
    });
  }
  for (const c of cookies) {
    if (isHttps && !c.secure) add('cookie-not-secure', 'medium', 'A07', { vars: { name: c.name } });
    if (!c.httpOnly) add('cookie-not-httponly', 'low', 'A07', { vars: { name: c.name } });
    if (!c.sameSite) add('cookie-no-samesite', 'low', 'A07', { vars: { name: c.name } });
  }

  // Page content checks (only for HTML-ish responses)
  const isHtml = /html/i.test(h['content-type'] || '') || /<html/i.test(lower.slice(0, 2000));
  if (isHtml) {
    const mixed = [];
    const httpRef = /(?:src|href)=["']http:\/\/([^"'\s>]+)/gi;
    let m;
    while ((m = httpRef.exec(body)) && mixed.length < 10) mixed.push(m[1]);
    if (isHttps && mixed.length) {
      add('mixed-content', 'medium', 'A02', { evidence: mixed.slice(0, 3).join(', ') });
    }

    if (isHttps && /<form[^>]+action=["']http:\/\//i.test(body)) {
      add('form-http-action', 'high', 'A02');
    }

    const hasPasswordInput = /<input[^>]+type=["']password["']/i.test(body);
    if (hasPasswordInput && !isHttps) add('password-over-http', 'critical', 'A07');
  }

  if (res.statusCode >= 500) add('http-5xx', 'info', 'A05', { vars: { status: res.statusCode } });

  // Aggregate
  const summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let score = 100;
  for (const f of findings) {
    summary[f.severity] = (summary[f.severity] || 0) + 1;
    score -= SEVERITY_WEIGHT[f.severity] || 0;
  }
  score = Math.max(0, Math.min(100, score));

  const byOwasp = {};
  for (const f of findings) {
    const g = byOwasp[f.owasp] || (byOwasp[f.owasp] = { category: f.owasp, name: OWASP_NAMES[f.owasp], findings: [] });
    g.findings.push(f);
  }
  const owasp = Object.values(byOwasp).sort((a, b) => a.category.localeCompare(b.category));

  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : score >= 50 ? 'E' : 'F';

  return { findings, summary, score, grade, owasp, cookies };
}

function nistScores(res, findings) {
  const h = res.headers || {};
  const isHttps = res.finalUrl.startsWith('https:');
  const has = (id, sev) => findings.some((f) => f.id === id && f.severity === sev);
  const clamp = (n) => Math.max(0, Math.min(100, Math.round(n)));
  const t = res.tlsInfo || {};
  let certDays = 0;
  if (t.cert && t.cert.valid_to) certDays = Math.floor((new Date(t.cert.valid_to) - Date.now()) / 86400000);

  return {
    identify: clamp(
      30 + (isHttps ? 25 : 0) + (t.authorized ? 20 : 0) + (res.statusCode < 400 ? 15 : 0) + (h['server'] ? 0 : 10),
    ),
    protect: clamp(
      100 -
        18 * findings.filter((f) => ['critical', 'high'].includes(f.severity)).length -
        6 * findings.filter((f) => f.severity === 'medium').length,
    ),
    detect: clamp(
      15 + (h['content-security-policy'] ? 25 : 0) + (h['x-content-type-options'] ? 15 : 0) +
        (h['referrer-policy'] ? 10 : 0) + (h['server'] ? 0 : 15) + (h['strict-transport-security'] ? 20 : 0),
    ),
    respond: clamp(20 + (h['strict-transport-security'] ? 30 : 0) + (h['content-security-policy'] ? 30 : 0) + (has('info-server-banner', 'low') ? 0 : 20)),
    recover: clamp(20 + (isHttps ? 25 : 0) + (certDays >= 30 ? 25 : 0) + (h['strict-transport-security'] ? 20 : 0) + (res.redirects.length ? 10 : 0)),
  };
}

function recommendationsFrom(findings) {
  const priority = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  return findings
    .slice()
    .sort((a, b) => priority[a.severity] - priority[b.severity])
    .slice(0, 6)
    .map((f) => ({
      title: f.recommendation,
      description: f.detail,
      priority: f.severity,
      related: f.title,
    }));
}

function threatLevel(summary) {
  if (summary.critical > 0) return 'critical';
  if (summary.high > 0) return 'high';
  if (summary.medium > 0) return 'medium';
  if (summary.low > 0) return 'low';
  return 'minimal';
}

async function aiAnalysis(findings, summary, meta, lang) {
  const ruleBased = {
    available: false,
    mode: 'rules',
    lang,
    threat_level: threatLevel(summary),
    recommendations: recommendationsFrom(findings),
  };
  const key = process.env.OPENROUTER_API_KEY;
  if (!key) return ruleBased;
  const model = process.env.OPENROUTER_MODEL || 'meta-llama/llama-3.1-8b-instruct';
  const languageName = lang === 'id' ? 'Indonesian' : 'English';
  const payload = {
    model,
    max_tokens: 600,
    temperature: 0.2,
    messages: [
      {
        role: 'system',
        content: `You are a web security analyst. Reply in ${languageName} with STRICT JSON only: {"threat_level":"minimal|low|medium|high|critical","summary":"one sentence","recommendations":[{"title":"...","priority":"critical|high|medium|low"}]}. Use only the supplied findings. Be concise.`,
      },
      {
        role: 'user',
        content: JSON.stringify({
          target: meta.target,
          final_url: meta.finalUrl,
          https: meta.isHttps,
          findings: findings.slice(0, 20).map((f) => ({ title: f.title, severity: f.severity, owasp: f.owasp })),
        }),
      },
    ],
  };
  try {
    const res = await fetchJson('https://openrouter.ai/api/v1/chat/completions', payload, key, 8000);
    const text = res && res.choices && res.choices[0] && res.choices[0].message && res.choices[0].message.content;
    if (!text) return ruleBased;
    const jsonMatch = text.match(/\{[\s\S]*\}/);
    if (!jsonMatch) return ruleBased;
    const parsed = JSON.parse(jsonMatch[0]);
    return {
      available: true,
      mode: 'ai',
      lang,
      model,
      threat_level: parsed.threat_level || threatLevel(summary),
      summary: parsed.summary || null,
      recommendations: Array.isArray(parsed.recommendations) && parsed.recommendations.length
        ? parsed.recommendations.map((r) => ({
            title: String(r.title || '').slice(0, 200),
            description: r.priority ? 'Priority: ' + String(r.priority).slice(0, 20) : '',
            priority: String(r.priority || 'medium').slice(0, 20),
          }))
        : ruleBased.recommendations,
    };
  } catch (e) {
    return ruleBased;
  }
}

function fetchJson(url, payload, key, timeoutMs) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const data = JSON.stringify(payload);
    const req = https.request(
      {
        method: 'POST',
        host: u.hostname,
        path: u.pathname + u.search,
        headers: {
          Authorization: 'Bearer ' + key,
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(data),
        },
        timeout: timeoutMs,
      },
      (res) => {
        let raw = '';
        res.on('data', (c) => { raw += c; });
        res.on('end', () => {
          try { resolve(JSON.parse(raw)); } catch (e) { reject(e); }
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

// ---------------------------------------------------------------------------
// Rate limiting + concurrency
// ---------------------------------------------------------------------------

const buckets = new Map(); // ip -> { tokens, last }
const BUCKET_CAPACITY = 10;
const REFILL_PER_SEC = 1 / 30; // one scan every 30 s

function takeToken(ip) {
  const now = Date.now();
  let b = buckets.get(ip);
  if (!b) { b = { tokens: BUCKET_CAPACITY, last: now }; buckets.set(ip, b); }
  b.tokens = Math.min(BUCKET_CAPACITY, b.tokens + ((now - b.last) / 1000) * REFILL_PER_SEC);
  b.last = now;
  if (b.tokens < 1) return false;
  b.tokens -= 1;
  return true;
}
setInterval(() => {
  const now = Date.now();
  for (const [ip, b] of buckets) if (now - b.last > 3600_000) buckets.delete(ip);
}, 600_000).unref();

let inFlight = 0;

// ---------------------------------------------------------------------------
// HTTP server
// ---------------------------------------------------------------------------

function sendJson(res, status, obj) {
  const data = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(data),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(data);
}

function sendError(res, status, lang, code, vars) {
  sendJson(res, status, { success: false, lang, error: tr(lang, code, vars), code });
}

function clientIp(req) {
  const remote = req.socket.remoteAddress || '';
  const loopback = remote === '127.0.0.1' || remote === '::1' || remote === '::ffff:127.0.0.1';
  if (loopback) {
    const fwd = String(req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (fwd) return fwd;
  }
  return remote;
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(new Error('Body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function runScan(target, lang) {
  const started = Date.now();
  const res = await safeFetch(target);
  const analysis = analyze(res, target, lang);
  const nist = nistScores(res, analysis.findings);
  const ai = await aiAnalysis(analysis.findings, analysis.summary, {
    target,
    finalUrl: res.finalUrl,
    isHttps: res.finalUrl.startsWith('https:'),
  }, lang);
  const tls = res.tlsInfo
    ? {
        protocol: res.tlsInfo.protocol,
        authorized: res.tlsInfo.authorized,
        issuer: res.tlsInfo.cert && res.tlsInfo.cert.issuer ? res.tlsInfo.cert.issuer.CN || res.tlsInfo.cert.issuer.O || null : null,
        valid_from: res.tlsInfo.cert ? res.tlsInfo.cert.valid_from : null,
        valid_to: res.tlsInfo.cert ? res.tlsInfo.cert.valid_to : null,
        days_left: res.tlsInfo.cert && res.tlsInfo.cert.valid_to
          ? Math.floor((new Date(res.tlsInfo.cert.valid_to) - Date.now()) / 86400000)
          : null,
      }
    : null;

  const watched = ['strict-transport-security', 'content-security-policy', 'x-frame-options', 'x-content-type-options', 'referrer-policy', 'permissions-policy', 'server', 'x-powered-by', 'access-control-allow-origin'];
  const headers = {};
  for (const k of watched) headers[k] = res.headers[k] || null;

  return {
    success: true,
    lang,
    scan_id: 'scan_' + crypto.randomBytes(8).toString('hex'),
    timestamp: new Date().toISOString(),
    duration_ms: Date.now() - started,
    target,
    final_url: res.finalUrl,
    status_code: res.statusCode,
    address: res.address,
    redirects: res.redirects,
    security_score: analysis.score,
    grade: analysis.grade,
    summary: analysis.summary,
    owasp: analysis.owasp,
    nist,
    tls,
    headers,
    cookies: analysis.cookies,
    findings: analysis.findings,
    ai,
    limits: {
      passive_only: true,
      note: 'Passive analysis of public responses: headers, TLS, cookies and page content. Not an active pentest.',
    },
  };
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');

  if (req.method === 'GET' && url.pathname === '/api/health') {
    return sendJson(res, 200, { ok: true, service: 'soc-scanner', version: '1.1.0', time: new Date().toISOString() });
  }

  if (url.pathname === '/api/scan') {
    if (req.method !== 'POST') return sendError(res, 405, 'en', 'err-invalid-json');

    let lang = 'en';
    let target = '';
    try {
      const raw = await readBody(req, 10 * 1024);
      const parsed = raw ? JSON.parse(raw) : {};
      lang = pickLang(parsed.lang);
      target = String(parsed.url || '').trim();
    } catch (e) {
      return sendError(res, 400, lang, 'err-invalid-json');
    }

    if (!target || target.length > 2048) {
      return sendError(res, 400, lang, 'err-url-required');
    }
    if (!/^https?:\/\//i.test(target)) {
      target = 'https://' + target;
    }

    const ip = clientIp(req);
    if (!takeToken(ip)) {
      res.setHeader('Retry-After', '30');
      return sendError(res, 429, lang, 'err-rate-limited');
    }
    if (inFlight >= MAX_TARGETS_IN_FLIGHT) {
      return sendError(res, 503, lang, 'err-busy');
    }

    inFlight += 1;
    try {
      const result = await Promise.race([
        runScan(target, lang),
        new Promise((_, reject) => setTimeout(() => reject(new ScanError('err-scan-timeout')), 25000)),
      ]);
      return sendJson(res, 200, result);
    } catch (e) {
      if (e instanceof ScanError) {
        const status = e.code === 'err-scan-timeout' ? 504 : 400;
        return sendError(res, status, lang, e.code, e.vars);
      }
      return sendError(res, 502, lang, 'err-unreachable');
    } finally {
      inFlight -= 1;
    }
  }

  return sendJson(res, 404, { success: false, error: 'Not found' });
});

server.listen(PORT, HOST, () => {
  console.log(`SOC scanner API listening on http://${HOST}:${PORT}`);
});
