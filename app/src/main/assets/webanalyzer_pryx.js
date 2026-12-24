// WebAnalyzer-Pryx v12.2 (Integrated with PryxBrowser Rust Core)
(function () {
    'use strict';
    if (window.__webAnalyzerPryxLoaded) return;
    window.__webAnalyzerPryxLoaded = true;

    // Rust native scanner bridge helper (fallback ke JS jika tidak tersedia)
    window.__pryxRustScanSecrets = function(text, sourceUrl) {
        try {
            if (window.PryxNative && typeof window.PryxNative.scanSecrets === 'function') {
                return JSON.parse(window.PryxNative.scanSecrets(text, sourceUrl));
            }
        } catch (e) {}
        return null;
    };

    window.__pryxRustScanEndpoints = function(text, origin) {
        try {
            if (window.PryxNative && typeof window.PryxNative.scanEndpoints === 'function') {
                return JSON.parse(window.PryxNative.scanEndpoints(text, origin));
            }
        } catch (e) {}
        return null;
    };

    const CACHE_MAX_AGE = 5 * 60 * 1000;
    const MAX_NETWORK_LOGS = 100;
    const FETCH_BATCH_SIZE = 4;

    const networkDetails = [];
    const tooltipStore = new Map();
    let tooltipSeq = 0;
    let tooltipListenersInitialized = false;
    let scanInProgress = false;
    let currentTab = 'stack';
    let scanRequestSeq = 0;
    let activeTooltipEl = null;
    let networkHookActive = false;
    let origNetwork = null;

    const scanCache = {
        stack: null, surface: null, plugins: null, headers: null, intel: null, secrets: null, timestamp: {}
    };

    const techDB = [
        { name: "WordPress", cat: "CMS", html: [/wp-content/, /wp-includes/, /wp-emoji/, /xmlrpc\.php/i], meta: [/WordPress/i], headers: [/X-Powered-By: WordPress/i] },
        { name: "Joomla", cat: "CMS", html: [/\/media\/system\/js\//, /com_content/, /joomla/i, /option=com_/i], meta: [/Joomla/i] },
        { name: "Drupal", cat: "CMS", html: [/drupalSettings/, /Drupal\./, /sites\/default\/files/, /drupal\.js/i], meta: [/Drupal/i] },
        { name: "Magento", cat: "CMS", html: [/Mage\.Cookies/, /mage\/cookies/, /var\/customer/, /skin\/frontend/, /Magento_/i], cookies: [/PHPSESSID/] },
        { name: "Shopify", cat: "CMS", html: [/cdn\.shopify\.com/, /myshopify\.com/, /Shopify\./, /shopifycheckout/i], headers: [/X-ShopId:/i, /X-Shopify-Variant:/i] },
        { name: "Laravel", cat: "Backend", cookies: [/laravel_session/], headers: [/Laravel/i] },
        { name: "CodeIgniter", cat: "Backend", cookies: [/ci_session/], html: [/CodeIgniter/i] },
        { name: "Django", cat: "Backend", cookies: [/csrftoken/, /sessionid/], headers: [/django/i], html: [/__admin_interface__/i] },
        { name: "Express.js", cat: "Backend", cookies: [/connect\.sid/], headers: [/Express/i] },
        { name: "React", cat: "Frontend", html: [/__REACT_DEVTOOLS_GLOBAL_HOOK__/, /react\.js/, /react\.min\.js/, /ReactDOM/, /data-reactroot/, /data-reactid/i] },
        { name: "Vue.js", cat: "Frontend", html: [/__VUE__/, /vue\.js/, /vue\.min\.js/, /data-v-/, /v-cloak/, /vue-router/i] },
        { name: "Angular", cat: "Frontend", html: [/ng-version/, /ng-app/, /angular\.js/, /angular\.min\.js/, /angular-module/i] },
        { name: "Next.js", cat: "Frontend/Static", html: [/__NEXT_DATA__/, /_next\/static/i] },
        { name: "Nuxt.js", cat: "Frontend/Static", html: [/__NUXT__/, /_nuxt\//i] },
        { name: "Nginx", cat: "Server", headers: [/nginx/i] },
        { name: "Apache", cat: "Server", headers: [/apache/i] },
        { name: "Cloudflare", cat: "CDN/WAF", headers: [/cloudflare/i, /cf-ray/i], cookies: [/__cfduid/i, /cf_clearance/i] },
        { name: "PHP", cat: "Language", headers: [/PHP/i], cookies: [/PHPSESSID/] },
        { name: "Node.js", cat: "Language", headers: [/Node\.js/i] },
        { name: "Rust", cat: "Language", headers: [/Rust/i] }
    ];

    const apiKeyPatterns = [
        { name: "AWS Access Key ID", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
        { name: "Google / Firebase API Key", re: /\bAIza[0-9A-Za-z\-_]{35}\b/g },
        { name: "GitHub Personal Token", re: /\bgh[pousr]_[A-Za-z0-9_]{36,255}\b/g },
        { name: "Stripe Secret Key", re: /\bsk_(?:live|test)_[A-Za-z0-9]{24,}\b/g },
        { name: "OpenAI API Key", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}\b/g },
        { name: "JWT Token", re: /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_.+\/-]*={0,2}/g }
    ];

    function escapeHtml(str) {
        return String(str ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function showToast(msg, type = 'success') {
        const t = document.createElement('div');
        t.textContent = msg;
        t.style.cssText = 'position:fixed;bottom:30px;left:50%;transform:translateX(-50%);padding:9px 18px;border-radius:30px;font:700 12px/1 sans-serif;z-index:2147483647;background:' + (type === 'success' ? '#00cc6a' : '#ef4444') + ';color:' + (type === 'success' ? '#000' : '#fff') + ';';
        document.body.appendChild(t);
        setTimeout(() => t.remove(), 1500);
    }

    async function scanAllAssetsForAPIsAndKeys() {
        const html = document.documentElement.innerHTML;
        const rustFindings = window.__pryxRustScanSecrets(html, location.href);
        if (rustFindings && Array.isArray(rustFindings)) {
            const rustEps = window.__pryxRustScanEndpoints(html, location.origin) || [];
            rustEps.forEach(ep => {
                rustFindings.push({ category: 'endpoint', icon: '🌐', label: 'API Endpoint', value: ep, sourceUrl: location.href });
            });
            return rustFindings;
        }
        // Fallback JS scanner
        const out = [];
        for (const p of apiKeyPatterns) {
            for (const m of html.matchAll(p.re)) {
                out.push({ category: 'key', icon: '🔑', label: p.name, value: m[0], sourceUrl: location.href });
            }
        }
        return out;
    }

    async function scanStack() {
        const html = document.documentElement.innerHTML;
        const found = [];
        for (const t of techDB) {
            let score = 0;
            if (t.html) t.html.forEach(r => { if (r.test(html)) score += 30; });
            if (score > 0) found.push({ cat: t.cat, name: t.name, score: Math.min(100, score) });
        }
        return found;
    }

    function createUI() {
        if (!document.body || document.getElementById('elite-ultra-panel')) return;
        const btn = document.createElement('div');
        btn.id = 'elite-ultra-btn';
        btn.textContent = 'PRYX';
        btn.style.cssText = 'position:fixed;bottom:24px;right:20px;width:54px;height:54px;border-radius:50%;display:grid;place-items:center;background:#1e1e26;color:#00cc6a;border:1px solid #00cc6a;font:700 11px/1 monospace;z-index:2147483647;cursor:pointer;box-shadow:0 8px 24px rgba(0,0,0,.4);';
        document.body.appendChild(btn);

        const panel = document.createElement('div');
        panel.id = 'elite-ultra-panel';
        panel.style.cssText = 'position:fixed;bottom:20px;right:10px;width:min(350px,calc(100vw - 20px));height:480px;display:none;flex-direction:column;background:#18181f;color:#e5e7eb;border:1px solid rgba(255,255,255,.12);border-radius:12px;z-index:2147483646;overflow:hidden;font:12px/1.4 monospace;';
        panel.innerHTML = '<div style="padding:10px;background:#22222b;display:flex;justify-content:space-between;align-items:center;font-weight:700;"><span>WebAnalyzer <span style="color:#00cc6a;">Pryx Rust</span></span><button id="wa-close" style="background:none;border:none;color:#ef4444;font-size:16px;cursor:pointer;">✖</button></div><div style="display:flex;gap:6px;padding:8px;background:#1e1e26;"><button id="wa-tab-stack" style="flex:1;padding:6px;border-radius:6px;border:none;background:#00cc6a;color:#000;font-weight:700;">Stack</button><button id="wa-tab-secrets" style="flex:1;padding:6px;border-radius:6px;border:none;background:#ff5050;color:#fff;font-weight:700;">🔥 Secrets (Rust)</button></div><div id="wa-content" style="flex:1;overflow:auto;padding:10px;font-size:11px;"></div>';
        document.body.appendChild(panel);

        const content = panel.querySelector('#wa-content');
        btn.addEventListener('click', async () => {
            panel.style.display = 'flex';
            btn.style.display = 'none';
            const res = await scanStack();
            content.innerHTML = res.length ? res.map(i => '<div style="padding:6px;margin-bottom:4px;background:#252530;border-left:3px solid #00cc6a;border-radius:4px;"><b>' + escapeHtml(i.name) + '</b> (' + escapeHtml(i.cat) + ') ' + i.score + '%</div>').join('') : 'No tech detected';
        });
        panel.querySelector('#wa-close').addEventListener('click', () => { panel.style.display = 'none'; btn.style.display = 'grid'; });
        panel.querySelector('#wa-tab-stack').addEventListener('click', async () => {
            const res = await scanStack();
            content.innerHTML = res.length ? res.map(i => '<div style="padding:6px;margin-bottom:4px;background:#252530;border-left:3px solid #00cc6a;border-radius:4px;"><b>' + escapeHtml(i.name) + '</b> (' + escapeHtml(i.cat) + ') ' + i.score + '%</div>').join('') : 'No tech detected';
        });
        panel.querySelector('#wa-tab-secrets').addEventListener('click', async () => {
            content.innerHTML = 'Scanning via Rust Native Engine...';
            const res = await scanAllAssetsForAPIsAndKeys();
            content.innerHTML = res.length ? res.map(i => '<div style="padding:6px;margin-bottom:4px;background:#252530;border-left:3px solid #ff5050;border-radius:4px;word-break:break-all;"><b>' + escapeHtml(i.label) + '</b><br>' + escapeHtml(i.value) + '</div>').join('') : 'No secrets/endpoints found';
        });
    }

    if (document.body) createUI();
    else document.addEventListener('DOMContentLoaded', createUI, { once: true });
})();
