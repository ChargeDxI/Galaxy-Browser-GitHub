/*
    GALAXY BROWSER PROXY SERVER
    ============================

    Galaxy Browser UI:
        http://127.0.0.1:3000

    Galaxy Web Proxy:
        http://127.0.0.1:3001

    Run:
        node server.js

    Requirements:
        Node.js 18+

    No npm packages required.
*/

"use strict";

const http = require("node:http");
const https = require("node:https");
const net = require("node:net");
const fs = require("node:fs");
const path = require("node:path");
const dns = require("node:dns").promises;
const { URL } = require("node:url");

const UI_HOST = "127.0.0.1";
const UI_PORT = 3000;

const PROXY_HOST = "127.0.0.1";
const PROXY_PORT = 3001;

const ROOT = __dirname;
const INDEX_HTML = path.join(ROOT, "index.html");

const MAX_RESPONSE = 80 * 1024 * 1024;
const MAX_REQUEST_BODY = 50 * 1024 * 1024;
const REQUEST_TIMEOUT = 45000;

const GALAXY_ORIGIN = `http://${PROXY_HOST}:${PROXY_PORT}`;

/* =========================================================
   COOKIE JAR
   ========================================================= */

const cookieJar = new Map();

function cookieKey(url) {
    return url.hostname.toLowerCase();
}

function parseSetCookie(setCookie) {
    if (!setCookie) return null;

    const first = setCookie.split(";")[0];
    const eq = first.indexOf("=");

    if (eq <= 0) return null;

    const name = first.slice(0, eq).trim();
    const value = first.slice(eq + 1).trim();

    if (!name) return null;

    const cookie = {
        name,
        value,
        path: "/",
        expires: null,
        secure: false,
        httpOnly: false
    };

    for (const rawPart of setCookie.split(";").slice(1)) {
        const part = rawPart.trim();
        const lower = part.toLowerCase();

        if (lower === "secure") {
            cookie.secure = true;
        } else if (lower === "httponly") {
            cookie.httpOnly = true;
        } else if (lower.startsWith("path=")) {
            cookie.path = part.slice(5) || "/";
        } else if (lower.startsWith("expires=")) {
            const d = new Date(part.slice(8));
            if (!Number.isNaN(d.getTime())) {
                cookie.expires = d.getTime();
            }
        } else if (lower.startsWith("max-age=")) {
            const seconds = Number(part.slice(8));
            if (Number.isFinite(seconds)) {
                cookie.expires = Date.now() + seconds * 1000;
            }
        }
    }

    return cookie;
}

function storeCookies(url, setCookies) {
    if (!Array.isArray(setCookies)) return;

    const key = cookieKey(url);

    if (!cookieJar.has(key)) {
        cookieJar.set(key, []);
    }

    const list = cookieJar.get(key);

    for (const raw of setCookies) {
        const cookie = parseSetCookie(raw);
        if (!cookie) continue;

        const index = list.findIndex(c => c.name === cookie.name);

        if (cookie.expires !== null && cookie.expires <= Date.now()) {
            if (index >= 0) list.splice(index, 1);
            continue;
        }

        if (index >= 0) {
            list[index] = cookie;
        } else {
            list.push(cookie);
        }
    }
}

function getCookieHeader(url) {
    const list = cookieJar.get(cookieKey(url));

    if (!list || !list.length) return "";

    const now = Date.now();

    for (let i = list.length - 1; i >= 0; i--) {
        if (list[i].expires !== null && list[i].expires <= now) {
            list.splice(i, 1);
        }
    }

    return list
        .filter(c => {
            if (c.secure && url.protocol !== "https:") return false;

            const requestPath = url.pathname || "/";
            return requestPath.startsWith(c.path || "/");
        })
        .map(c => `${c.name}=${c.value}`)
        .join("; ");
}

/* =========================================================
   SECURITY / HOST VALIDATION
   ========================================================= */

function isPrivateIPv4(host) {
    const parts = host.split(".").map(Number);

    if (
        parts.length !== 4 ||
        parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)
    ) {
        return false;
    }

    const [a, b] = parts;

    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;

    return false;
}

function isPrivateIPv6(host) {
    const h = host.toLowerCase();

    if (h === "::1") return true;
    if (h.startsWith("fc")) return true;
    if (h.startsWith("fd")) return true;
    if (h.startsWith("fe80:")) return true;

    return false;
}

function isLiteralIP(host) {
    return net.isIP(host) !== 0;
}

async function isUnsafeHost(hostname) {
    const host = hostname.toLowerCase();

    if (
        host === "localhost" ||
        host.endsWith(".local") ||
        host === "localhost.localdomain"
    ) {
        return true;
    }

    if (isLiteralIP(host)) {
        if (net.isIP(host) === 4) {
            return isPrivateIPv4(host);
        }

        return isPrivateIPv6(host);
    }

    try {
        const results = await dns.lookup(host, {
            all: true,
            verbatim: true
        });

        return results.some(record => {
            if (record.family === 4) {
                return isPrivateIPv4(record.address);
            }

            return isPrivateIPv6(record.address);
        });
    } catch {
        return false;
    }
}

async function validateTarget(target) {
    let url;

    try {
        url = new URL(target);
    } catch {
        throw new Error("Invalid target URL.");
    }

    if (!["http:", "https:"].includes(url.protocol)) {
        throw new Error("Only HTTP and HTTPS websites are supported.");
    }

    if (!url.hostname) {
        throw new Error("Missing hostname.");
    }

    if (await isUnsafeHost(url.hostname)) {
        throw new Error("Local/private network targets are blocked.");
    }

    return url;
}

/* =========================================================
   URL HELPERS
   ========================================================= */

function makeProxyURL(target) {
    return `${GALAXY_ORIGIN}/proxy?url=${encodeURIComponent(target)}`;
}

function makeWebSocketProxyURL(target) {
    return `${GALAXY_ORIGIN.replace(/^http/, "ws")}/proxy-ws?url=${encodeURIComponent(target)}`;
}

function absoluteURL(value, base) {
    if (!value) return null;

    const trimmed = value.trim();

    if (
        !trimmed ||
        trimmed.startsWith("#") ||
        trimmed.startsWith("data:") ||
        trimmed.startsWith("blob:") ||
        trimmed.startsWith("javascript:") ||
        trimmed.startsWith("mailto:") ||
        trimmed.startsWith("tel:")
    ) {
        return null;
    }

    try {
        return new URL(trimmed, base).href;
    } catch {
        return null;
    }
}

function rewriteURLAttribute(value, base) {
    const absolute = absoluteURL(value, base);

    if (!absolute) {
        return value;
    }

    if (!/^https?:\/\//i.test(absolute)) {
        return value;
    }

    return makeProxyURL(absolute);
}

/* =========================================================
   HTML REWRITER
   ========================================================= */

function rewriteHTML(html, targetURL) {
    const base = new URL(targetURL);

    /*
        Remove <base>. Otherwise the browser may resolve later
        relative URLs against the remote origin instead of Galaxy.
    */
    html = html.replace(
        /<base\b[^>]*>/gi,
        ""
    );

    /*
        Rewrite normal URL-bearing attributes.
    */
    const attributes = [
        "href",
        "src",
        "action",
        "poster",
        "data-src",
        "data-href"
    ];

    for (const attr of attributes) {
        const regex = new RegExp(
            `(${attr}\\s*=\\s*)(["'])(.*?)\\2`,
            "gi"
        );

        html = html.replace(regex, (full, prefix, quote, value) => {
            const rewritten = rewriteURLAttribute(value, base);
            return `${prefix}${quote}${rewritten}${quote}`;
        });
    }

    /*
        srcset.
    */
    html = html.replace(
        /(srcset\s*=\s*)(["'])(.*?)\2/gi,
        (full, prefix, quote, value) => {
            const items = value
                .split(",")
                .map(item => {
                    const pieces = item.trim().split(/\s+/);
                    if (!pieces[0]) return item;

                    const rewritten = rewriteURLAttribute(
                        pieces[0],
                        base
                    );

                    pieces[0] = rewritten;
                    return pieces.join(" ");
                });

            return `${prefix}${quote}${items.join(", ")}${quote}`;
        }
    );

    /*
        CSS url(...)
    */
    html = html.replace(
        /url\(\s*(["']?)([^"')]+)\1\s*\)/gi,
        (full, quote, value) => {
            const rewritten = rewriteURLAttribute(value, base);

            if (rewritten === value) {
                return full;
            }

            return `url("${rewritten}")`;
        }
    );

    /*
        CSS @import.
    */
    html = html.replace(
        /(@import\s+)(["'])(.*?)\2/gi,
        (full, prefix, quote, value) => {
            const rewritten = rewriteURLAttribute(value, base);
            return `${prefix}${quote}${rewritten}${quote}`;
        }
    );

    /*
        Meta refresh.
    */
    html = html.replace(
        /(<meta\b[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["'][^"']*url=)([^"']+)(["'])/gi,
        (full, prefix, value, quote) => {
            const rewritten = rewriteURLAttribute(
                value.trim(),
                base
            );

            return `${prefix}${rewritten}${quote}`;
        }
    );

    /*
        Inject the Galaxy bridge.
    */
    const bridge = createBridgeScript(targetURL);

    if (/<head\b[^>]*>/i.test(html)) {
        html = html.replace(
            /<head\b[^>]*>/i,
            match => `${match}\n${bridge}\n`
        );
    } else {
        html = `${bridge}\n${html}`;
    }

    return html;
}

/* =========================================================
   GALAXY BRIDGE
   ========================================================= */

function createBridgeScript(targetURL) {
    const escaped = JSON.stringify(targetURL);

    return `
<script>
(() => {
    "use strict";

    const GALAXY_PROXY = ${JSON.stringify(GALAXY_ORIGIN)};
    const TARGET = ${escaped};

    window.__GALAXY_TARGET_URL__ = TARGET;

    function absolute(value) {
        try {
            return new URL(value, window.__GALAXY_TARGET_URL__).href;
        } catch {
            return value;
        }
    }

    function proxyURL(value) {
        const u = absolute(value);

        if (!/^https?:\\\\/\\\\//i.test(u)) {
            return value;
        }

        if (u.startsWith(GALAXY_PROXY + "/proxy")) {
            return u;
        }

        return GALAXY_PROXY +
            "/proxy?url=" +
            encodeURIComponent(u);
    }

    function websocketURL(value) {
        let u = absolute(value);

        u = u.replace(/^http:/i, "ws:");
        u = u.replace(/^https:/i, "wss:");

        return GALAXY_PROXY.replace(/^http:/i, "ws:") +
            "/proxy-ws?url=" +
            encodeURIComponent(u);
    }

    function report(url, title) {
        try {
            window.parent.postMessage({
                type: "GALAXY_PAGE_UPDATE",
                url: url,
                title: title || document.title || ""
            }, GALAXY_PROXY);
        } catch {}
    }

    function currentURL() {
        return window.__GALAXY_TARGET_URL__ || TARGET;
    }

    /*
        fetch
    */
    const originalFetch = window.fetch;

    if (originalFetch) {
        window.fetch = function(input, init) {
            try {
                if (typeof input === "string") {
                    input = proxyURL(input);
                } else if (input && input.url) {
                    input = new Request(
                        proxyURL(input.url),
                        input
                    );
                }
            } catch {}

            return originalFetch.call(this, input, init);
        };
    }

    /*
        XMLHttpRequest
    */
    const originalOpen = XMLHttpRequest.prototype.open;

    XMLHttpRequest.prototype.open = function(
        method,
        url,
        async,
        user,
        password
    ) {
        try {
            url = proxyURL(url);
        } catch {}

        return originalOpen.call(
            this,
            method,
            url,
            async,
            user,
            password
        );
    };

    /*
        EventSource / SSE
    */
    if (window.EventSource) {
        const OriginalEventSource = window.EventSource;

        window.EventSource = function(url, config) {
            return new OriginalEventSource(
                proxyURL(url),
                config
            );
        };

        window.EventSource.prototype =
            OriginalEventSource.prototype;

        window.EventSource.CONNECTING =
            OriginalEventSource.CONNECTING;

        window.EventSource.OPEN =
            OriginalEventSource.OPEN;

        window.EventSource.CLOSED =
            OriginalEventSource.CLOSED;
    }

    /*
        sendBeacon
    */
    if (navigator.sendBeacon) {
        const originalBeacon =
            navigator.sendBeacon.bind(navigator);

        navigator.sendBeacon = function(url, data) {
            return originalBeacon(
                proxyURL(url),
                data
            );
        };
    }

    /*
        WebSocket.
    */
    if (window.WebSocket) {
        const OriginalWebSocket = window.WebSocket;

        window.WebSocket = function(url, protocols) {
            const wsURL = websocketURL(url);

            if (protocols === undefined) {
                return new OriginalWebSocket(wsURL);
            }

            return new OriginalWebSocket(
                wsURL,
                protocols
            );
        };

        window.WebSocket.prototype =
            OriginalWebSocket.prototype;

        window.WebSocket.CONNECTING =
            OriginalWebSocket.CONNECTING;

        window.WebSocket.OPEN =
            OriginalWebSocket.OPEN;

        window.WebSocket.CLOSING =
            OriginalWebSocket.CLOSING;

        window.WebSocket.CLOSED =
            OriginalWebSocket.CLOSED;
    }

    /*
        window.open
    */
    const originalWindowOpen = window.open;

    window.open = function(url, target, features) {
        if (!url) {
            return originalWindowOpen.call(
                window,
                url,
                target,
                features
            );
        }

        try {
            return originalWindowOpen.call(
                window,
                proxyURL(url),
                target,
                features
            );
        } catch {
            return originalWindowOpen.call(
                window,
                url,
                target,
                features
            );
        }
    };

    /*
        History API.
    */
    const originalPushState =
        history.pushState.bind(history);

    const originalReplaceState =
        history.replaceState.bind(history);

    history.pushState = function(state, title, url) {
        const result = originalPushState(
            state,
            title,
            url
        );

        try {
            const next = absolute(url);

            if (/^https?:\\\\/\\\\//i.test(next)) {
                window.__GALAXY_TARGET_URL__ = next;
                report(next, document.title);
            }
        } catch {}

        return result;
    };

    history.replaceState = function(state, title, url) {
        const result = originalReplaceState(
            state,
            title,
            url
        );

        try {
            const next = absolute(url);

            if (/^https?:\\\\/\\\\//i.test(next)) {
                window.__GALAXY_TARGET_URL__ = next;
                report(next, document.title);
            }
        } catch {}

        return result;
    };

    /*
        location changes.
    */
    window.addEventListener("popstate", () => {
        report(
            window.__GALAXY_TARGET_URL__,
            document.title
        );
    });

    /*
        Form submissions.
    */
    document.addEventListener(
        "submit",
        event => {
            try {
                const form = event.target;

                if (!form || !form.action) return;

                const action = absolute(form.action);

                if (/^https?:\\\\/\\\\//i.test(action)) {
                    form.action = proxyURL(action);
                }
            } catch {}
        },
        true
    );

    /*
        Link clicks.
    */
    document.addEventListener(
        "click",
        event => {
            try {
                const link = event.target.closest &&
                    event.target.closest("a[href]");

                if (!link) return;

                const href = link.getAttribute("href");

                if (!href) return;

                const absoluteHref = absolute(href);

                if (/^https?:\\\\/\\\\//i.test(absoluteHref)) {
                    link.href = proxyURL(absoluteHref);
                }
            } catch {}
        },
        true
    );

    /*
        Report initial page.
    */
    function initialReport() {
        report(
            window.__GALAXY_TARGET_URL__,
            document.title
        );
    }

    if (document.readyState === "loading") {
        document.addEventListener(
            "DOMContentLoaded",
            initialReport,
            { once: true }
        );
    } else {
        initialReport();
    }

    /*
        Title changes.
    */
    let lastTitle = document.title;

    setInterval(() => {
        if (document.title !== lastTitle) {
            lastTitle = document.title;

            report(
                window.__GALAXY_TARGET_URL__,
                document.title
            );
        }
    }, 500);

})();
</script>
`;
}

/* =========================================================
   REQUEST HEADERS
   ========================================================= */

function buildForwardHeaders(req, targetURL) {
    const headers = {};

    const allowed = [
        "accept",
        "accept-language",
        "content-type",
        "content-length",
        "authorization",
        "range",
        "if-none-match",
        "if-modified-since",
        "cache-control",
        "pragma",
        "user-agent",
        "referer",
        "origin"
    ];

    for (const name of allowed) {
        const value = req.headers[name];

        if (value !== undefined) {
            headers[name] = value;
        }
    }

    /*
        The remote site should see its own host,
        not 127.0.0.1:3001.
    */
    headers.host = targetURL.host;

    /*
        Cookies belong to the remote target.
    */
    const cookies = getCookieHeader(targetURL);

    if (cookies) {
        headers.cookie = cookies;
    } else {
        delete headers.cookie;
    }

    /*
        These are hop-by-hop headers and must not be
        forwarded through the normal HTTP proxy request.
    */
    delete headers.connection;
    delete headers["proxy-connection"];
    delete headers["transfer-encoding"];
    delete headers.upgrade;

    return headers;
}

/* =========================================================
   RESPONSE HEADERS
   ========================================================= */

function buildResponseHeaders(remoteHeaders, targetURL) {
    const output = {};

    const blocked = new Set([
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "content-encoding"
    ]);

    for (const [key, value] of Object.entries(remoteHeaders)) {
        const lower = key.toLowerCase();

        if (blocked.has(lower)) {
            continue;
        }

        /*
            The remote page is now inside Galaxy's iframe,
            so these headers would prevent embedding.
        */
        if (
            lower === "x-frame-options" ||
            lower === "content-security-policy"
        ) {
            continue;
        }

        if (
            lower === "cross-origin-opener-policy" ||
            lower === "cross-origin-embedder-policy" ||
            lower === "cross-origin-resource-policy"
        ) {
            continue;
        }

        /*
            Redirects must stay inside Galaxy.
        */
        if (lower === "location") {
            try {
                const absolute = new URL(value, targetURL).href;
                output.location = makeProxyURL(absolute);
            } catch {
                output.location = value;
            }

            continue;
        }

        /*
            Access-Control-Allow-Origin can otherwise conflict
            with the proxy origin.
        */
        if (
            lower === "access-control-allow-origin" ||
            lower === "access-control-allow-credentials"
        ) {
            continue;
        }

        output[key] = value;
    }

    return output;
}

/* =========================================================
   ERROR PAGE
   ========================================================= */

function sendError(res, status, title, message, target) {
    const safe = value =>
        String(value || "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");

    const html = `<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>${safe(title)}</title>
<style>
html,body{
    margin:0;
    width:100%;
    height:100%;
    background:#070a12;
    color:#eef4ff;
    font-family:Segoe UI,Arial,sans-serif;
}
body{
    display:flex;
    align-items:center;
    justify-content:center;
}
.card{
    width:min(720px,calc(100% - 40px));
    background:#0d1322;
    border:1px solid #263858;
    border-radius:18px;
    padding:30px;
    box-shadow:0 20px 80px #0009;
}
h1{
    margin:0 0 12px;
    font-size:25px;
}
p{
    color:#aab8d4;
    line-height:1.6;
}
.url{
    margin-top:15px;
    padding:12px;
    background:#070b14;
    border:1px solid #202d46;
    border-radius:10px;
    word-break:break-all;
    color:#8fc8ff;
}
button{
    margin-top:18px;
    padding:11px 16px;
    border:0;
    border-radius:9px;
    background:#3b82f6;
    color:white;
    cursor:pointer;
    font-weight:600;
}
</style>
</head>
<body>
<div class="card">
    <h1>Galaxy could not connect</h1>
    <p>${safe(message)}</p>
    <div class="url">${safe(target)}</div>
    <button onclick="location.reload()">Try Again</button>
</div>
</body>
</html>`;

    res.writeHead(status, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store"
    });

    res.end(html);
}

/* =========================================================
   READ REQUEST BODY
   ========================================================= */

function readRequestBody(req) {
    return new Promise((resolve, reject) => {
        let size = 0;
        const chunks = [];

        req.on("data", chunk => {
            size += chunk.length;

            if (size > MAX_REQUEST_BODY) {
                reject(new Error("Request body is too large."));
                req.destroy();
                return;
            }

            chunks.push(chunk);
        });

        req.on("end", () => {
            resolve(Buffer.concat(chunks));
        });

        req.on("error", reject);
    });
}

/* =========================================================
   PROXY REQUEST
   ========================================================= */

async function proxyRequest(req, res) {
    const requestURL = new URL(
        req.url,
        `http://${req.headers.host}`
    );

    const encoded = requestURL.searchParams.get("url");

    if (!encoded) {
        sendError(
            res,
            400,
            "Missing URL",
            "Galaxy did not receive a target URL.",
            ""
        );
        return;
    }

    let target;

    try {
        target = await validateTarget(encoded);
    } catch (error) {
        sendError(
            res,
            403,
            "Blocked Target",
            error.message,
            encoded
        );
        return;
    }

    let body = null;

    try {
        if (req.method !== "GET" && req.method !== "HEAD") {
            body = await readRequestBody(req);
        }
    } catch (error) {
        sendError(
            res,
            413,
            "Request Failed",
            error.message,
            target.href
        );
        return;
    }

    const transport =
        target.protocol === "https:"
            ? https
            : http;

    const headers = buildForwardHeaders(
        req,
        target
    );

    /*
        Some applications reject a request with an
        incorrect Origin header. Make it match the
        remote site's origin.
    */
    if (headers.origin) {
        headers.origin = target.origin;
    }

    if (headers.referer) {
        try {
            headers.referer = new URL(
                headers.referer,
                target
            ).href;
        } catch {
            delete headers.referer;
        }
    }

    const options = {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port ||
            (target.protocol === "https:" ? 443 : 80),
        method: req.method,
        path: target.pathname + target.search,
        headers
    };

    const upstream = transport.request(
        options,
        async remote => {
            clearTimeout(timer);

            /*
                Save cookies BEFORE sending the response.
            */
            storeCookies(
                target,
                remote.headers["set-cookie"]
            );

            let responseHeaders =
                buildResponseHeaders(
                    remote.headers,
                    target
                );

            const contentType =
                String(
                    remote.headers["content-type"] || ""
                ).toLowerCase();

            const isHTML =
                contentType.includes("text/html") ||
                contentType.includes("application/xhtml+xml");

            const isCSS =
                contentType.includes("text/css");

            /*
                HTML/CSS must be buffered so URLs can be
                rewritten. Other resources stream directly.
            */
            if (isHTML || isCSS) {
                const chunks = [];
                let size = 0;

                remote.on("data", chunk => {
                    size += chunk.length;

                    if (size <= MAX_RESPONSE) {
                        chunks.push(chunk);
                    } else {
                        remote.destroy();
                    }
                });

                remote.on("end", () => {
                    if (size > MAX_RESPONSE) {
                        sendError(
                            res,
                            502,
                            "Response Too Large",
                            "The remote application returned too much data.",
                            target.href
                        );
                        return;
                    }

                    let buffer = Buffer.concat(chunks);

                    /*
                        Upstream encoding was removed from the
                        response headers. Decode as UTF-8.
                    */
                    let text = buffer.toString("utf8");

                    if (isHTML) {
                        text = rewriteHTML(
                            text,
                            target.href
                        );
                    } else if (isCSS) {
                        text = rewriteCSS(
                            text,
                            target.href
                        );
                    }

                    buffer = Buffer.from(
                        text,
                        "utf8"
                    );

                    responseHeaders["content-type"] =
                        responseHeaders["content-type"] ||
                        (
                            isHTML
                                ? "text/html; charset=utf-8"
                                : "text/css; charset=utf-8"
                        );

                    responseHeaders["content-length"] =
                        Buffer.byteLength(buffer);

                    res.writeHead(
                        remote.statusCode || 200,
                        responseHeaders
                    );

                    res.end(buffer);
                });

                remote.on("error", error => {
                    if (!res.headersSent) {
                        sendError(
                            res,
                            502,
                            "Application Connection Error",
                            error.message,
                            target.href
                        );
                    }
                });

                return;
            }

            /*
                Normal resources stream directly.
            */
            responseHeaders["cache-control"] =
                responseHeaders["cache-control"] ||
                "no-cache";

            res.writeHead(
                remote.statusCode || 200,
                responseHeaders
            );

            remote.pipe(res);

            remote.on("error", error => {
                if (!res.headersSent) {
                    sendError(
                        res,
                        502,
                        "Resource Error",
                        error.message,
                        target.href
                    );
                } else {
                    res.destroy();
                }
            });
        }
    );

    const timer = setTimeout(() => {
        upstream.destroy(
            new Error("Upstream request timed out.")
        );
    }, REQUEST_TIMEOUT);

    upstream.on("error", error => {
        clearTimeout(timer);

        if (!res.headersSent) {
            sendError(
                res,
                502,
                "Connection Failed",
                error.message,
                target.href
            );
        } else {
            res.destroy();
        }
    });

    if (body && body.length) {
        upstream.write(body);
    }

    upstream.end();
}

/* =========================================================
   CSS REWRITER
   ========================================================= */

function rewriteCSS(css, targetURL) {
    const base = new URL(targetURL);

    css = css.replace(
        /url\(\s*(["']?)([^"')]+)\1\s*\)/gi,
        (full, quote, value) => {
            const rewritten =
                rewriteURLAttribute(
                    value,
                    base
                );

            if (rewritten === value) {
                return full;
            }

            return `url("${rewritten}")`;
        }
    );

    css = css.replace(
        /(@import\s+)(["'])(.*?)\2/gi,
        (full, prefix, quote, value) => {
            const rewritten =
                rewriteURLAttribute(
                    value,
                    base
                );

            return `${prefix}${quote}${rewritten}${quote}`;
        }
    );

    return css;
}

/* =========================================================
   WEBSOCKET PROXY
   ========================================================= */

async function handleWebSocketUpgrade(
    req,
    clientSocket,
    head
) {
    const incoming = new URL(
        req.url,
        GALAXY_ORIGIN
    );

    if (incoming.pathname !== "/proxy-ws") {
        clientSocket.destroy();
        return;
    }

    const encoded =
        incoming.searchParams.get("url");

    if (!encoded) {
        clientSocket.destroy();
        return;
    }

    let target;

    try {
        target = await validateTarget(
            encoded
        );
    } catch {
        clientSocket.destroy();
        return;
    }

    if (!["ws:", "wss:"].includes(target.protocol)) {
        clientSocket.destroy();
        return;
    }

    const isTLS = target.protocol === "wss:";

    const transport = isTLS ? https : http;

    const headers = {
        "Host": target.host,
        "Origin": target.origin
    };

    const cookie = getCookieHeader(
        new URL(
            target.href.replace(
                /^ws:/i,
                "http:"
            ).replace(
                /^wss:/i,
                "https:"
            )
        )
    );

    if (cookie) {
        headers.Cookie = cookie;
    }

    /*
        Forward WebSocket handshake headers.
    */
    for (const name of [
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-protocol",
        "sec-websocket-extensions"
    ]) {
        const value = req.headers[name];

        if (value) {
            headers[name] = value;
        }
    }

    const port =
        target.port ||
        (isTLS ? 443 : 80);

    const options = {
        protocol: isTLS ? "https:" : "http:",
        hostname: target.hostname,
        port,
        method: "GET",
        path: target.pathname + target.search,
        headers
    };

    const upstream = transport.request(
        options
    );

    upstream.on(
        "upgrade",
        (remoteResponse, remoteSocket, remoteHead) => {
            const status =
                remoteResponse.statusCode || 101;

            let headerText =
                `HTTP/1.1 ${status} ${
                    remoteResponse.statusMessage ||
                    "Switching Protocols"
                }\r\n`;

            for (
                const [name, value]
                of Object.entries(
                    remoteResponse.headers
                )
            ) {
                if (
                    value === undefined ||
                    value === null
                ) {
                    continue;
                }

                if (Array.isArray(value)) {
                    for (const v of value) {
                        headerText +=
                            `${name}: ${v}\r\n`;
                    }
                } else {
                    headerText +=
                        `${name}: ${value}\r\n`;
                }
            }

            headerText += "\r\n";

            clientSocket.write(
                headerText
            );

            if (remoteHead &&
                remoteHead.length) {
                clientSocket.write(
                    remoteHead
                );
            }

            if (head && head.length) {
                remoteSocket.write(
                    head
                );
            }

            remoteSocket.pipe(
                clientSocket
            );

            clientSocket.pipe(
                remoteSocket
            );

            remoteSocket.on(
                "error",
                () => {
                    clientSocket.destroy();
                }
            );

            clientSocket.on(
                "error",
                () => {
                    remoteSocket.destroy();
                }
            );

            remoteSocket.on(
                "close",
                () => {
                    clientSocket.destroy();
                }
            );

            clientSocket.on(
                "close",
                () => {
                    remoteSocket.destroy();
                }
            );
        }
    );

    upstream.on(
        "response",
        response => {
            /*
                It wasn't actually a WebSocket upgrade.
            */
            response.resume();
            clientSocket.destroy();
        }
    );

    upstream.on(
        "error",
        () => {
            clientSocket.destroy();
        }
    );

    upstream.end();
}

/* =========================================================
   GALAXY UI SERVER
   ========================================================= */

const uiServer = http.createServer(
    (req, res) => {
        const requestURL =
            new URL(
                req.url,
                `http://${req.headers.host}`
            );

        if (
            requestURL.pathname === "/health"
        ) {
            const payload = JSON.stringify({
                ok: true,
                galaxy: true,
                proxy: true,
                proxyPort: PROXY_PORT,
                websocket: true,
                time: new Date().toISOString()
            });

            res.writeHead(200, {
                "Content-Type":
                    "application/json",
                "Cache-Control":
                    "no-store"
            });

            res.end(payload);
            return;
        }

        if (
            requestURL.pathname === "/" ||
            requestURL.pathname === "/index.html"
        ) {
            fs.readFile(
                INDEX_HTML,
                (error, data) => {
                    if (error) {
                        res.writeHead(
                            500,
                            {
                                "Content-Type":
                                    "text/plain; charset=utf-8"
                            }
                        );

                        res.end(
                            "index.html could not be loaded."
                        );

                        return;
                    }

                    res.writeHead(
                        200,
                        {
                            "Content-Type":
                                "text/html; charset=utf-8",
                            "Cache-Control":
                                "no-cache"
                        }
                    );

                    res.end(data);
                }
            );

            return;
        }

        res.writeHead(404, {
            "Content-Type":
                "text/plain; charset=utf-8"
        });

        res.end("Galaxy Browser: Not Found");
    }
);

/* =========================================================
   PROXY SERVER
   ========================================================= */

const proxyServer = http.createServer(
    async (req, res) => {
        try {
            const url = new URL(
                req.url,
                GALAXY_ORIGIN
            );

            if (
                url.pathname === "/health"
            ) {
                const payload = JSON.stringify({
                    ok: true,
                    service: "Galaxy Proxy",
                    port: PROXY_PORT,
                    websocket: true,
                    cookies: cookieJar.size,
                    time: new Date().toISOString()
                });

                res.writeHead(200, {
                    "Content-Type":
                        "application/json",
                    "Cache-Control":
                        "no-store"
                });

                res.end(payload);
                return;
            }

            if (
                url.pathname !== "/proxy"
            ) {
                res.writeHead(404, {
                    "Content-Type":
                        "text/plain; charset=utf-8"
                });

                res.end(
                    "Galaxy Proxy: Not Found"
                );

                return;
            }

            await proxyRequest(
                req,
                res
            );
        } catch (error) {
            if (!res.headersSent) {
                sendError(
                    res,
                    500,
                    "Galaxy Proxy Error",
                    error.message,
                    ""
                );
            } else {
                res.destroy();
            }
        }
    }
);

/*
    IMPORTANT:
    Node's HTTP server emits "upgrade" for
    WebSocket handshakes. Without this listener,
    WebSocket applications will fail.
*/
proxyServer.on(
    "upgrade",
    (req, socket, head) => {
        handleWebSocketUpgrade(
            req,
            socket,
            head
        ).catch(() => {
            socket.destroy();
        });
    }
);

/* =========================================================
   START
   ========================================================= */

uiServer.listen(
    UI_PORT,
    UI_HOST,
    () => {
        console.log("");
        console.log(
            "========================================"
        );
        console.log(
            "        GALAXY BROWSER ONLINE"
        );
        console.log(
            "========================================"
        );
        console.log(
            `Galaxy UI:  http://${UI_HOST}:${UI_PORT}`
        );
        console.log(
            `Proxy:      http://${PROXY_HOST}:${PROXY_PORT}`
        );
        console.log(
            `UI Health:  http://${UI_HOST}:${UI_PORT}/health`
        );
        console.log(
            `Proxy Health:http://${PROXY_HOST}:${PROXY_PORT}/health`
        );
        console.log(
            "WebSocket:  ENABLED"
        );
        console.log(
            "Cookies:    ENABLED"
        );
        console.log(
            "API/Fetch:  ENABLED"
        );
        console.log(
            "Redirects:  ENABLED"
        );
        console.log(
            "========================================"
        );
        console.log("");
    }
);

proxyServer.listen(
    PROXY_PORT,
    PROXY_HOST,
    () => {
        console.log(
            `Galaxy proxy listening on ${GALAXY_ORIGIN}`
        );
    }
);

/* =========================================================
   CLEAN SHUTDOWN
   ========================================================= */

function shutdown() {
    console.log(
        "\nShutting down Galaxy Browser..."
    );

    uiServer.close();
    proxyServer.close();

    setTimeout(
        () => process.exit(0),
        500
    );
}

process.on(
    "SIGINT",
    shutdown
);

process.on(
    "SIGTERM",
    shutdown
);

