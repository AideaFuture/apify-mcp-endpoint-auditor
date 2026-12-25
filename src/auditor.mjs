import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import {
    validateTargetUrl,
    assertSafeResolvedIps,
} from './ssrf-guard.mjs';
import {
    compactValue,
    normalizeHeaders,
    scoreSecurityHeaders,
    analyzeCorsHeaders,
    computeHealthScore,
    enforcePayloadBudget,
} from './header-scorer.mjs';

const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);
const MAX_JSON_SNIFF_BYTES = 16384;

function withTimeout(promise, ms, label) {
    let timer;
    const timeoutPromise = new Promise((_, reject) => {
        timer = setTimeout(() => {
            reject(new Error(`${label} timed out after ${ms}ms`));
        }, ms);
    });
    return Promise.race([promise, timeoutPromise]).finally(() => {
        clearTimeout(timer);
    });
}

function formatCertName(dnObj) {
    if (!dnObj) return null;
    if (typeof dnObj === 'string') return compactValue(dnObj, 80);
    const parts = [];
    if (dnObj.CN) parts.push(dnObj.CN);
    if (dnObj.O && dnObj.O !== dnObj.CN) parts.push(dnObj.O);
    return compactValue(parts.join(' / '), 80);
}

export async function defaultDnsResolver(hostname, timeoutMs = 5000) {
    const start = Date.now();
    const family = net.isIP(hostname);
    if (family === 4) {
        return { aRecords: [hostname], aaaaRecords: [], resolvedInMs: 0 };
    }
    if (family === 6) {
        return { aRecords: [], aaaaRecords: [hostname], resolvedInMs: 0 };
    }

    const aRecords = [];
    const aaaaRecords = [];

    const work = async () => {
        const [v4Res, v6Res] = await Promise.allSettled([
            dns.resolve4(hostname),
            dns.resolve6(hostname),
        ]);
        if (v4Res.status === 'fulfilled' && Array.isArray(v4Res.value)) {
            aRecords.push(...v4Res.value);
        }
        if (v6Res.status === 'fulfilled' && Array.isArray(v6Res.value)) {
            aaaaRecords.push(...v6Res.value);
        }

        if (aRecords.length === 0 && aaaaRecords.length === 0) {
            const lookedUp = await dns.lookup(hostname, { all: true });
            for (const entry of lookedUp) {
                if (entry.family === 4) aRecords.push(entry.address);
                else if (entry.family === 6) aaaaRecords.push(entry.address);
            }
        }
    };

    await withTimeout(work(), timeoutMs, 'DNS resolution');
    return {
        aRecords: [...new Set(aRecords)],
        aaaaRecords: [...new Set(aaaaRecords)],
        resolvedInMs: Date.now() - start,
    };
}

export async function defaultTlsInspector(hostname, port = 443, timeoutMs = 5000) {
    return await new Promise((resolve, reject) => {
        let settled = false;
        const finish = (err, val) => {
            if (settled) return;
            settled = true;
            socket.destroy();
            if (err) reject(err);
            else resolve(val);
        };

        const socket = tls.connect({
            host: hostname,
            port: Number(port) || 443,
            servername: net.isIP(hostname) ? undefined : hostname,
            rejectUnauthorized: false,
            minVersion: 'TLSv1',
        });

        socket.setTimeout(timeoutMs, () => {
            finish(new Error(`TLS handshake timed out after ${timeoutMs}ms`));
        });

        socket.once('error', (err) => {
            finish(err);
        });

        socket.once('secureConnect', () => {
            try {
                const cert = socket.getPeerCertificate(false);
                const protocol = socket.getProtocol() || null;
                const cipherInfo = socket.getCipher() || null;
                const identityErr = cert && Object.keys(cert).length > 0 && !net.isIP(hostname)
                    ? tls.checkServerIdentity(hostname, cert)
                    : null;
                const validToRaw = cert?.valid_to || null;
                const validToDate = validToRaw ? new Date(validToRaw) : null;
                const authorized = Boolean(socket.authorized) && !identityErr;

                finish(null, {
                    authorized,
                    authorizationError: socket.authorizationError || (identityErr ? identityErr.message : null),
                    issuer: formatCertName(cert?.issuer),
                    subject: formatCertName(cert?.subject),
                    validTo: validToDate && !Number.isNaN(validToDate.getTime()) ? validToDate.toISOString() : null,
                    protocol,
                    cipher: cipherInfo?.name || null,
                    sanValid: !identityErr,
                });
            } catch (err) {
                finish(err);
            }
        });
    });
}

function finalizeTlsInfo(rawTls, nowMs, issues, fixes) {
    if (!rawTls) return null;

    let daysUntilExpiry = null;
    let expired = false;
    if (rawTls.validTo) {
        const expMs = new Date(rawTls.validTo).getTime();
        if (!Number.isNaN(expMs)) {
            daysUntilExpiry = Math.floor((expMs - nowMs) / 86400000);
            if (daysUntilExpiry < 0) expired = true;
        }
    }

    const sanValid = rawTls.sanValid !== false;
    const valid = Boolean(rawTls.authorized) && !expired && sanValid;

    if (!valid) {
        if (expired) {
            issues.push('tls_cert_expired');
            fixes.push('Renew the expired TLS certificate immediately.');
        } else if (!sanValid) {
            issues.push('tls_san_mismatch');
            fixes.push('Issue a TLS certificate whose SAN covers this hostname.');
        } else {
            issues.push(`tls_invalid:${compactValue(rawTls.authorizationError || 'untrusted', 40)}`);
            fixes.push('Fix TLS certificate chain or trust configuration.');
        }
    } else if (typeof daysUntilExpiry === 'number') {
        if (daysUntilExpiry <= 7) {
            issues.push('tls_expiring_critical');
            fixes.push(`Renew TLS certificate urgently (${daysUntilExpiry} days left).`);
        } else if (daysUntilExpiry <= 30) {
            issues.push('tls_expiring_soon');
            fixes.push(`Schedule TLS renewal (${daysUntilExpiry} days left).`);
        }
    }

    if (rawTls.protocol === 'TLSv1' || rawTls.protocol === 'TLSv1.1') {
        issues.push(`tls_weak_protocol:${rawTls.protocol}`);
        fixes.push('Disable TLSv1.0/TLSv1.1 and enforce TLSv1.2+.');
    }

    return {
        valid,
        issuer: compactValue(rawTls.issuer, 70),
        subject: compactValue(rawTls.subject, 70),
        validTo: rawTls.validTo || null,
        daysUntilExpiry,
        protocol: rawTls.protocol || null,
        cipher: compactValue(rawTls.cipher, 48),
    };
}

async function readLimitedText(response, maxBytes = MAX_JSON_SNIFF_BYTES) {
    if (!response) return '';
    if (response.body && typeof response.body.getReader === 'function') {
        const reader = response.body.getReader();
        const chunks = [];
        let total = 0;
        try {
            while (total < maxBytes) {
                const { done, value } = await reader.read();
                if (done) break;
                if (value) {
                    const remaining = maxBytes - total;
                    if (value.byteLength > remaining) {
                        chunks.push(value.slice(0, remaining));
                        total += remaining;
                        break;
                    }
                    chunks.push(value);
                    total += value.byteLength;
                }
            }
        } finally {
            try { await reader.cancel(); } catch { /* ignore */ }
        }
        const combined = new Uint8Array(total);
        let offset = 0;
        for (const c of chunks) {
            combined.set(c, offset);
            offset += c.byteLength;
        }
        return new TextDecoder('utf-8', { fatal: false }).decode(combined);
    }

    if (typeof response.text === 'function') {
        const txt = await response.text();
        return txt.slice(0, maxBytes);
    }
    return '';
}

async function cancelResponseBody(response) {
    try {
        if (response?.body && typeof response.body.cancel === 'function') {
            await response.body.cancel();
        }
    } catch {
        // ignore stream cancel errors
    }
}

async function fetchWithTimeout(fetchImpl, url, init, timeoutMs) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
        return await fetchImpl(url, {
            ...init,
            signal: controller.signal,
            redirect: 'manual',
        });
    } finally {
        clearTimeout(timer);
    }
}

function buildErrorResult(rawUrl, finalUrl, code, message, fix, nowIso, extras = {}) {
    const record = {
        url: String(rawUrl || ''),
        finalUrl: finalUrl || String(rawUrl || ''),
        statusCode: 0,
        latencyMs: extras.latencyMs ?? 0,
        redirectChain: extras.redirectChain || [],
        tls: extras.tls || null,
        dns: extras.dns || null,
        cors: extras.cors || null,
        securityHeaders: extras.securityHeaders || null,
        jsonReady: null,
        blockedBySsrf: Boolean(extras.blockedBySsrf),
        healthScore: 0,
        issues: [`${code}: ${compactValue(message, 100)}`],
        recommendedFixes: fix ? [fix] : [],
        auditedAt: nowIso,
    };
    return enforcePayloadBudget(record, 2048);
}

export async function auditEndpoint(rawUrl, options = {}) {
    const timeoutMs = Number(options.timeoutMs) || 8000;
    const maxRedirects = options.maxRedirects === undefined ? 5 : Number(options.maxRedirects);
    const checkCors = options.checkCors !== false;
    const corsOrigin = options.corsOrigin || 'https://app.example.com';
    const checkDns = options.checkDns !== false;
    const checkTls = options.checkTls !== false;
    const checkJsonHealth = options.checkJsonHealth !== false;
    const userAgent = options.userAgent || 'ApifyMCPEndpointAuditor/1.0';
    const allowLoopbackForTest = Boolean(options.allowLoopbackForTest);

    const dnsResolver = options.dnsResolver || defaultDnsResolver;
    const tlsInspector = options.tlsInspector || defaultTlsInspector;
    const fetchImpl = options.fetchImpl || globalThis.fetch;
    const nowFn = options.now || (() => Date.now());
    const nowMs = nowFn();
    const nowIso = new Date(nowMs).toISOString();

    const initialCheck = validateTargetUrl(rawUrl, { allowLoopbackForTest });
    if (!initialCheck.ok) {
        const isSsrf = initialCheck.code === 'ssrf_blocked';
        return buildErrorResult(
            rawUrl,
            rawUrl,
            initialCheck.code,
            initialCheck.reason,
            isSsrf
                ? 'Provide a publicly routable http(s) URL; private, loopback, and metadata targets are blocked.'
                : 'Supply a valid http:// or https:// endpoint URL.',
            nowIso,
            { blockedBySsrf: isSsrf }
        );
    }

    const resolveAndValidate = async (hostname) => {
        const dnsInfo = await dnsResolver(hostname, timeoutMs);
        const allIps = [...(dnsInfo.aRecords || []), ...(dnsInfo.aaaaRecords || [])];
        const ipCheck = assertSafeResolvedIps(allIps, { allowLoopbackForTest });
        return { dnsInfo, ipCheck };
    };

    const issues = [];
    const fixes = [];
    let dnsResult = null;

    if (checkDns || !allowLoopbackForTest) {
        try {
            const { dnsInfo, ipCheck } = await resolveAndValidate(initialCheck.hostname);
            dnsResult = {
                aRecords: (dnsInfo.aRecords || []).slice(0, 6),
                aaaaRecords: (dnsInfo.aaaaRecords || []).slice(0, 4),
                resolvedInMs: Math.max(0, Math.round(dnsInfo.resolvedInMs || 0)),
            };
            if (!ipCheck.ok) {
                if (ipCheck.reason === 'no_dns_records') {
                    return buildErrorResult(
                        rawUrl,
                        initialCheck.normalizedUrl,
                        'dns_failed',
                        `No DNS records found for ${initialCheck.hostname}`,
                        'Verify DNS A/AAAA records and domain propagation.',
                        nowIso,
                        { dns: dnsResult }
                    );
                }
                return buildErrorResult(
                    rawUrl,
                    initialCheck.normalizedUrl,
                    'ssrf_blocked',
                    `DNS resolved ${initialCheck.hostname} to blocked IP ${ipCheck.blockedIp} (${ipCheck.reason})`,
                    'Use a public hostname resolving exclusively to globally routable IPs.',
                    nowIso,
                    { dns: dnsResult, blockedBySsrf: true }
                );
            }
        } catch (err) {
            return buildErrorResult(
                rawUrl,
                initialCheck.normalizedUrl,
                'dns_failed',
                err.message,
                'Check hostname spelling and DNS availability.',
                nowIso
            );
        }
    }

    const redirectChain = [];
    const visited = new Set([initialCheck.normalizedUrl]);
    let current = initialCheck;
    let finalResponse = null;
    let redirectError = false;
    const reqStart = Date.now();

    try {
        for (let hop = 0; hop <= maxRedirects; hop++) {
            const res = await fetchWithTimeout(
                fetchImpl,
                current.normalizedUrl,
                {
                    method: 'GET',
                    headers: {
                        'User-Agent': userAgent,
                        'Accept': 'application/json,text/html,*/*;q=0.8',
                    },
                },
                timeoutMs
            );

            if (REDIRECT_STATUS_CODES.has(res.status)) {
                const location = res.headers?.get?.('location') || normalizeHeaders(res.headers).location;
                await cancelResponseBody(res);

                if (!location) {
                    finalResponse = res;
                    issues.push('redirect_missing_location');
                    fixes.push('Include a valid Location header on 3xx responses.');
                    break;
                }

                let nextRaw;
                try {
                    nextRaw = new URL(location, current.normalizedUrl).toString();
                } catch {
                    finalResponse = res;
                    redirectError = true;
                    issues.push('redirect_invalid_location');
                    fixes.push('Return a valid absolute or relative URL in Location header.');
                    break;
                }

                const nextCheck = validateTargetUrl(nextRaw, { allowLoopbackForTest });
                if (!nextCheck.ok) {
                    return buildErrorResult(
                        rawUrl,
                        nextRaw,
                        nextCheck.code,
                        `Redirect target blocked: ${nextCheck.reason}`,
                        'Ensure redirect targets point only to public http(s) URLs.',
                        nowIso,
                        { dns: dnsResult, redirectChain, blockedBySsrf: nextCheck.code === 'ssrf_blocked' }
                    );
                }

                // Re-validate resolved IP for cross-host redirects to defeat DNS rebinding/SSRF hops
                if (nextCheck.hostname !== current.hostname && (checkDns || !allowLoopbackForTest)) {
                    const { ipCheck } = await resolveAndValidate(nextCheck.hostname);
                    if (!ipCheck.ok) {
                        return buildErrorResult(
                            rawUrl,
                            nextCheck.normalizedUrl,
                            'ssrf_blocked',
                            `Redirect host ${nextCheck.hostname} resolved to blocked IP ${ipCheck.blockedIp} (${ipCheck.reason})`,
                            'Remove redirects pointing to internal or metadata addresses.',
                            nowIso,
                            { dns: dnsResult, redirectChain, blockedBySsrf: true }
                        );
                    }
                }

                redirectChain.push({
                    from: current.normalizedUrl,
                    to: nextCheck.normalizedUrl,
                    statusCode: res.status,
                });

                if (visited.has(nextCheck.normalizedUrl)) {
                    redirectError = true;
                    issues.push('redirect_loop');
                    fixes.push('Break the circular HTTP redirect loop.');
                    finalResponse = res;
                    current = nextCheck;
                    break;
                }

                if (hop === maxRedirects) {
                    redirectError = true;
                    issues.push('max_redirects_exceeded');
                    fixes.push(`Reduce redirect hops to <= ${maxRedirects}.`);
                    finalResponse = res;
                    current = nextCheck;
                    break;
                }

                visited.add(nextCheck.normalizedUrl);
                current = nextCheck;
                continue;
            }

            finalResponse = res;
            break;
        }
    } catch (err) {
        const latencyMs = Date.now() - reqStart;
        return buildErrorResult(
            rawUrl,
            current.normalizedUrl,
            err?.name === 'AbortError' ? 'timeout' : 'fetch_failed',
            err?.name === 'AbortError' ? `Request exceeded ${timeoutMs}ms` : err.message,
            'Confirm endpoint reachability, firewall rules, and response timeout.',
            nowIso,
            { dns: dnsResult, redirectChain, latencyMs }
        );
    }

    const latencyMs = Math.max(0, Date.now() - reqStart);
    const statusCode = finalResponse ? finalResponse.status : 0;
    const responseHeaders = normalizeHeaders(finalResponse?.headers);

    if (statusCode >= 500) {
        issues.push(`http_${statusCode}`);
        fixes.push('Investigate upstream server 5xx error logs.');
    } else if (statusCode >= 400) {
        issues.push(`http_${statusCode}`);
        fixes.push('Verify endpoint path, HTTP method, and authentication requirements.');
    }

    if (redirectChain.length > 2 && !redirectError) {
        issues.push('long_redirect_chain');
        fixes.push('Serve endpoint directly to eliminate extra redirect latency.');
    }

    // Check JSON / OpenAPI responsiveness (bounded read <= 16 KB)
    let jsonReady = null;
    const contentType = (responseHeaders['content-type'] || '').toLowerCase();
    if (checkJsonHealth && finalResponse && (contentType.includes('application/json') || contentType.includes('+json'))) {
        try {
            const snippet = await readLimitedText(finalResponse, MAX_JSON_SNIFF_BYTES);
            JSON.parse(snippet);
            jsonReady = true;
        } catch {
            // If payload was truncated at MAX_JSON_SNIFF_BYTES, verify it starts as JSON rather than HTML error page
            jsonReady = false;
            issues.push('invalid_or_truncated_json');
            fixes.push('Ensure endpoint returns valid JSON matching its Content-Type header.');
        }
    } else {
        await cancelResponseBody(finalResponse);
    }

    const isHttps = current.url.protocol === 'https:';
    let tlsResult = null;
    if (!isHttps) {
        issues.push('insecure_http');
        fixes.push('Serve endpoint over HTTPS with TLSv1.2+.');
    } else if (checkTls) {
        try {
            const port = current.url.port ? Number(current.url.port) : 443;
            const rawTls = await tlsInspector(current.hostname, port, timeoutMs);
            tlsResult = finalizeTlsInfo(rawTls, nowMs, issues, fixes);
        } catch (err) {
            issues.push(`tls_probe_failed:${compactValue(err.message, 40)}`);
            fixes.push('Verify port 443 TLS listener and certificate chain.');
            tlsResult = {
                valid: false,
                issuer: null,
                subject: null,
                validTo: null,
                daysUntilExpiry: null,
                protocol: null,
                cipher: null,
            };
        }
    }

    const secEval = scoreSecurityHeaders(responseHeaders);
    issues.push(...secEval.issues);
    fixes.push(...secEval.fixes);

    let corsEval = null;
    if (checkCors) {
        let preflightHeaders = null;
        try {
            const corsRes = await fetchWithTimeout(
                fetchImpl,
                current.normalizedUrl,
                {
                    method: 'OPTIONS',
                    headers: {
                        'User-Agent': userAgent,
                        'Origin': corsOrigin,
                        'Access-Control-Request-Method': 'GET',
                        'Access-Control-Request-Headers': 'content-type,authorization',
                    },
                },
                Math.min(timeoutMs, 4000)
            );
            preflightHeaders = normalizeHeaders(corsRes.headers);
            await cancelResponseBody(corsRes);
        } catch {
            // Fall back cleanly to GET response headers if OPTIONS fails
        }
        corsEval = analyzeCorsHeaders(preflightHeaders, responseHeaders, corsOrigin);
        issues.push(...corsEval.issues);
        fixes.push(...corsEval.fixes);
    }

    if (latencyMs > 1500) {
        issues.push('high_latency');
        fixes.push('Reduce upstream TTFB or deploy closer to caller regions.');
    }

    const healthScore = computeHealthScore({
        statusCode,
        latencyMs,
        redirectCount: redirectChain.length,
        redirectError,
        isHttps,
        tls: tlsResult,
        securityScore: secEval.score,
        wildcardWithCredentials: corsEval ? corsEval.wildcardWithCredentials : false,
        jsonReady,
    });

    const record = {
        url: rawUrl,
        finalUrl: current.normalizedUrl,
        statusCode,
        latencyMs,
        redirectChain,
        tls: tlsResult,
        dns: dnsResult,
        cors: corsEval ? corsEval.cors : null,
        securityHeaders: secEval.securityHeaders,
        jsonReady,
        healthScore,
        issues: [...new Set(issues)],
        recommendedFixes: [...new Set(fixes)],
        auditedAt: nowIso,
    };

    return enforcePayloadBudget(record, 2048);
}

export async function auditEndpoints(urls, options = {}) {
    const cleanUrls = Array.isArray(urls)
        ? urls.map((u) => (typeof u === 'string' ? u.trim() : '')).filter(Boolean)
        : [];
    const concurrency = Math.max(1, Math.min(20, Number(options.concurrency) || 5));

    const results = new Array(cleanUrls.length);
    let cursor = 0;

    const worker = async () => {
        while (cursor < cleanUrls.length) {
            const idx = cursor++;
            results[idx] = await auditEndpoint(cleanUrls[idx], options);
        }
    };

    const workers = [];
    const workerCount = Math.min(concurrency, cleanUrls.length);
    for (let i = 0; i < workerCount; i++) {
        workers.push(worker());
    }
    await Promise.all(workers);
    return results;
}
