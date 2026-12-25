export function compactValue(value, maxLen = 140) {
    if (value === undefined || value === null) return null;
    const str = String(value).replace(/\s+/g, ' ').trim();
    if (!str) return null;
    if (str.length <= maxLen) return str;
    return `${str.slice(0, Math.max(0, maxLen - 3))}...`;
}

export function normalizeHeaders(headers) {
    const map = {};
    if (!headers) return map;

    if (typeof headers.forEach === 'function') {
        headers.forEach((value, key) => {
            const k = String(key).toLowerCase();
            map[k] = map[k] ? `${map[k]}, ${value}` : String(value);
        });
        return map;
    }

    if (Array.isArray(headers)) {
        for (const entry of headers) {
            if (!Array.isArray(entry) || entry.length < 2) continue;
            const k = String(entry[0]).toLowerCase();
            map[k] = map[k] ? `${map[k]}, ${entry[1]}` : String(entry[1]);
        }
        return map;
    }

    for (const [key, value] of Object.entries(headers)) {
        if (value === undefined || value === null) continue;
        map[key.toLowerCase()] = Array.isArray(value) ? value.join(', ') : String(value);
    }
    return map;
}

export function scoreSecurityHeaders(rawHeaders) {
    const h = normalizeHeaders(rawHeaders);
    const hstsRaw = h['strict-transport-security'] || null;
    const cspRaw = h['content-security-policy'] || null;
    const xfoRaw = h['x-frame-options'] || null;
    const xctoRaw = h['x-content-type-options'] || null;
    const refRaw = h['referrer-policy'] || null;

    const issues = [];
    const fixes = [];
    let score = 0;

    // HSTS (30 pts)
    if (hstsRaw) {
        const match = /max-age\s*=\s*(\d+)/i.exec(hstsRaw);
        const maxAge = match ? Number(match[1]) : 0;
        if (maxAge >= 31536000) {
            score += 30;
        } else if (maxAge >= 15768000) {
            score += 22;
            issues.push('hsts_short_max_age');
            fixes.push('Increase Strict-Transport-Security max-age to >= 31536000.');
        } else {
            score += 12;
            issues.push('hsts_weak_max_age');
            fixes.push('Set Strict-Transport-Security: max-age=31536000; includeSubDomains.');
        }
    } else {
        issues.push('missing_hsts');
        fixes.push('Add Strict-Transport-Security: max-age=31536000; includeSubDomains.');
    }

    // CSP (30 pts)
    const hasCspFrameAncestors = Boolean(cspRaw && /frame-ancestors\s+/i.test(cspRaw));
    if (cspRaw) {
        const hasUnsafeEval = /'unsafe-eval'/i.test(cspRaw);
        const hasWildcardDefault = /default-src\s+[^;]*\*/i.test(cspRaw);
        const hasUnsafeInline = /'unsafe-inline'/i.test(cspRaw);
        if (!hasUnsafeEval && !hasWildcardDefault && !hasUnsafeInline) {
            score += 30;
        } else if (!hasUnsafeEval && !hasWildcardDefault) {
            score += 22;
            issues.push('csp_unsafe_inline');
            fixes.push('Replace CSP unsafe-inline with nonces or hashes.');
        } else {
            score += 15;
            issues.push('csp_weak_directive');
            fixes.push('Tighten CSP by removing unsafe-eval and wildcard default-src.');
        }
    } else {
        issues.push('missing_csp');
        fixes.push("Add Content-Security-Policy (e.g., default-src 'none'; frame-ancestors 'none').");
    }

    // X-Frame-Options (15 pts)
    if (xfoRaw) {
        const upper = xfoRaw.trim().toUpperCase();
        if (upper === 'DENY' || upper === 'SAMEORIGIN') {
            score += 15;
        } else {
            score += 8;
            issues.push('weak_x_frame_options');
            fixes.push('Set X-Frame-Options to DENY or SAMEORIGIN.');
        }
    } else if (hasCspFrameAncestors) {
        score += 15;
    } else {
        issues.push('missing_x_frame_options');
        fixes.push('Add X-Frame-Options: DENY (or CSP frame-ancestors).');
    }

    // X-Content-Type-Options (15 pts)
    if (xctoRaw && xctoRaw.trim().toLowerCase() === 'nosniff') {
        score += 15;
    } else {
        issues.push('missing_x_content_type_options');
        fixes.push('Add X-Content-Type-Options: nosniff.');
    }

    // Referrer-Policy (10 pts)
    if (refRaw) {
        const lower = refRaw.trim().toLowerCase();
        const strongPolicies = new Set([
            'no-referrer',
            'same-origin',
            'strict-origin',
            'strict-origin-when-cross-origin',
            'no-referrer-when-downgrade',
            'origin-when-cross-origin',
        ]);
        if (strongPolicies.has(lower)) {
            score += 10;
        } else {
            score += 5;
            issues.push('weak_referrer_policy');
            fixes.push('Use Referrer-Policy: strict-origin-when-cross-origin.');
        }
    } else {
        issues.push('missing_referrer_policy');
        fixes.push('Add Referrer-Policy: strict-origin-when-cross-origin.');
    }

    let grade = 'F';
    if (score >= 90) grade = 'A+';
    else if (score >= 80) grade = 'A';
    else if (score >= 70) grade = 'B';
    else if (score >= 55) grade = 'C';
    else if (score >= 40) grade = 'D';

    return {
        securityHeaders: {
            hsts: compactValue(hstsRaw, 100),
            csp: compactValue(cspRaw, 140),
            xFrameOptions: compactValue(xfoRaw, 40),
            xContentTypeOptions: compactValue(xctoRaw, 40),
            referrerPolicy: compactValue(refRaw, 60),
            grade,
        },
        score,
        issues,
        fixes,
    };
}

export function analyzeCorsHeaders(preflightHeaders, fallbackHeaders, requestOrigin) {
    const pre = normalizeHeaders(preflightHeaders);
    const getH = normalizeHeaders(fallbackHeaders);

    const allowOrigin = pre['access-control-allow-origin'] || getH['access-control-allow-origin'] || null;
    const allowMethods = pre['access-control-allow-methods'] || getH['access-control-allow-methods'] || null;
    const allowHeaders = pre['access-control-allow-headers'] || getH['access-control-allow-headers'] || null;
    const allowCredsRaw = pre['access-control-allow-credentials'] || getH['access-control-allow-credentials'] || '';
    const credentialsAllowed = allowCredsRaw.trim().toLowerCase() === 'true';

    const issues = [];
    const fixes = [];

    const originMatches = Boolean(
        allowOrigin &&
        (allowOrigin.trim() === '*' ||
            (requestOrigin && allowOrigin.trim().toLowerCase() === requestOrigin.trim().toLowerCase()))
    );
    const wildcardWithCredentials = Boolean(allowOrigin && allowOrigin.trim() === '*' && credentialsAllowed);

    if (wildcardWithCredentials) {
        issues.push('cors_wildcard_with_credentials');
        fixes.push('Do not combine Access-Control-Allow-Origin: * with Allow-Credentials: true.');
    }

    const corsReady = originMatches && !wildcardWithCredentials;

    return {
        cors: {
            allowOrigin: compactValue(allowOrigin, 80),
            allowMethods: compactValue(allowMethods, 80),
            allowHeaders: compactValue(allowHeaders, 100),
            credentialsAllowed,
            corsReady,
        },
        wildcardWithCredentials,
        issues,
        fixes,
    };
}

export function computeHealthScore({
    statusCode,
    latencyMs,
    redirectCount,
    redirectError,
    isHttps,
    tls,
    securityScore,
    wildcardWithCredentials,
    jsonReady,
}) {
    let score = 100;

    if (!statusCode || statusCode <= 0) {
        return 0;
    } else if (statusCode >= 500) {
        score -= 40;
    } else if (statusCode >= 400) {
        score -= 20;
    } else if (statusCode >= 300) {
        score -= 10;
    }

    if (redirectError) {
        score -= 15;
    } else if (redirectCount > 2) {
        score -= 5;
    }

    if (isHttps) {
        if (tls) {
            if (!tls.valid) {
                score -= 35;
            } else if (typeof tls.daysUntilExpiry === 'number') {
                if (tls.daysUntilExpiry <= 0) score -= 35;
                else if (tls.daysUntilExpiry <= 7) score -= 20;
                else if (tls.daysUntilExpiry <= 30) score -= 10;
            }
            if (tls.protocol === 'TLSv1' || tls.protocol === 'TLSv1.1') {
                score -= 15;
            }
        }
    } else {
        score -= 25;
    }

    if (typeof securityScore === 'number') {
        score -= Math.round((100 - Math.max(0, Math.min(100, securityScore))) * 0.25);
    }

    if (wildcardWithCredentials) {
        score -= 10;
    }

    if (typeof latencyMs === 'number') {
        if (latencyMs > 3000) score -= 15;
        else if (latencyMs > 1500) score -= 10;
        else if (latencyMs > 500) score -= 5;
    }

    if (jsonReady === false) {
        score -= 10;
    }

    return Math.max(0, Math.min(100, Math.round(score)));
}

export function enforcePayloadBudget(record, maxBytes = 2048) {
    const out = structuredClone(record);
    const sizeOf = (obj) => Buffer.byteLength(JSON.stringify(obj), 'utf8');

    if (sizeOf(out) < maxBytes) return out;

    // Step 1: tighten verbose header strings
    if (out.securityHeaders) {
        for (const key of ['csp', 'hsts', 'referrerPolicy', 'xFrameOptions', 'xContentTypeOptions']) {
            if (out.securityHeaders[key]) {
                out.securityHeaders[key] = compactValue(out.securityHeaders[key], 48);
            }
        }
    }
    if (out.cors) {
        for (const key of ['allowOrigin', 'allowMethods', 'allowHeaders']) {
            if (out.cors[key]) {
                out.cors[key] = compactValue(out.cors[key], 40);
            }
        }
    }
    if (out.tls) {
        if (out.tls.issuer) out.tls.issuer = compactValue(out.tls.issuer, 48);
        if (out.tls.subject) out.tls.subject = compactValue(out.tls.subject, 48);
        if (out.tls.cipher) out.tls.cipher = compactValue(out.tls.cipher, 32);
    }
    if (sizeOf(out) < maxBytes) return out;

    // Step 2: cap redirect chain and DNS record arrays
    if (Array.isArray(out.redirectChain) && out.redirectChain.length > 3) {
        out.redirectChain = out.redirectChain.slice(0, 3);
    }
    if (out.dns) {
        if (Array.isArray(out.dns.aRecords)) out.dns.aRecords = out.dns.aRecords.slice(0, 3);
        if (Array.isArray(out.dns.aaaaRecords)) out.dns.aaaaRecords = out.dns.aaaaRecords.slice(0, 2);
    }
    if (sizeOf(out) < maxBytes) return out;

    // Step 3: trim recommendedFixes and issues concisely
    if (Array.isArray(out.recommendedFixes)) {
        out.recommendedFixes = out.recommendedFixes.slice(0, 4).map((f) => compactValue(f, 64));
    }
    if (Array.isArray(out.issues)) {
        out.issues = out.issues.slice(0, 6).map((i) => compactValue(i, 48));
    }
    if (sizeOf(out) < maxBytes) return out;

    // Step 4: aggressive fallback trim
    if (out.securityHeaders) {
        out.securityHeaders.csp = out.securityHeaders.csp ? '[truncated]' : null;
        out.securityHeaders.hsts = out.securityHeaders.hsts ? compactValue(out.securityHeaders.hsts, 24) : null;
    }
    if (Array.isArray(out.recommendedFixes)) out.recommendedFixes = out.recommendedFixes.slice(0, 2);
    if (Array.isArray(out.redirectChain)) out.redirectChain = out.redirectChain.slice(0, 1);
    return out;
}
