import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
    validateTargetUrl,
    isPrivateOrBlockedIp,
    assertSafeResolvedIps,
} from '../src/ssrf-guard.mjs';
import {
    scoreSecurityHeaders,
    analyzeCorsHeaders,
    enforcePayloadBudget,
} from '../src/header-scorer.mjs';
import {
    auditEndpoint,
    auditEndpoints,
} from '../src/auditor.mjs';
import {
    runActorFlow,
    CHARGE_EVENT_NAME,
} from '../src/main.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');

let server;
let baseUrl;
let closedPortUrl;

before(async () => {
    server = http.createServer((req, res) => {
        const url = new URL(req.url, 'http://127.0.0.1');

        if (url.pathname === '/ok') {
            if (req.method === 'OPTIONS') {
                res.writeHead(204, {
                    'Access-Control-Allow-Origin': req.headers.origin || '*',
                    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
                    'Access-Control-Allow-Headers': 'content-type,authorization',
                    'Access-Control-Allow-Credentials': 'true',
                });
                res.end();
                return;
            }
            res.writeHead(200, {
                'Content-Type': 'application/json; charset=utf-8',
                'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
                'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
                'X-Frame-Options': 'DENY',
                'X-Content-Type-Options': 'nosniff',
                'Referrer-Policy': 'strict-origin-when-cross-origin',
            });
            res.end(JSON.stringify({ openapi: '3.1.0', status: 'ok' }));
            return;
        }

        if (url.pathname === '/cors-bad') {
            res.writeHead(200, {
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': '*',
                'Access-Control-Allow-Credentials': 'true',
            });
            res.end(JSON.stringify({ ok: true }));
            return;
        }

        if (url.pathname === '/bad-json') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end('<html>not json</html>');
            return;
        }

        if (url.pathname === '/huge-headers') {
            const giantPolicy = `default-src 'self' ${Array.from({ length: 180 }, (_, i) => `https://cdn${i}.example.org`).join(' ')}`;
            res.writeHead(200, {
                'Content-Type': 'application/json',
                'Content-Security-Policy': giantPolicy,
                'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
                'Access-Control-Allow-Origin': '*',
                'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,PATCH,OPTIONS,HEAD',
                'Access-Control-Allow-Headers': 'x-custom-1,x-custom-2,x-custom-3,x-custom-4,authorization,content-type',
            });
            res.end(JSON.stringify({ ok: true }));
            return;
        }

        if (url.pathname === '/ssrf-redirect') {
            res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
            res.end();
            return;
        }

        if (url.pathname === '/loop-a') {
            res.writeHead(302, { Location: '/loop-b' });
            res.end();
            return;
        }

        if (url.pathname === '/loop-b') {
            res.writeHead(302, { Location: '/loop-a' });
            res.end();
            return;
        }

        const hopMatch = /^\/r(\d+)$/.exec(url.pathname);
        if (hopMatch) {
            const idx = Number(hopMatch[1]);
            if (idx < 4) {
                res.writeHead(302, { Location: `/r${idx + 1}` });
                res.end();
                return;
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ reached: 'final' }));
            return;
        }

        if (url.pathname === '/status-500') {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'internal_error' }));
            return;
        }

        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('not found');
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;

    // Obtain an unused ephemeral port to simulate connection refused reliably
    const temp = http.createServer();
    await new Promise((resolve) => temp.listen(0, '127.0.0.1', resolve));
    const tempPort = temp.address().port;
    await new Promise((resolve) => temp.close(resolve));
    closedPortUrl = `http://127.0.0.1:${tempPort}/down`;
});

after(async () => {
    if (server) {
        await new Promise((resolve) => server.close(resolve));
    }
});

test('1. SSRF guard blocks metadata, RFC1918, loopback, IPv4-mapped IPv6, decimal IPs, and bad schemes', () => {
    const blockedUrls = [
        'http://169.254.169.254/latest/meta-data/',
        'http://10.0.0.1/admin',
        'http://172.16.5.10/',
        'http://192.168.1.1/router',
        'http://0.0.0.0/',
        'http://127.0.0.1:8080/',
        'http://localhost:3000/api',
        'http://sub.localhost/api',
        'http://metadata.google.internal/computeMetadata/v1/',
        'http://[::1]/',
        'http://[::ffff:127.0.0.1]/',
        'http://[::ffff:169.254.169.254]/',
        'http://2130706433/',
        'file:///etc/passwd',
        'ftp://example.com/file',
        'https://user:pass@example.com/',
    ];

    for (const raw of blockedUrls) {
        const res = validateTargetUrl(raw, { allowLoopbackForTest: false });
        assert.equal(res.ok, false, `Expected blocked: ${raw}`);
        assert.equal(res.code, 'ssrf_blocked', `Expected ssrf_blocked for ${raw}, got ${res.code}`);
    }

    assert.equal(isPrivateOrBlockedIp('::ffff:a9fe:a9fe').blocked, true);
    assert.equal(isPrivateOrBlockedIp('fc00::1').blocked, true);
    assert.equal(isPrivateOrBlockedIp('fe80::1').blocked, true);
    assert.equal(isPrivateOrBlockedIp('93.184.216.34').blocked, false);
    assert.equal(validateTargetUrl('https://api.github.com').ok, true);
});

test('2. SSRF guard blocks DNS rebinding resolving public hostnames to private/metadata IPs', async () => {
    const rebindResult = await auditEndpoint('https://evil.example.com/hook', {
        allowLoopbackForTest: false,
        dnsResolver: async () => ({
            aRecords: ['93.184.216.34', '169.254.169.254'],
            aaaaRecords: [],
            resolvedInMs: 4,
        }),
    });

    assert.equal(rebindResult.statusCode, 0);
    assert.equal(rebindResult.healthScore, 0);
    assert.equal(rebindResult.blockedBySsrf, true);
    assert.ok(rebindResult.issues.some((i) => i.startsWith('ssrf_blocked:')));
    assert.equal(assertSafeResolvedIps(['10.20.30.40']).ok, false);
});

test('3. SSRF guard blocks redirect hop targeting cloud metadata endpoint', async () => {
    const res = await auditEndpoint(`${baseUrl}/ssrf-redirect`, {
        allowLoopbackForTest: true,
        checkDns: true,
    });

    assert.equal(res.statusCode, 0);
    assert.equal(res.blockedBySsrf, true);
    assert.equal(res.healthScore, 0);
    assert.ok(res.issues.some((i) => i.includes('ssrf_blocked') && i.includes('169.254.169.254')));
});

test('4. Real local HTTP server audit verifies status, latency, JSON, CORS preflight, and headers', async () => {
    const res = await auditEndpoint(`${baseUrl}/ok`, {
        allowLoopbackForTest: true,
        corsOrigin: 'https://app.example.com',
        checkCors: true,
        checkDns: true,
        checkJsonHealth: true,
    });

    assert.equal(res.statusCode, 200);
    assert.ok(res.latencyMs >= 0);
    assert.equal(res.jsonReady, true);
    assert.deepEqual(res.dns.aRecords, ['127.0.0.1']);
    assert.equal(res.cors.allowOrigin, 'https://app.example.com');
    assert.equal(res.cors.credentialsAllowed, true);
    assert.equal(res.cors.corsReady, true);
    assert.equal(res.securityHeaders.grade, 'A+');
    assert.ok(res.issues.includes('insecure_http'));
    assert.ok(Buffer.byteLength(JSON.stringify(res), 'utf8') < 2048);
});

test('5. Redirect loop detection stops cleanly on circular redirects', async () => {
    const res = await auditEndpoint(`${baseUrl}/loop-a`, {
        allowLoopbackForTest: true,
        maxRedirects: 5,
    });

    assert.ok(res.issues.includes('redirect_loop'));
    assert.equal(res.redirectChain.length, 2);
    assert.equal(res.redirectChain[0].statusCode, 302);
    assert.equal(res.redirectChain[1].to, `${baseUrl}/loop-a`);
});

test('6. Max redirect hop cap stops cleanly when exceeding maxRedirects', async () => {
    const res = await auditEndpoint(`${baseUrl}/r0`, {
        allowLoopbackForTest: true,
        maxRedirects: 2,
    });

    assert.ok(res.issues.includes('max_redirects_exceeded'));
    assert.equal(res.redirectChain.length, 3);
});

test('7. Security header grader spans A+, A, B, C, D, and F accurately', () => {
    assert.equal(
        scoreSecurityHeaders({
            'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
            'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
            'X-Frame-Options': 'DENY',
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'strict-origin-when-cross-origin',
        }).securityHeaders.grade,
        'A+'
    );

    assert.equal(
        scoreSecurityHeaders({
            'Strict-Transport-Security': 'max-age=31536000',
            'Content-Security-Policy': "default-src 'self' 'unsafe-inline'",
            'X-Frame-Options': 'SAMEORIGIN',
            'X-Content-Type-Options': 'nosniff',
        }).securityHeaders.grade,
        'A'
    );

    assert.equal(
        scoreSecurityHeaders({
            'Strict-Transport-Security': 'max-age=31536000',
            'Content-Security-Policy': "default-src * 'unsafe-eval'",
            'X-Frame-Options': 'DENY',
            'X-Content-Type-Options': 'nosniff',
        }).securityHeaders.grade,
        'B'
    );

    assert.equal(
        scoreSecurityHeaders({
            'Strict-Transport-Security': 'max-age=31536000',
            'X-Frame-Options': 'DENY',
            'X-Content-Type-Options': 'nosniff',
        }).securityHeaders.grade,
        'C'
    );

    assert.equal(
        scoreSecurityHeaders({
            'Strict-Transport-Security': 'max-age=31536000',
            'X-Content-Type-Options': 'nosniff',
        }).securityHeaders.grade,
        'D'
    );

    assert.equal(scoreSecurityHeaders({}).securityHeaders.grade, 'F');
});

test('8. CORS wildcard with credentials flags misconfiguration and reduces healthScore', async () => {
    const corsCheck = analyzeCorsHeaders(
        { 'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' },
        {},
        'https://app.example.com'
    );
    assert.equal(corsCheck.cors.corsReady, false);
    assert.equal(corsCheck.wildcardWithCredentials, true);

    const res = await auditEndpoint(`${baseUrl}/cors-bad`, { allowLoopbackForTest: true });
    assert.equal(res.cors.corsReady, false);
    assert.ok(res.issues.includes('cors_wildcard_with_credentials'));
    assert.ok(res.healthScore < 60);
});

test('9. Mocked TLS fixtures detect healthy, expiring, expired, SAN-mismatch, and weak TLSv1.1 certs', async () => {
    const fixedNow = new Date('2026-12-25T00:00:00.000Z').getTime();
    const mockFetch = async () => new Response(JSON.stringify({ healthy: true }), {
        status: 200,
        headers: {
            'Content-Type': 'application/json',
            'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
            'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
            'X-Frame-Options': 'DENY',
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'no-referrer',
        },
    });
    const mockDns = async () => ({ aRecords: ['93.184.216.34'], aaaaRecords: [], resolvedInMs: 12 });

    const healthy = await auditEndpoint('https://api.example.com/v1', {
        fetchImpl: mockFetch,
        dnsResolver: mockDns,
        now: () => fixedNow,
        tlsInspector: async () => ({
            authorized: true,
            authorizationError: null,
            issuer: 'Let\'s Encrypt',
            subject: 'api.example.com',
            validTo: '2027-03-25T00:00:00.000Z',
            protocol: 'TLSv1.3',
            cipher: 'TLS_AES_256_GCM_SHA384',
            sanValid: true,
        }),
    });
    assert.equal(healthy.tls.valid, true);
    assert.equal(healthy.tls.daysUntilExpiry, 90);
    assert.ok(healthy.healthScore >= 95);

    const expiring = await auditEndpoint('https://expiring.example.com/', {
        fetchImpl: mockFetch,
        dnsResolver: mockDns,
        now: () => fixedNow,
        tlsInspector: async () => ({
            authorized: true,
            authorizationError: null,
            issuer: 'DigiCert',
            subject: 'expiring.example.com',
            validTo: '2026-12-30T00:00:00.000Z',
            protocol: 'TLSv1.2',
            cipher: 'ECDHE-RSA-AES128-GCM-SHA256',
            sanValid: true,
        }),
    });
    assert.equal(expiring.tls.daysUntilExpiry, 5);
    assert.ok(expiring.issues.includes('tls_expiring_critical'));
    assert.ok(expiring.healthScore < healthy.healthScore);

    const expired = await auditEndpoint('https://expired.example.com/', {
        fetchImpl: mockFetch,
        dnsResolver: mockDns,
        now: () => fixedNow,
        tlsInspector: async () => ({
            authorized: false,
            authorizationError: 'CERT_HAS_EXPIRED',
            issuer: 'DigiCert',
            subject: 'expired.example.com',
            validTo: '2026-12-20T00:00:00.000Z',
            protocol: 'TLSv1.1',
            cipher: 'AES128-SHA',
            sanValid: true,
        }),
    });
    assert.equal(expired.tls.valid, false);
    assert.ok(expired.issues.includes('tls_cert_expired'));
    assert.ok(expired.issues.includes('tls_weak_protocol:TLSv1.1'));
    assert.ok(expired.healthScore <= 50);

    const sanMismatch = await auditEndpoint('https://wrong.example.com/', {
        fetchImpl: mockFetch,
        dnsResolver: mockDns,
        now: () => fixedNow,
        tlsInspector: async () => ({
            authorized: true,
            authorizationError: null,
            issuer: 'DigiCert',
            subject: 'other.example.com',
            validTo: '2027-06-01T00:00:00.000Z',
            protocol: 'TLSv1.3',
            cipher: 'TLS_AES_256_GCM_SHA384',
            sanValid: false,
        }),
    });
    assert.equal(sanMismatch.tls.valid, false);
    assert.ok(sanMismatch.issues.includes('tls_san_mismatch'));
});

test('10. Payload budget strictly enforces < 2 KB diagnostic JSON even with massive headers', async () => {
    const res = await auditEndpoint(`${baseUrl}/huge-headers`, {
        allowLoopbackForTest: true,
    });
    const bytes = Buffer.byteLength(JSON.stringify(res), 'utf8');
    assert.ok(bytes < 2048, `Expected payload < 2048 bytes, got ${bytes}`);

    const bloated = enforcePayloadBudget({
        ...res,
        redirectChain: Array.from({ length: 12 }, (_, i) => ({
            from: `https://hop${i}.very-long-subdomain-example-testing-domain.com/path`,
            to: `https://hop${i + 1}.very-long-subdomain-example-testing-domain.com/path`,
            statusCode: 302,
        })),
        issues: Array.from({ length: 20 }, (_, i) => `very_long_diagnostic_issue_identifier_number_${i}_extra`),
        recommendedFixes: Array.from({ length: 20 }, (_, i) => `Fix #${i}: Update your API gateway configuration carefully to pass security checks.`),
    }, 2048);
    assert.ok(Buffer.byteLength(JSON.stringify(bloated), 'utf8') < 2048);
});

test('11. runActorFlow charges endpoint-audited per valid URL, skips SSRF URLs, and honors charge limit', async () => {
    const pushed = [];
    const charges = [];

    const mockActor = {
        async pushData(item) { pushed.push(item); },
        async charge(evt) {
            charges.push(evt);
            return { eventChargeLimitReached: charges.length >= 2 };
        },
    };

    const summary = await runActorFlow(
        {
            urls: [
                'http://169.254.169.254/latest/meta-data/',
                `${baseUrl}/ok`,
                `${baseUrl}/bad-json`,
                `${baseUrl}/status-500`,
            ],
            concurrency: 1,
        },
        {
            actor: mockActor,
            auditorOptions: { allowLoopbackForTest: true },
        }
    );

    // SSRF-blocked item is pushed for visibility but NOT charged; /ok and /bad-json charged -> limit reached before /status-500
    assert.equal(summary.chargeLimitReached, true);
    assert.equal(summary.chargedCount, 2);
    assert.equal(charges.length, 2);
    assert.deepEqual(charges[0], { eventName: CHARGE_EVENT_NAME, count: 1 });
    assert.equal(pushed.length, 3);
    assert.equal('blockedBySsrf' in pushed[0], false);
    assert.ok(pushed[0].issues.some((x) => x.startsWith('ssrf_blocked:')));
});

test('12. auditEndpoints handles invalid JSON, 500 errors, and unreachable port cleanly in batch', async () => {
    const results = await auditEndpoints(
        [`${baseUrl}/ok`, `${baseUrl}/bad-json`, `${baseUrl}/status-500`, closedPortUrl],
        { allowLoopbackForTest: true, concurrency: 3, timeoutMs: 2000 }
    );

    assert.equal(results.length, 4);
    assert.equal(results[0].statusCode, 200);
    assert.equal(results[1].jsonReady, false);
    assert.ok(results[1].issues.includes('invalid_or_truncated_json'));
    assert.equal(results[2].statusCode, 500);
    assert.ok(results[2].issues.includes('http_500'));
    assert.equal(results[3].statusCode, 0);
    assert.ok(results[3].issues.some((x) => x.startsWith('fetch_failed:')));
});

test('13. Official Apify Store files, schemas, Dockerfile, and pay_per_event.json are valid', async () => {
    const actorJson = JSON.parse(await fs.readFile(path.join(PROJECT_ROOT, '.actor/actor.json'), 'utf8'));
    const inputSchema = JSON.parse(await fs.readFile(path.join(PROJECT_ROOT, '.actor/input_schema.json'), 'utf8'));
    const datasetSchema = JSON.parse(await fs.readFile(path.join(PROJECT_ROOT, '.actor/dataset_schema.json'), 'utf8'));
    const ppe = JSON.parse(await fs.readFile(path.join(PROJECT_ROOT, '.actor/pay_per_event.json'), 'utf8'));
    const pkg = JSON.parse(await fs.readFile(path.join(PROJECT_ROOT, 'package.json'), 'utf8'));
    const dockerfile = await fs.readFile(path.join(PROJECT_ROOT, 'Dockerfile'), 'utf8');

    assert.equal(actorJson.actorSpecification, 1);
    assert.equal(actorJson.name, 'mcp-endpoint-auditor');
    assert.deepEqual(inputSchema.properties.urls.default, ['https://api.github.com']);
    assert.equal(datasetSchema.actorSpecification, 1);
    assert.equal(ppe['endpoint-audited'].eventPriceUsd, 0.01);
    assert.equal(pkg.type, 'module');
    assert.equal(pkg.dependencies.apify, '^3.2.6');
    assert.match(dockerfile, /^FROM apify\/actor-node:22/m);
});
