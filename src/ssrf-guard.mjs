import net from 'node:net';

const BLOCKED_HOST_EXACT = new Set([
    'localhost',
    'metadata.google.internal',
    'metadata.goog',
    'metadata.azure.com',
    'kubernetes.default.svc',
    'kubernetes.default.svc.cluster.local',
]);

const BLOCKED_HOST_SUFFIXES = [
    '.localhost',
    '.local',
    '.internal',
    '.arpa',
];

const IPV4_BLOCKED_CIDRS = [
    ['0.0.0.0', 8, 'unspecified'],
    ['10.0.0.0', 8, 'rfc1918_private'],
    ['100.64.0.0', 10, 'cgnat_shared'],
    ['169.254.0.0', 16, 'link_local_or_metadata'],
    ['172.16.0.0', 12, 'rfc1918_private'],
    ['192.0.0.0', 24, 'ietf_protocol'],
    ['192.168.0.0', 16, 'rfc1918_private'],
    ['198.18.0.0', 15, 'benchmark_reserved'],
    ['224.0.0.0', 4, 'multicast'],
    ['240.0.0.0', 4, 'reserved_or_broadcast'],
];

const IPV4_LOOPBACK_CIDR = ['127.0.0.0', 8, 'loopback'];

function ipv4ToUint32(ip) {
    const parts = ip.split('.');
    if (parts.length !== 4) return null;
    let num = 0;
    for (const part of parts) {
        if (!/^\d+$/.test(part)) return null;
        const octet = Number(part);
        if (octet < 0 || octet > 255) return null;
        num = ((num << 8) | octet) >>> 0;
    }
    return num;
}

function inIpv4Cidr(ipNum, baseIp, prefixLen) {
    const baseNum = ipv4ToUint32(baseIp);
    if (baseNum === null) return false;
    const mask = prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0;
    return (ipNum & mask) === (baseNum & mask);
}

function expandIpv6Groups(rawIp) {
    let ip = rawIp.toLowerCase();
    // Strip zone ID (e.g., fe80::1%eth0)
    const zoneIdx = ip.indexOf('%');
    if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);

    // Convert trailing dotted-quad IPv4 (e.g., ::ffff:127.0.0.1) to two hex groups
    const lastColon = ip.lastIndexOf(':');
    if (lastColon !== -1 && ip.slice(lastColon + 1).includes('.')) {
        const ipv4Part = ip.slice(lastColon + 1);
        const v4Num = ipv4ToUint32(ipv4Part);
        if (v4Num === null) return null;
        const hi = ((v4Num >>> 16) & 0xffff).toString(16);
        const lo = (v4Num & 0xffff).toString(16);
        ip = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
    }

    const halves = ip.split('::');
    if (halves.length > 2) return null;

    let groups;
    if (halves.length === 2) {
        const left = halves[0] ? halves[0].split(':') : [];
        const right = halves[1] ? halves[1].split(':') : [];
        const missing = 8 - left.length - right.length;
        if (missing < 0) return null;
        groups = [...left, ...new Array(missing).fill('0'), ...right];
    } else {
        groups = ip.split(':');
        if (groups.length !== 8) return null;
    }

    const parsed = [];
    for (const g of groups) {
        if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
        parsed.push(parseInt(g, 16));
    }
    return parsed;
}

function classifyIpv4(ip, allowLoopbackForTest) {
    const ipNum = ipv4ToUint32(ip);
    if (ipNum === null) return { blocked: true, reason: 'invalid_ipv4' };

    if (inIpv4Cidr(ipNum, IPV4_LOOPBACK_CIDR[0], IPV4_LOOPBACK_CIDR[1])) {
        return allowLoopbackForTest
            ? { blocked: false, reason: null }
            : { blocked: true, reason: 'loopback' };
    }

    for (const [base, prefix, label] of IPV4_BLOCKED_CIDRS) {
        if (inIpv4Cidr(ipNum, base, prefix)) {
            return { blocked: true, reason: label };
        }
    }
    return { blocked: false, reason: null };
}

function classifyIpv6(ip, allowLoopbackForTest) {
    const groups = expandIpv6Groups(ip);
    if (!groups) return { blocked: true, reason: 'invalid_ipv6' };

    const allZeroPrefix = groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0;

    // Unspecified ::
    if (allZeroPrefix && groups[5] === 0 && groups[6] === 0 && groups[7] === 0) {
        return { blocked: true, reason: 'unspecified_ipv6' };
    }

    // Loopback ::1
    if (allZeroPrefix && groups[5] === 0 && groups[6] === 0 && groups[7] === 1) {
        return allowLoopbackForTest
            ? { blocked: false, reason: null }
            : { blocked: true, reason: 'loopback_ipv6' };
    }

    // IPv4-mapped IPv6 ::ffff:a.b.c.d (also catches hex ::ffff:7f00:1 / ::ffff:a9fe:a9fe)
    if (allZeroPrefix && groups[5] === 0xffff) {
        const a = (groups[6] >>> 8) & 0xff;
        const b = groups[6] & 0xff;
        const c = (groups[7] >>> 8) & 0xff;
        const d = groups[7] & 0xff;
        return classifyIpv4(`${a}.${b}.${c}.${d}`, allowLoopbackForTest);
    }

    // NAT64 well-known prefix 64:ff9b::/96 (check embedded IPv4)
    if (
        groups[0] === 0x0064 && groups[1] === 0xff9b &&
        groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0
    ) {
        const a = (groups[6] >>> 8) & 0xff;
        const b = groups[6] & 0xff;
        const c = (groups[7] >>> 8) & 0xff;
        const d = groups[7] & 0xff;
        return classifyIpv4(`${a}.${b}.${c}.${d}`, allowLoopbackForTest);
    }

    // Unique local fc00::/7
    if ((groups[0] & 0xfe00) === 0xfc00) {
        return { blocked: true, reason: 'ula_private_ipv6' };
    }

    // Link-local fe80::/10
    if ((groups[0] & 0xffc0) === 0xfe80) {
        return { blocked: true, reason: 'link_local_ipv6' };
    }

    // Multicast ff00::/8
    if ((groups[0] & 0xff00) === 0xff00) {
        return { blocked: true, reason: 'multicast_ipv6' };
    }

    return { blocked: false, reason: null };
}

export function normalizeHostname(hostname) {
    let h = String(hostname || '').trim().toLowerCase();
    if (h.startsWith('[') && h.endsWith(']')) {
        h = h.slice(1, -1);
    }
    while (h.endsWith('.')) {
        h = h.slice(0, -1);
    }
    return h;
}

export function isPrivateOrBlockedIp(rawIp, options = {}) {
    const allowLoopbackForTest = Boolean(options.allowLoopbackForTest);
    const cleaned = normalizeHostname(rawIp).split('%')[0];
    const family = net.isIP(cleaned);
    if (family === 4) {
        return classifyIpv4(cleaned, allowLoopbackForTest);
    }
    if (family === 6) {
        return classifyIpv6(cleaned, allowLoopbackForTest);
    }
    return { blocked: true, reason: 'invalid_ip' };
}

export function validateTargetUrl(rawUrl, options = {}) {
    const allowLoopbackForTest = Boolean(options.allowLoopbackForTest);
    if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
        return { ok: false, code: 'invalid_url', reason: 'URL must be a non-empty string' };
    }

    let parsed;
    try {
        parsed = new URL(rawUrl.trim());
    } catch {
        return { ok: false, code: 'invalid_url', reason: `Malformed URL: ${rawUrl}` };
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return {
            ok: false,
            code: 'ssrf_blocked',
            reason: `Disallowed URL scheme "${parsed.protocol}" (only http/https permitted)`,
        };
    }

    if (parsed.username || parsed.password) {
        return {
            ok: false,
            code: 'ssrf_blocked',
            reason: 'URLs with embedded credentials are not allowed',
        };
    }

    const hostname = normalizeHostname(parsed.hostname);
    if (!hostname) {
        return { ok: false, code: 'invalid_url', reason: 'URL is missing a hostname' };
    }

    const isLoopbackHost = hostname === 'localhost' || hostname.endsWith('.localhost');
    if (isLoopbackHost && !allowLoopbackForTest) {
        return {
            ok: false,
            code: 'ssrf_blocked',
            reason: `Blocked loopback hostname: ${hostname}`,
        };
    }

    if (!isLoopbackHost) {
        if (BLOCKED_HOST_EXACT.has(hostname)) {
            return {
                ok: false,
                code: 'ssrf_blocked',
                reason: `Blocked internal/metadata hostname: ${hostname}`,
            };
        }
        for (const suffix of BLOCKED_HOST_SUFFIXES) {
            if (hostname.endsWith(suffix)) {
                return {
                    ok: false,
                    code: 'ssrf_blocked',
                    reason: `Blocked internal hostname suffix (${suffix}): ${hostname}`,
                };
            }
        }
    }

    if (net.isIP(hostname) !== 0) {
        const verdict = isPrivateOrBlockedIp(hostname, { allowLoopbackForTest });
        if (verdict.blocked) {
            return {
                ok: false,
                code: 'ssrf_blocked',
                reason: `Blocked IP address ${hostname} (${verdict.reason})`,
            };
        }
    }

    return {
        ok: true,
        url: parsed,
        normalizedUrl: parsed.toString(),
        hostname,
        code: null,
        reason: null,
    };
}

export function assertSafeResolvedIps(addresses, options = {}) {
    const allowLoopbackForTest = Boolean(options.allowLoopbackForTest);
    if (!Array.isArray(addresses) || addresses.length === 0) {
        return { ok: false, blockedIp: null, reason: 'no_dns_records' };
    }
    for (const ip of addresses) {
        const verdict = isPrivateOrBlockedIp(ip, { allowLoopbackForTest });
        if (verdict.blocked) {
            return { ok: false, blockedIp: ip, reason: verdict.reason };
        }
    }
    return { ok: true, blockedIp: null, reason: null };
}
