import fs from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { auditEndpoint } from './auditor.mjs';

export const CHARGE_EVENT_NAME = 'endpoint-audited';

export function normalizeActorInput(rawInput = {}) {
    const urls = Array.isArray(rawInput.urls)
        ? rawInput.urls.map((u) => String(u).trim()).filter(Boolean).slice(0, 100)
        : ['https://api.github.com'];

    return {
        urls,
        timeoutMs: Math.max(1000, Math.min(30000, Number(rawInput.timeoutMs) || 8000)),
        maxRedirects: rawInput.maxRedirects === undefined ? 5 : Math.max(0, Math.min(15, Number(rawInput.maxRedirects))),
        checkCors: rawInput.checkCors !== false,
        corsOrigin: typeof rawInput.corsOrigin === 'string' && rawInput.corsOrigin.trim()
            ? rawInput.corsOrigin.trim()
            : 'https://app.example.com',
        checkDns: rawInput.checkDns !== false,
        checkTls: rawInput.checkTls !== false,
        checkJsonHealth: rawInput.checkJsonHealth !== false,
        concurrency: Math.max(1, Math.min(20, Number(rawInput.concurrency) || 5)),
        userAgent: typeof rawInput.userAgent === 'string' && rawInput.userAgent.trim()
            ? rawInput.userAgent.trim()
            : 'ApifyMCPEndpointAuditor/1.0',
    };
}

export async function runActorFlow(rawInput, deps = {}) {
    const input = normalizeActorInput(rawInput);
    const actor = deps.actor;
    const auditorOptions = {
        timeoutMs: input.timeoutMs,
        maxRedirects: input.maxRedirects,
        checkCors: input.checkCors,
        corsOrigin: input.corsOrigin,
        checkDns: input.checkDns,
        checkTls: input.checkTls,
        checkJsonHealth: input.checkJsonHealth,
        userAgent: input.userAgent,
        ...(deps.auditorOptions || {}),
    };

    const results = [];
    let chargedCount = 0;
    let chargeLimitReached = false;

    for (let i = 0; i < input.urls.length; i += input.concurrency) {
        if (chargeLimitReached) break;
        const batch = input.urls.slice(i, i + input.concurrency);
        const batchResults = await Promise.all(
            batch.map((url) => auditEndpoint(url, auditorOptions))
        );

        for (const item of batchResults) {
            if (chargeLimitReached) break;
            const isChargeable = !item.blockedBySsrf && !item.issues.some((x) => x.startsWith('invalid_url:'));
            const outputItem = { ...item };
            delete outputItem.blockedBySsrf;

            if (actor?.pushData) {
                await actor.pushData(outputItem);
            }
            results.push(outputItem);

            if (isChargeable && actor?.charge) {
                const chargeRes = await actor.charge({
                    eventName: CHARGE_EVENT_NAME,
                    count: 1,
                });
                chargedCount += 1;
                if (chargeRes?.eventChargeLimitReached) {
                    chargeLimitReached = true;
                    break;
                }
            }
        }
    }

    return { results, chargedCount, chargeLimitReached };
}

function parseCliArgs(argv) {
    let local = argv.includes('--local');
    let inputPath = null;
    const idx = argv.indexOf('--input');
    if (idx !== -1 && argv[idx + 1]) {
        inputPath = argv[idx + 1];
    }
    return { local, inputPath };
}

async function main() {
    const { local, inputPath } = parseCliArgs(process.argv.slice(2));
    let apifyModule = null;

    if (!local) {
        try {
            apifyModule = await import('apify');
        } catch {
            // Clean local fallback when running outside Apify Cloud without node_modules
            apifyModule = null;
        }
    }

    if (apifyModule?.Actor && !local) {
        const { Actor } = apifyModule;
        await Actor.init();
        try {
            const rawInput = (await Actor.getInput()) || {};
            const summary = await runActorFlow(rawInput, { actor: Actor });
            await Actor.setValue('SUMMARY', {
                totalAudited: summary.results.length,
                chargedCount: summary.chargedCount,
                chargeLimitReached: summary.chargeLimitReached,
                finishedAt: new Date().toISOString(),
            });
            await Actor.exit();
        } catch (err) {
            await Actor.fail(err?.message || String(err));
        }
        return;
    }

    let rawInput = { urls: ['https://api.github.com'] };
    if (inputPath) {
        rawInput = JSON.parse(await fs.readFile(inputPath, 'utf8'));
    } else if (process.env.INPUT) {
        rawInput = JSON.parse(process.env.INPUT);
    }

    const summary = await runActorFlow(rawInput, {
        actor: {
            async pushData() {},
            async charge({ eventName, count }) {
                console.error(`[local-ppe-sim] charge ${eventName} x${count}`);
                return { eventChargeLimitReached: false };
            },
        },
    });
    console.log(JSON.stringify(summary.results, null, 2));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    main().catch((err) => {
        console.error(err);
        process.exit(1);
    });
}
