'use strict';

// MetaKit (metakit.cloud), the only MT5 provider since D-058 (was a second
// provider next to MetaAPI in D-048, D-050).
//
// How it plugs in: a MetaKit account is stored in purchases.meta_api_account_id
// and userStates[].metaApiAccountId (historic names) with the prefix "mk:",
// e.g. "mk:56". The provider helpers in index.js hand every call to this
// module; an id without the prefix is a legacy MetaAPI id and is treated as
// gone. This module returns data in the shape the trade counting and
// loss-limit code in index.js was written for (the former MetaAPI shape).
//
// Semantics that differ on purpose:
//   - "undeploy" deletes the MetaKit account. A stopped MetaKit account keeps
//     its paid slot, a deleted one frees it for the next user. The user types
//     the investor password again on a later reconnect (accepted, D-048).
//   - Slots: always reuse a free slot first, buy one only when none is free,
//     never buy ahead, at most METAKIT_MAX_SLOT_PURCHASES_PER_DAY (7) per
//     Amsterdam day. Idle slots are cancelled after METAKIT_SLOT_IDLE_DAYS.
//   - Deal times: MetaKit returns broker wall-clock time labelled as UTC. The
//     shared skew logic in index.js corrects it, fed by quoteServerTime().

const API = 'https://api.metakit.cloud';
const PREFIX = 'mk:';

const cfg = {
    apiKey: String(process.env.METAKIT_API_KEY || '').trim(),
    webhookSecret: String(process.env.METAKIT_WEBHOOK_SECRET || '').trim(),
    provider: 'metakit',
    testUserIds: new Set(
        (process.env.METAKIT_TEST_USER_IDS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean)
    ),
    maxSlotPurchasesPerDay: parseInt(process.env.METAKIT_MAX_SLOT_PURCHASES_PER_DAY || '7', 10),
    slotIdleDays: parseInt(process.env.METAKIT_SLOT_IDLE_DAYS || '7', 10),
    pollMs: parseInt(process.env.METAKIT_POLL_MS || '60000', 10),
    connectWaitMs: parseInt(process.env.METAKIT_CONNECT_WAIT_MS || '45000', 10),
    // A server that is not in MetaKit's broker list is still tried once
    // without broker_id (MetaKit says it supports more brokers than its list
    // shows). A failed try is remembered for 24h. METAKIT_TRY_UNLISTED_SERVERS=false
    // skips the try.
    tryUnlistedServers: process.env.METAKIT_TRY_UNLISTED_SERVERS !== 'false',
};

let deps = {
    notifyAdmin: async () => {},
    adminNotifyTimestamp: () => new Date().toISOString(),
    log: (...a) => console.log(...a),
};

function init(injected) {
    deps = { ...deps, ...injected };
    if (!cfg.apiKey) {
        console.error('[metakit] METAKIT_API_KEY is not set: MT5 connects will fail');
    }
    console.log(`[metakit] provider=${cfg.provider} configured=${isConfigured()} testUsers=${cfg.testUserIds.size} webhookSecret=${cfg.webhookSecret ? 'set' : 'missing'}`);
}

function isConfigured() {
    return !!cfg.apiKey;
}

function isMetaKitId(id) {
    return typeof id === 'string' && id.startsWith(PREFIX);
}

function toRawId(id) {
    return String(id).slice(PREFIX.length);
}

function toPrefixedId(rawId) {
    return `${PREFIX}${rawId}`;
}

// New connects go to MetaKit when the global trigger is on, or for test users.
function useMetaKitFor() {
    return true;
}

// Errors where MetaKit cannot serve this user right now (unknown server, slot
// brake, payment, MetaKit unreachable). index.js turns them into a clear
// message for the app. Credential errors are NOT in this group.
class MetaKitFallbackError extends Error {
    constructor(reason, message) {
        super(message || reason);
        this.code = 'METAKIT_FALLBACK';
        this.reason = reason;
    }
}

// ── HTTP ──────────────────────────────────────────────────────────────────
async function mk(method, path, body, timeoutMs = 30000) {
    const response = await fetch(API + path, {
        method,
        headers: {
            Authorization: `Bearer ${cfg.apiKey}`,
            ...(body ? { 'Content-Type': 'application/json' } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await response.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = null; }
    if (response.status === 429) {
        console.log(`[metakit] 429 rate limited on ${method} ${path} (retry-after ${response.headers.get('retry-after') || '?'}s)`);
    }
    return { status: response.status, ok: response.ok, json, text };
}

async function mkPaged(path, maxPages = 20) {
    const all = [];
    const sep = path.includes('?') ? '&' : '?';
    for (let page = 1; page <= maxPages; page++) {
        const r = await mk('GET', `${path}${sep}limit=100&page=${page}`);
        if (!r.ok || !r.json || !Array.isArray(r.json.data)) return { ok: false, status: r.status, data: null };
        all.push(...r.json.data);
        const totalPages = Number(r.json.total_pages) || 1;
        if (page >= totalPages) return { ok: true, status: r.status, data: all };
    }
    console.log(`[metakit] ${path}: stopped after ${maxPages} pages, result may be incomplete`);
    return { ok: true, status: 200, data: all };
}

// ── Mapping to the MetaAPI shapes used by index.js ────────────────────────
const DEAL_TYPES = { buy: 'DEAL_TYPE_BUY', sell: 'DEAL_TYPE_SELL', balance: 'DEAL_TYPE_BALANCE', credit: 'DEAL_TYPE_CREDIT' };
const DEAL_ENTRIES = { in: 'DEAL_ENTRY_IN', out: 'DEAL_ENTRY_OUT', inout: 'DEAL_ENTRY_INOUT', out_by: 'DEAL_ENTRY_OUT_BY' };

function upperToken(value, prefix) {
    const s = String(value || '').trim();
    if (!s) return undefined;
    return `${prefix}${s.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}`;
}

function finiteOrNull(v) {
    return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

// MetaKit deal -> MetaAPI deal. `time` keeps MetaKit's own clock (broker wall
// clock labelled UTC); index.js shifts it with the measured skew, exactly as
// it does for MetaAPI accounts whose clock is off.
function mapDeal(d) {
    if (!d || d.ticket === undefined || d.ticket === null) return null;
    const t = Date.parse(d.time);
    const type = DEAL_TYPES[String(d.type || '').toLowerCase()] || upperToken(d.type, 'DEAL_TYPE_');
    const entryType = DEAL_ENTRIES[String(d.entry || '').toLowerCase()] || upperToken(d.entry, 'DEAL_ENTRY_');
    const positionId = d.positionId !== undefined && d.positionId !== null && Number(d.positionId) !== 0
        ? String(d.positionId) : undefined;
    return {
        id: String(d.ticket),
        type,
        entryType,
        positionId,
        orderId: d.order !== undefined ? String(d.order) : undefined,
        symbol: d.symbol || '',
        volume: finiteOrNull(d.volume),
        price: finiteOrNull(d.price),
        profit: finiteOrNull(d.profit),
        commission: finiteOrNull(d.commission),
        swap: finiteOrNull(d.swap),
        fee: finiteOrNull(d.fee),
        reason: d.reason,
        time: Number.isFinite(t) ? new Date(t).toISOString() : d.time,
        // Broker wall clock, for the time diagnostics log.
        brokerTime: Number.isFinite(t) ? new Date(t).toISOString().replace('T', ' ').slice(0, 19) : undefined,
        platform: 'mt5',
    };
}

function mapPosition(p) {
    if (!p || p.ticket === undefined || p.ticket === null) return null;
    return {
        id: String(p.ticket),
        symbol: p.symbol,
        type: p.type === 'sell' ? 'POSITION_TYPE_SELL' : 'POSITION_TYPE_BUY',
        volume: finiteOrNull(p.volume),
        openPrice: finiteOrNull(p.priceOpen),
        currentPrice: finiteOrNull(p.priceCurrent),
        profit: finiteOrNull(p.profit),
        swap: finiteOrNull(p.swap),
        time: p.time,
    };
}

// MetaKit account status -> MetaAPI state + connectionStatus.
//   connected    -> DEPLOYED / CONNECTED
//   starting     -> DEPLOYING
//   disconnected -> UNDEPLOYED (stopped; the poller starts it again if the user has access)
//   error        -> DEPLOYED / DISCONNECTED (the poller retries with start after its grace)
function mapAccount(a) {
    if (!a) return null;
    const status = String(a.status || '').toLowerCase();
    let state = 'DEPLOYED';
    let connectionStatus = 'DISCONNECTED';
    if (status === 'connected') connectionStatus = 'CONNECTED';
    else if (status === 'starting') { state = 'DEPLOYING'; connectionStatus = 'DISCONNECTED'; }
    else if (status === 'disconnected') { state = 'UNDEPLOYED'; connectionStatus = 'DISCONNECTED'; }
    return {
        id: toPrefixedId(a.id),
        name: a.account_name,
        login: a.account_number !== undefined ? String(a.account_number) : undefined,
        server: a.server,
        state,
        connectionStatus,
        region: 'metakit',
        currency: a.currency,
        metakitStatus: status,
        brokerId: a.broker_id,
    };
}

// ── Broker lookup (server name -> broker_id) ──────────────────────────────
const BROKER_CACHE_MS = 6 * 3600 * 1000;
let brokerCache = { at: 0, byServer: null, nameByServer: null };

// Lookup key: ignores case and spaces, so "FundedNext-Server3" finds MetaKit's
// "FundedNext-Server 3" (2026-12-23). canonicalServer() restores the spelling.
function serverKey(server) {
    return String(server || '').replace(/\s+/g, '').toLowerCase();
}

// On a miss the list is reloaded, at most once per BROKER_MISS_RELOAD_MS, so a
// server MetaKit adds during the day works within minutes instead of hours.
const BROKER_MISS_RELOAD_MS = 5 * 60 * 1000;

async function loadBrokerIndex(force = false) {
    const age = Date.now() - brokerCache.at;
    if (brokerCache.byServer && age < BROKER_CACHE_MS && !(force && age >= BROKER_MISS_RELOAD_MS)) return brokerCache.byServer;
    const r = await mkPaged('/v1/brokers');
    if (!r.ok) {
        if (brokerCache.byServer) return brokerCache.byServer; // keep a stale index rather than none
        return null;
    }
    const byServer = new Map();
    const nameByServer = new Map(); // serverKey -> MetaKit's exact spelling
    for (const b of r.data) {
        const servers = (b.servers && Array.isArray(b.servers.MT5)) ? b.servers.MT5 : [];
        for (const s of servers) {
            const key = serverKey(s);
            byServer.set(key, b.id);
            nameByServer.set(key, String(s).trim());
        }
    }
    brokerCache = { at: Date.now(), byServer, nameByServer };
    console.log(`[metakit] broker index loaded: ${r.data.length} brokers, ${byServer.size} MT5 servers`);
    return byServer;
}

async function findBrokerId(server) {
    const index = await loadBrokerIndex();
    if (!index) throw new MetaKitFallbackError('broker_lookup_failed', 'MetaKit broker list could not be read');
    const key = serverKey(server);
    let id = index.get(key);
    if (id === undefined) {
        const fresh = await loadBrokerIndex(true);
        if (fresh) id = fresh.get(key);
    }
    if (id !== undefined) unlistedFailedAt.delete(key); // now listed: drop any earlier block
    return id === undefined ? null : id;
}

// MetaKit's exact spelling of a listed server. MetaKit wants the server name
// to match exactly: "Opogroup-Server1" for a server listed as
// "opogroup-Server1" connects to nothing and ends in status error (2026-12-10).
// Call after findBrokerId(), which loads the index. Unlisted: input as typed.
function canonicalServer(server) {
    const typed = String(server || '').trim();
    const name = brokerCache.nameByServer && brokerCache.nameByServer.get(serverKey(typed));
    return name || typed;
}

// True when MetaKit's broker list (reloaded at most every 5 minutes on a miss)
// contains this server. Used by the hourly server-request check (D-058).
async function isServerListed(server) {
    try {
        return (await findBrokerId(server)) !== null;
    } catch {
        return false;
    }
}

// ── Slot pool ─────────────────────────────────────────────────────────────
function amsterdamDayStartMs(nowMs = Date.now()) {
    const ymd = new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/Amsterdam', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(nowMs));
    // Offset of Amsterdam at this moment (CET +1h or CEST +2h).
    const asAms = new Date(new Date(nowMs).toLocaleString('en-US', { timeZone: 'Europe/Amsterdam' })).getTime();
    const asUtc = new Date(new Date(nowMs).toLocaleString('en-US', { timeZone: 'UTC' })).getTime();
    return Date.parse(`${ymd}T00:00:00Z`) - (asAms - asUtc);
}

let slotMutex = Promise.resolve();
let lastSlotAlertAt = 0;

function alertSlots(subject, lines) {
    const now = Date.now();
    if (now - lastSlotAlertAt < 3 * 3600 * 1000) return;
    lastSlotAlertAt = now;
    deps.notifyAdmin({ subject, lines: [...lines, '', `Time (Europe/Amsterdam): ${deps.adminNotifyTimestamp()}`] }).catch(() => {});
}

// Makes sure one readonly slot is free. Reuses a free slot when there is one;
// buys exactly one otherwise. Serialised so two connects never buy two slots
// for one free place.
function ensureFreeSlot(userId) {
    const run = slotMutex.then(() => ensureFreeSlotLocked(userId));
    slotMutex = run.catch(() => {});
    return run;
}

async function ensureFreeSlotLocked(userId) {
    const usage = await mk('GET', '/v1/usage');
    if (!usage.ok || !usage.json) throw new MetaKitFallbackError('usage_unavailable', `MetaKit usage HTTP ${usage.status}`);
    const free = Number(usage.json.readonly_accounts?.available ?? 0);
    if (free > 0) return { bought: false };

    // Daily brake: count slots bought since Amsterdam midnight.
    const slots = await mkPaged('/v1/slots');
    if (!slots.ok) throw new MetaKitFallbackError('slots_unavailable', `MetaKit slots HTTP ${slots.status}`);
    const dayStart = amsterdamDayStartMs();
    const boughtToday = slots.data.filter(s => Date.parse(s.created_at) >= dayStart).length;

    // A slot whose charge has not settled (bank asks for 3-D Secure, or the
    // card was declined) cannot be used. Buying another one would only stack
    // up unpaid slots, so stop and ask Bart to approve it in the dashboard.
    const stuck = slots.data.filter(s => s.status === 'incomplete' || s.status === 'past_due');
    if (stuck.length > 0) {
        alertSlots('[EmotionLock] ACTION: MetaKit slot payment needs your approval', [
            `${stuck.length} MetaKit slot(s) are not paid yet (${stuck.map(s => `${s.id}: ${s.status}`).join(', ')}).`,
            'Your bank probably asks for a 3-D Secure confirmation, or the card was declined.',
            'Until this is fixed no new slots are bought, so new MT5 connects fail with "temporarily busy".',
            'Fix: app.metakit.cloud > Settings > Billing (confirm the payment or update the card).',
            `Last user waiting: ${userId}`,
        ]);
        throw new MetaKitFallbackError('slot_payment_pending', 'a MetaKit slot payment is not settled');
    }
    if (boughtToday >= cfg.maxSlotPurchasesPerDay) {
        alertSlots('[EmotionLock] MetaKit slot brake reached, new connects are refused', [
            `${boughtToday} MetaKit slots were bought today (limit ${cfg.maxSlotPurchasesPerDay} per day, D-050).`,
            'No more slots are bought today. New MT5 connects fail with "temporarily busy" until tomorrow, unless a slot frees up.',
            `Last user: ${userId}`,
            'Raise METAKIT_MAX_SLOT_PURCHASES_PER_DAY on Railway if this is real growth.',
        ]);
        throw new MetaKitFallbackError('slot_brake', 'daily slot purchase limit reached');
    }

    const bought = await mk('POST', '/v1/slots', { tier: 'readonly' });
    if (bought.status === 402) {
        alertSlots('[EmotionLock] MetaKit slot purchase refused (payment)', [
            'MetaKit refused to buy a slot: no valid card on file or the payment failed.',
            'New MT5 connects fail until this is fixed. Check Settings > Billing in MetaKit.',
            `Response: ${bought.text.slice(0, 300)}`,
        ]);
        throw new MetaKitFallbackError('payment_required', 'MetaKit slot purchase needs a payment method');
    }
    if (!bought.ok) throw new MetaKitFallbackError('slot_purchase_failed', `MetaKit slot purchase HTTP ${bought.status}`);
    const slot = bought.json?.slot;
    console.log(`[metakit] bought slot ${slot?.id} (${slot?.status}) for user ${String(userId).slice(0, 8)}, ${boughtToday + 1} today`);
    if (slot && slot.status !== 'active') {
        // 3-D Secure or a slow charge: give it a few seconds, then let the
        // connect find out (POST /v1/accounts answers 402 if still unusable).
        let usable = false;
        for (let i = 0; i < 5; i++) {
            await new Promise(r => setTimeout(r, 2000));
            const u = await mk('GET', '/v1/usage');
            if (u.ok && Number(u.json?.readonly_accounts?.available ?? 0) > 0) { usable = true; break; }
        }
        if (!usable) {
            alertSlots('[EmotionLock] ACTION: MetaKit slot payment needs your approval', [
                `A new MetaKit slot (${slot.id}) was bought for user ${userId} but is still "${slot.status}".`,
                'Your bank probably asks for a 3-D Secure confirmation. Until then this user cannot connect.',
                'Fix: app.metakit.cloud > Settings > Billing (confirm the payment). The user can then simply connect again.',
            ]);
        }
    }
    return { bought: true };
}

// ── Accounts ──────────────────────────────────────────────────────────────
async function listEmotionLockAccounts() {
    const r = await mkPaged('/v1/accounts');
    if (!r.ok) return null;
    return r.data.filter(a => /^EmotionLock-/i.test(String(a.account_name || '')));
}

async function getAccountRaw(rawId) {
    return mk('GET', `/v1/accounts/${rawId}`);
}

// Same contract as fetchMetaApiAccountInfo: { account, status }.
async function fetchAccountInfo(prefixedId) {
    const r = await getAccountRaw(toRawId(prefixedId));
    if (r.status === 404) return { account: null, status: 404 };
    if (!r.ok || !r.json) {
        console.log(`[metakit] getAccount HTTP ${r.status} for ${prefixedId}: ${String(r.text).slice(0, 200)}`);
        return { account: null, status: r.status };
    }
    return { account: mapAccount(r.json), status: r.status };
}

async function startAccount(prefixedId) {
    const r = await mk('POST', `/v1/accounts/${toRawId(prefixedId)}/start`);
    if (r.ok) return true;
    // Already starting or another start/stop running: not an error for us.
    if (r.status === 409 && /operation_in_progress/.test(r.text)) return true;
    throw new Error(`MetaKit start failed: HTTP ${r.status} ${String(r.text).slice(0, 300)}`);
}

// "Undeploy" for MetaKit = delete the account and free its slot. 404 = already gone.
async function releaseAccount(prefixedId) {
    const r = await mk('DELETE', `/v1/accounts/${toRawId(prefixedId)}`);
    if (r.ok || r.status === 404) {
        forgetAccountSymbols(toRawId(prefixedId));
        console.log(`[metakit] released account ${prefixedId} (slot freed)`);
        return true;
    }
    throw new Error(`MetaKit delete failed: HTTP ${r.status} ${String(r.text).slice(0, 300)}`);
}

async function updateConnection(prefixedId, { server, password }) {
    const brokerId = await findBrokerId(server);
    server = canonicalServer(server);
    const body = brokerId === null ? { server, password } : { broker_id: brokerId, server, password };
    const r = await mk('PATCH', `/v1/accounts/${toRawId(prefixedId)}`, body);
    if (!r.ok) throw new Error(`MetaKit update account failed: HTTP ${r.status} ${String(r.text).slice(0, 300)}`);
}

// Waits until a freshly created account is connected or failed.
async function waitForConnect(rawId, waitMs = cfg.connectWaitMs) {
    const deadline = Date.now() + waitMs;
    let last = null;
    while (Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 3000));
        const r = await getAccountRaw(rawId);
        if (r.ok && r.json) {
            last = String(r.json.status || '').toLowerCase();
            if (last === 'connected' || last === 'error') return last;
        }
    }
    return last || 'starting';
}

function credentialError() {
    // Same raw shape as a MetaAPI rejection, so friendlyMt5ConnectError in
    // index.js shows the existing "check server, account number and password" text.
    return new Error('MetaKit connect failed: {"error":"ValidationError","message":"MetaKit could not log in to the broker"}');
}

// Creates the user's MetaKit account, with a safety net:
// look for an account named EmotionLock-<userId> before creating one.
const unlistedFailedAt = new Map(); // serverKey -> ms of the failed try
const UNLISTED_RETRY_MS = 24 * 3600 * 1000;

function markUnlistedFailed(server, why) {
    unlistedFailedAt.set(serverKey(server), Date.now());
    console.log(`[metakit] unlisted server ${server} did not work (${why}), not retried for 24h`);
}

async function createOrRecoverAccount(server, login, password, userId) {
    const name = `EmotionLock-${userId}`;
    const brokerId = await findBrokerId(server);
    const unlisted = brokerId === null;
    if (!unlisted && canonicalServer(server) !== String(server).trim()) {
        console.log(`[metakit] server "${server}" sent as MetaKit spelling "${canonicalServer(server)}"`);
    }
    server = canonicalServer(server);
    if (unlisted) {
        const failedAt = unlistedFailedAt.get(serverKey(server));
        if (!cfg.tryUnlistedServers || (failedAt && Date.now() - failedAt < UNLISTED_RETRY_MS)) {
            throw new MetaKitFallbackError('broker_unsupported', `MetaKit does not list server ${server}`);
        }
        console.log(`[metakit] server ${server} is not in the broker list, trying without broker_id`);
    }

    const existing = await listEmotionLockAccounts();
    if (existing === null) throw new MetaKitFallbackError('accounts_unavailable', 'MetaKit account list could not be read');
    const mine = existing.filter(a => String(a.account_name).toLowerCase() === name.toLowerCase());
    const sameServer = (a) => serverKey(a.server) === serverKey(server);
    const reusable = mine.filter(a => sameServer(a) && String(a.account_number) === String(login));
    const stale = mine.filter(a => !reusable.includes(a));

    for (const old of stale) {
        console.log(`[metakit] stale account ${old.id} for user ${userId}, deleting before create`);
        await releaseAccount(toPrefixedId(old.id)).catch(e => console.log('[metakit] stale cleanup warning:', e.message));
    }
    if (reusable.length > 0) {
        const keep = reusable.find(a => a.status === 'connected') || reusable[0];
        for (const extra of reusable) {
            if (extra.id === keep.id) continue;
            console.log(`[metakit] deleting duplicate account ${extra.id} for user ${userId} (keeping ${keep.id})`);
            await releaseAccount(toPrefixedId(extra.id)).catch(() => {});
        }
        // The user just typed the password again: use it, then (re)start.
        await updateConnection(toPrefixedId(keep.id), { server, password }).catch(e => console.log('[metakit] password update warning:', e.message));
        await startAccount(toPrefixedId(keep.id)).catch(e => console.log('[metakit] start warning:', e.message));
        console.log(`[metakit] recovered account ${keep.id} by name for user ${userId}`);
        return { id: toPrefixedId(keep.id), region: 'metakit', recovered: true };
    }

    await ensureFreeSlot(userId);
    const body = { name, number: Number(login), password, server, type: 'readonly' };
    if (!unlisted) body.broker_id = brokerId;
    let created = await mk('POST', '/v1/accounts', body);
    if (created.status === 402) {
        // Slot got taken in between, or the bought slot is not active yet.
        await ensureFreeSlot(userId);
        created = await mk('POST', '/v1/accounts', body);
    }
    if (created.status === 402) throw new MetaKitFallbackError('no_slot', 'MetaKit has no usable slot');
    if (created.status >= 500 || created.status === 429 || created.status === 0) {
        throw new MetaKitFallbackError('create_failed', `MetaKit create HTTP ${created.status}`);
    }
    if ((!created.ok || created.json?.id === undefined) && unlisted) {
        markUnlistedFailed(server, `create HTTP ${created.status}`);
        throw new MetaKitFallbackError('broker_unsupported', `MetaKit refused unlisted server ${server}`);
    }
    if (!created.ok || created.json?.id === undefined) {
        // 4xx other than 402: bad input (login not numeric, server rejected).
        console.log(`[metakit] create refused for user ${userId}: HTTP ${created.status} ${String(created.text).slice(0, 300)}`);
        throw credentialError();
    }
    const rawId = created.json.id;
    console.log(`[metakit] created account ${rawId} for user ${userId} on ${server}`);
    // Shorter wait for an unlisted server: if MetaKit cannot connect, the
    // answer still has to fit in the app's 90s connect timeout.
    const outcome = await waitForConnect(rawId, unlisted ? Math.min(cfg.connectWaitMs, 30000) : cfg.connectWaitMs);
    if (outcome === 'error') {
        await releaseAccount(toPrefixedId(rawId)).catch(() => {});
        if (unlisted) {
            // Could be the password, could be MetaKit not knowing this broker.
            // Treated as an unsupported server: the user gets the request flow.
            markUnlistedFailed(server, 'connect error');
            throw new MetaKitFallbackError('broker_unsupported', `MetaKit could not connect to unlisted server ${server}`);
        }
        throw credentialError();
    }
    return { id: toPrefixedId(rawId), region: 'metakit', recovered: false };
}

// ── Trade data ────────────────────────────────────────────────────────────
// Returns MetaAPI-shaped deals, or null on failure (never [] on failure).
async function getDeals(prefixedId, fromIso, toIso) {
    try {
        const q = `from=${encodeURIComponent(fromIso)}&to=${encodeURIComponent(toIso)}`;
        const r = await mkPaged(`/v1/accounts/${toRawId(prefixedId)}/deals?${q}`);
        if (!r.ok) {
            console.log(`[metakit] getDeals HTTP ${r.status} for ${prefixedId}`);
            return null;
        }
        return r.data.map(mapDeal).filter(Boolean)
            .sort((a, b) => Number(a.id) - Number(b.id));
    } catch (e) {
        console.log(`[metakit] getDeals error for ${prefixedId}: ${e.message}`);
        return null;
    }
}

async function getOpenPositions(prefixedId) {
    try {
        const r = await mkPaged(`/v1/accounts/${toRawId(prefixedId)}/positions`);
        if (!r.ok) {
            console.log(`[metakit] getPositions HTTP ${r.status} for ${prefixedId}`);
            return null;
        }
        return r.data.map(mapPosition).filter(Boolean);
    } catch (e) {
        console.log(`[metakit] getPositions error for ${prefixedId}: ${e.message}`);
        return null;
    }
}

async function getCurrency(prefixedId) {
    const r = await getAccountRaw(toRawId(prefixedId));
    if (!r.ok || !r.json) return null;
    return typeof r.json.currency === 'string' ? r.json.currency : null;
}

// MetaKit has no server-time endpoint. A live quote carries the broker's
// clock (labelled UTC), which is what deal times use. Returns
// { time } in the getServerTime contract, or null when the quote is stale
// (market closed) or unavailable, so the caller keeps the last known skew.
//
// Symbols differ per broker (XAUUSD can be XAUUSDm, XAUUSD.f, EURUSD+ ...).
// Guessing names caused a stream of failed /quote calls (MetaKit support,
// 9 Dec 2026, account 133 with "m" suffixes). So, per account:
//   1. download the account's symbol list once (refreshed every 24h),
//   2. map our reference symbols to the broker's real names,
//   3. call /quote only on those names, at most QUOTE_MAX_TRIES per attempt.
// After an attempt with no usable quote (weekend, closed market) the account
// is left alone for QUOTE_COOLDOWN_MS, the caller keeps its last skew.
const QUOTE_REFERENCE_SYMBOLS = ['EURUSD', 'XAUUSD', 'BTCUSD', 'GBPUSD'];
const QUOTE_MAX_TRIES = 3;
const QUOTE_COOLDOWN_MS = 5 * 60 * 1000;
const SYMBOLS_TTL_MS = 24 * 3600 * 1000;
const SYMBOLS_RETRY_MS = 10 * 60 * 1000;
const quoteSymbolByAccount = new Map();   // rawId -> broker symbol that last gave a live quote
const symbolsByAccount = new Map();       // rawId -> { names: string[] | null, fetchedAt }
const quoteCooldownUntil = new Map();     // rawId -> ms

// Broker name for a reference symbol: exact match first, otherwise the
// shortest name that is the reference plus a broker suffix (".f", "+", "m",
// "-ECN", ...). "BTCUSDT" is not a BTCUSD variant, so a suffix that starts
// with an uppercase letter only counts after a separator.
const SUFFIX_RE = /^(?:[._+\-#!~][A-Za-z0-9]{0,8}|[a-z0-9]{1,4})$/;
function matchBrokerSymbol(reference, names) {
    if (names.includes(reference)) return reference;
    const ref = reference.toUpperCase();
    const hits = names.filter(n => {
        if (typeof n !== 'string' || !n.toUpperCase().startsWith(ref) || n.length === ref.length) return false;
        return SUFFIX_RE.test(n.slice(ref.length));
    });
    hits.sort((a, b) => a.length - b.length || a.localeCompare(b));
    return hits[0] || null;
}

function quoteCandidates(names, cached) {
    const out = [];
    if (cached && names.includes(cached)) out.push(cached);
    for (const ref of QUOTE_REFERENCE_SYMBOLS) {
        const m = matchBrokerSymbol(ref, names);
        if (m && !out.includes(m)) out.push(m);
    }
    return out.slice(0, QUOTE_MAX_TRIES);
}

async function accountSymbolNames(rawId) {
    const now = Date.now();
    const c = symbolsByAccount.get(rawId);
    if (c && c.names && now - c.fetchedAt < SYMBOLS_TTL_MS) return c.names;
    if (c && !c.names && now - c.fetchedAt < SYMBOLS_RETRY_MS) return null;
    const r = await mkPaged(`/v1/accounts/${rawId}/symbols`);
    if (!r.ok) {
        console.log(`[metakit] symbols list HTTP ${r.status} for ${rawId}, retry in ${SYMBOLS_RETRY_MS / 60000} min`);
        // keep an older list if we had one
        if (c && c.names) return c.names;
        symbolsByAccount.set(rawId, { names: null, fetchedAt: now });
        return null;
    }
    const tradable = [];
    const all = [];
    for (const item of r.data) {
        const name = typeof item === 'string' ? item : item && item.symbol;
        if (typeof name !== 'string' || !name) continue;
        all.push(name);
        if (!item || item.trade_mode !== 'disabled') tradable.push(name);
    }
    // Prefer symbols that trade (they tick); fall back to all of them.
    const names = tradable.length ? tradable : all;
    symbolsByAccount.set(rawId, { names, fetchedAt: now });
    console.log(`[metakit] symbols for ${rawId}: ${all.length} total, quote candidates ${quoteCandidates(names, null).join(',') || 'none'}`);
    return names;
}

function forgetAccountSymbols(rawId) {
    quoteSymbolByAccount.delete(rawId);
    symbolsByAccount.delete(rawId);
    quoteCooldownUntil.delete(rawId);
}

async function quoteServerTime(prefixedId) {
    const rawId = toRawId(prefixedId);
    if ((quoteCooldownUntil.get(rawId) || 0) > Date.now()) return null;
    const names = await accountSymbolNames(rawId);
    if (!names) return null;
    const candidates = quoteCandidates(names, quoteSymbolByAccount.get(rawId));
    if (!candidates.length) {
        quoteCooldownUntil.set(rawId, Date.now() + SYMBOLS_TTL_MS);
        console.log(`[metakit] no quote symbol found for ${rawId} (${names.length} symbols), skipping server time for 24h`);
        return null;
    }
    for (const symbol of candidates) {
        try {
            const r = await mk('GET', `/v1/accounts/${rawId}/quote?symbol=${encodeURIComponent(symbol)}`, null, 15000);
            if (r.status === 404) {
                // Symbol vanished from the account: refresh the list next time.
                symbolsByAccount.delete(rawId);
                if (quoteSymbolByAccount.get(rawId) === symbol) quoteSymbolByAccount.delete(rawId);
                continue;
            }
            if (r.status === 409) break; // account not running, no point trying other symbols
            if (!r.ok || !r.json || !r.json.time) continue;
            const t = Date.parse(r.json.time);
            // A plausible live broker clock is within -2h..+4h of real UTC.
            // Anything else is a stale tick (weekend, closed market).
            const diff = t - Date.now();
            if (!Number.isFinite(t) || diff < -2 * 3600 * 1000 || diff > 4 * 3600 * 1000) continue;
            // A live broker clock sits a whole number of quarter hours from
            // real UTC (plus a few seconds of tick lag). A tick frozen at
            // market close drifts away from that, so it is treated as stale.
            const QUARTER = 15 * 60 * 1000;
            if (Math.abs(diff - Math.round(diff / QUARTER) * QUARTER) > 3 * 60 * 1000) continue;
            quoteSymbolByAccount.set(rawId, symbol);
            quoteCooldownUntil.delete(rawId);
            return { time: new Date(t).toISOString() };
        } catch { /* try next symbol */ }
    }
    quoteCooldownUntil.set(rawId, Date.now() + QUOTE_COOLDOWN_MS);
    return null;
}

// ── Webhooks ──────────────────────────────────────────────────────────────
const crypto = require('crypto');

// Returns { ok, reason }. Tries the secret as shown by MetaKit (whsec_...)
// and without its "whsec_" prefix, since the docs do not say which bytes
// are the HMAC key. Both require knowing the secret.
function checkSignature(rawBody, header, toleranceSec = 300) {
    if (!cfg.webhookSecret) return { ok: false, reason: 'no_secret_configured' };
    if (!header) return { ok: false, reason: 'missing_header' };
    if (!rawBody) return { ok: false, reason: 'empty_body' };
    const parts = {};
    for (const kv of String(header).split(',')) {
        const i = kv.indexOf('=');
        if (i > 0) parts[kv.slice(0, i).trim()] = kv.slice(i + 1).trim();
    }
    const t = parts.t;
    const v1 = parts.v1;
    if (!t || !v1) return { ok: false, reason: 'malformed_header' };
    if (Math.abs(Date.now() / 1000 - Number(t)) > toleranceSec) return { ok: false, reason: 'stale_timestamp' };
    const keys = [cfg.webhookSecret];
    if (cfg.webhookSecret.startsWith('whsec_')) keys.push(cfg.webhookSecret.slice('whsec_'.length));
    const b = Buffer.from(String(v1), 'utf8');
    for (const key of keys) {
        const expected = crypto.createHmac('sha256', key).update(`${t}.${rawBody}`).digest('hex');
        const a = Buffer.from(expected, 'utf8');
        if (a.length === b.length && crypto.timingSafeEqual(a, b)) return { ok: true, reason: 'ok' };
    }
    return { ok: false, reason: 'signature_mismatch' };
}

function verifySignature(rawBody, header, toleranceSec = 300) {
    return checkSignature(rawBody, header, toleranceSec).ok;
}

// account id of the event (trade events: account_id, account events: account.id)
function webhookAccountId(body) {
    const id = body?.account_id ?? body?.account?.id;
    return id === undefined || id === null ? null : toPrefixedId(id);
}

// ── Maintenance (hourly): orphans and idle slots ──────────────────────────
const ORPHAN_CONFIRM_MS = 50 * 60 * 1000;
const ORPHAN_MAX_PER_RUN = 10;
const SLOT_RELEASE_MAX_PER_RUN = 5;
const orphanFirstSeenAt = new Map();

// linkedIds: Set of prefixed ids that belong to a user (Supabase + memory).
// inFlightUserIds: Set of lower-case user ids with a connect running.
async function runMaintenance({ linkedIds, inFlightUserIds }) {
    if (!isConfigured()) return;
    const accounts = await listEmotionLockAccounts();
    if (accounts === null) return;

    // Orphans: an EmotionLock account no user points to. Deleted after two
    // sightings at least 50 min apart, never during that user's connect.
    if (linkedIds && linkedIds.size > 0) {
        const now = Date.now();
        const orphans = accounts.filter(a => !linkedIds.has(toPrefixedId(a.id)));
        const orphanKeys = new Set(orphans.map(a => String(a.id)));
        for (const id of [...orphanFirstSeenAt.keys()]) if (!orphanKeys.has(id)) orphanFirstSeenAt.delete(id);
        const confirmed = [];
        for (const a of orphans) {
            const owner = String(a.account_name).slice('EmotionLock-'.length).toLowerCase();
            if (inFlightUserIds && inFlightUserIds.has(owner)) continue;
            const key = String(a.id);
            if (!orphanFirstSeenAt.has(key)) { orphanFirstSeenAt.set(key, now); continue; }
            if (now - orphanFirstSeenAt.get(key) >= ORPHAN_CONFIRM_MS) confirmed.push(a);
        }
        const toDelete = confirmed.slice(0, ORPHAN_MAX_PER_RUN);
        for (const a of toDelete) {
            await releaseAccount(toPrefixedId(a.id)).catch(e => console.log('[metakit] orphan delete warning:', e.message));
            orphanFirstSeenAt.delete(String(a.id));
        }
        if (toDelete.length > 0) {
            deps.notifyAdmin({
                subject: `[EmotionLock] ${toDelete.length} orphan MetaKit account(s) deleted`,
                lines: [
                    'These MetaKit accounts were not linked to any user and were deleted (slot freed):',
                    '',
                    ...toDelete.map(a => `  - ${a.id}  ${a.account_name}  ${a.server}/${a.account_number}`),
                    '',
                    `Time (Europe/Amsterdam): ${deps.adminNotifyTimestamp()}`,
                ],
            }).catch(() => {});
        }
    }

    // Unpaid slots (3-D Secure pending, declined renewal): tell Bart.
    const unpaid = await mkPaged('/v1/slots');
    if (unpaid.ok) {
        const stuck = unpaid.data.filter(s => s.status === 'incomplete' || s.status === 'past_due');
        if (stuck.length > 0) {
            alertSlots('[EmotionLock] ACTION: MetaKit slot payment needs your approval', [
                `${stuck.length} MetaKit slot(s) are not paid (${stuck.map(s => `${s.id}: ${s.status}`).join(', ')}).`,
                'A past_due slot can disconnect a paying user. No new slots are bought while this lasts.',
                'Fix: app.metakit.cloud > Settings > Billing (confirm the payment or update the card).',
            ]);
        }
    }

    // Idle slots: free for more than METAKIT_SLOT_IDLE_DAYS -> cancel.
    const slots = await mkPaged('/v1/slots?status=active');
    if (!slots.ok) return;
    const idleCutoff = Date.now() - cfg.slotIdleDays * 24 * 3600 * 1000;
    const idle = slots.data.filter(s => s.tier === 'readonly' && s.connected_account_id === null
        && Date.parse(s.updated_at || s.created_at) < idleCutoff);
    const toRelease = idle.slice(0, SLOT_RELEASE_MAX_PER_RUN);
    const released = [];
    for (const s of toRelease) {
        const r = await mk('DELETE', `/v1/slots/${s.id}`);
        if (r.ok || r.status === 204) released.push(s);
        else console.log(`[metakit] slot release ${s.id} HTTP ${r.status}: ${String(r.text).slice(0, 200)}`);
    }
    if (released.length > 0) {
        console.log(`[metakit] released ${released.length} idle slot(s)`);
        deps.notifyAdmin({
            subject: `[EmotionLock] ${released.length} idle MetaKit slot(s) cancelled`,
            lines: [
                `Slots that were free for more than ${cfg.slotIdleDays} days were cancelled (D-050):`,
                ...released.map(s => `  - ${s.id} (free since ${s.updated_at})`),
                '',
                `Time (Europe/Amsterdam): ${deps.adminNotifyTimestamp()}`,
            ],
        }).catch(() => {});
    }
}

async function summary() {
    if (!isConfigured()) return { configured: false, provider: cfg.provider };
    const [usage, slots, accounts] = await Promise.all([
        mk('GET', '/v1/usage'), mkPaged('/v1/slots'), mkPaged('/v1/accounts'),
    ]);
    return {
        configured: true,
        provider: cfg.provider,
        usage: usage.json,
        slots: slots.ok ? slots.data.map(s => ({ id: s.id, tier: s.tier, status: s.status, account: s.connected_account_id, created_at: s.created_at, updated_at: s.updated_at })) : null,
        accounts: accounts.ok ? accounts.data.map(a => ({ id: a.id, name: a.account_name, server: a.server, status: a.status, type: a.type, last_ping: a.last_ping })) : null,
        limits: { maxSlotPurchasesPerDay: cfg.maxSlotPurchasesPerDay, slotIdleDays: cfg.slotIdleDays, pollMs: cfg.pollMs },
    };
}

module.exports = {
    cfg,
    init,
    isConfigured,
    isMetaKitId,
    toRawId,
    toPrefixedId,
    useMetaKitFor,
    MetaKitFallbackError,
    // provider calls
    fetchAccountInfo,
    startAccount,
    releaseAccount,
    updateConnection,
    createOrRecoverAccount,
    getDeals,
    getOpenPositions,
    getCurrency,
    quoteServerTime,
    isServerListed,
    // webhooks
    verifySignature,
    checkSignature,
    webhookAccountId,
    // jobs
    runMaintenance,
    summary,
    // exported for tests
    _test: { mapDeal, mapPosition, mapAccount, amsterdamDayStartMs, findBrokerId, matchBrokerSymbol, quoteCandidates },
};
