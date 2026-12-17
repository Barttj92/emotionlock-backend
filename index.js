const express = require('express');
const crypto = require('crypto');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const { z } = require('zod');
let apn = null;
try { apn = require('@parse/node-apn'); } catch (err) { console.error('apn module unavailable (push disabled):', err.message); }
const { createClient } = require('@supabase/supabase-js');
const { verifyAndDecodeNotification: verifyAppleNotification, verifyAndDecodeJws: verifyAppleJws } = require('./apple-notifications');
const lossLimit = require('./lossLimit');
// Second MT5 provider (D-048, D-050). MetaKit accounts are stored as "mk:<id>"
// in the MetaAPI account fields; the low-level MetaAPI helpers below hand
// those ids to this module. MT5_PROVIDER=metakit switches all new connects.
const metakit = require('./metakit');
// Referral program (D-081): code in "How did you hear about us?", friend code mail, EUR 5 rewards.
const { createReferrals } = require('./referrals');

// Loss-limit mode feature flag. OFF by default: with the flag off every user
// keeps the exact trade-count behaviour, and /status, /settings and /unlock
// answer exactly as before. LOSS_MODE_TEST_USER_IDS (comma separated Keychain
// UUIDs) enables it for test devices only, so TestFlight can be tested
// against production without touching real users.
const LOSS_MODE_ENABLED = process.env.LOSS_MODE_ENABLED === 'true';
const LOSS_MODE_TEST_USER_IDS = new Set(
    (process.env.LOSS_MODE_TEST_USER_IDS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean)
);
// App builds below this version never see or set loss mode. Default is
// deliberately unreachable until the approved App Store version is known.
const LOSS_MODE_MIN_APP_VERSION = process.env.LOSS_MODE_MIN_APP_VERSION || '999.0.0';

// Reinstall guard feature flag. OFF by default: /reset-after-onboarding then
// behaves exactly as before (fresh tokens, unlocked, only the in-memory MetaAPI
// account is removed). REINSTALL_GUARD_TEST_USER_IDS (comma separated Keychain
// UUIDs) turns it on for test devices only.
const REINSTALL_GUARD_ENABLED = process.env.REINSTALL_GUARD_ENABLED === 'true';
const REINSTALL_GUARD_TEST_USER_IDS = new Set(
    (process.env.REINSTALL_GUARD_TEST_USER_IDS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean)
);
function isReinstallGuardOn(userId) {
    return REINSTALL_GUARD_ENABLED || (!!userId && REINSTALL_GUARD_TEST_USER_IDS.has(String(userId).toLowerCase()));
}

// =====================
// Startup checks
// =====================
if (!process.env.SUPABASE_SERVICE_ROLE_KEY) {
    console.error('FATAL: SUPABASE_SERVICE_ROLE_KEY environment variable is not set.');
    process.exit(1);
}

const app = express();

// Railway sits its own reverse proxy in front of the app (single hop), so
// Express needs to trust it to read the real client IP from X-Forwarded-For.
// Without this, express-rate-limit logs a ValidationError and falls back to
// an unreliable key, meaning the /connect-mt5, /unlock etc. per-IP limits
// are not counting the actual client IP.
app.set('trust proxy', 1);

// =====================
// Security middleware
// =====================
app.use(cors({ origin: 'https://emotionlock.app' }));
// F9: Explicit body size limit, prevents oversized payloads from reaching JSON parsing.
// Exception: Apple App Store Server Notifications V2. Their signedPayload is a JWS
// with the full x5c certificate chain plus nested signed transaction/renewal info,
// which is well above 10kb. With the global 10kb cap every Apple webhook got a 413
// and was never processed. That route gets its own, still bounded, limit. It is
// authenticated by JWS signature verification against the Apple Root CA.
const defaultJsonParser = express.json({ limit: '10kb' });
const appleNotificationJsonParser = express.json({ limit: '256kb' });
// MetaKit webhooks are signed over the raw body, so that route keeps the raw
// bytes (verified with HMAC before parsing). Account events carry the full
// account object, hence the larger limit.
const metakitWebhookRawParser = express.raw({ type: '*/*', limit: '64kb' });
// /purchase carries a signed StoreKit transaction (JWS with 3 certificates,
// about 5kb), too close to the 10kb default.
const purchaseJsonParser = express.json({ limit: '32kb' });
app.use((req, res, next) => {
    if (req.path === '/apple/notifications') return appleNotificationJsonParser(req, res, next);
    if (req.path.startsWith('/purchase/')) return purchaseJsonParser(req, res, next);
    if (req.path === '/webhooks/metakit') return metakitWebhookRawParser(req, res, next);
    return defaultJsonParser(req, res, next);
});

// Debug logger — only logs in non-production environments
const debugLog = (...args) => { if (process.env.NODE_ENV !== 'production') console.log(...args); };

// UUID v4 regex used to validate userId (the Keychain UUID) before it touches
// userStates or Supabase (F5)
const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// Timing-safe admin key comparison
function isValidAdminKey(key) {
    if (!key || !process.env.ADMIN_KEY) return false;
    try {
        return crypto.timingSafeEqual(Buffer.from(key), Buffer.from(process.env.ADMIN_KEY));
    } catch {
        return false;
    }
}

// Rate limiters
const unlockLimiter = rateLimit({
    windowMs: 60 * 60 * 1000, // 1 hour
    max: 5,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many unlock attempts. Try again in an hour.' },
});

const mt5Limiter = rateLimit({
    windowMs: 60 * 60 * 1000, // 1 hour
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many connection attempts. Try again in an hour.' },
});

// F5: Rate limit on /status — the iOS app polls every 5s (720/hour per device).
// 1200/hour per IP leaves plenty of room for legitimate polling from a single household
// while blocking automated scanners that probe random UUIDs to pollute the DB.
const statusLimiter = rateLimit({
    windowMs: 60 * 60 * 1000, // 1 hour
    max: 1200,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests. Please try again later.' },
});

// Onboarding funnel events: the app fires ~9 of these once, during the first
// run. 120/hour per IP is far above any legitimate need and blocks UUID-spraying
// scanners from polluting the funnel table.
const onboardingEventLimiter = rateLimit({
    windowMs: 60 * 60 * 1000, // 1 hour
    max: 120,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests. Please try again later.' },
});

// App write endpoints (register-device, settings, profile). The app calls
// these a handful of times per session, so 120/hour per IP never hits a real
// user but stops scripted spraying of random IDs into userStates and Supabase.
function appWriteLimiter(max) {
    return rateLimit({
        windowMs: 60 * 60 * 1000,
        max,
        standardHeaders: true,
        legacyHeaders: false,
        message: { error: 'Too many requests. Please try again later.' },
    });
}
const registerDeviceLimiter = appWriteLimiter(120);
const settingsLimiter       = appWriteLimiter(120);
const profileLimiter        = appWriteLimiter(30);
// Account deletion is a one-off action. 5/hour per IP leaves room for retries.
const deleteAccountLimiter  = appWriteLimiter(5);
// License activation: blocks brute forcing EL-XXXX-XXXX codes.
const activateLimiter       = appWriteLimiter(10);

// =====================
// Supabase setup
// =====================
const SUPABASE_URL = process.env.SUPABASE_URL;
if (!SUPABASE_URL) {
    console.error('FATAL: SUPABASE_URL environment variable is not set.');
    process.exit(1);
}
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const supabase = createClient(SUPABASE_URL, SUPABASE_KEY);

// Referral program (D-081). Every hook is a no-op unless REFERRALS_ENABLED=1.
// The mail helpers are function declarations further down (hoisted).
const referrals = createReferrals({
    supabase,
    sendUserMail: (m) => sendUserMail(m),
    notifyAdmin: (m) => notifyAdmin(m),
    notifyAdminOnce: (m) => notifyAdminOnce(m),
});

// ── Engagement activity logging (spoor 1) ──────────────────────────────────
// Fire-and-forget: mag NOOIT een request-pad blokkeren of breken. activity_events
// is een append-only log die het Command Center leest voor het engagement-rapport.
async function logActivity(userId, type, metadata = {}) {
    try {
        await supabase.from('activity_events').insert({ user_id: userId, type, metadata });
    } catch (_) { /* best-effort */ }
}
// App version from the X-App-Version header ("2.19"). Anything else is ignored.
function sanitizeAppVersion(raw) {
    return (typeof raw === 'string' && /^\d{1,3}(\.\d{1,3}){0,3}$/.test(raw.trim())) ? raw.trim() : null;
}
async function touchLastSeen(userId, appVersion = null) {
    try {
        const now = new Date().toISOString();
        const fields = { last_seen_at: now };
        if (appVersion) { fields.app_version = appVersion; fields.app_version_seen_at = now; }
        await supabase.from('purchases').update(fields).eq('user_id', userId);
    } catch (_) { /* best-effort */ }
}

// Blocking setup reported by the iOS app (X-Block-Setup header on /status):
// "st=approved;apps=2;cats=0;mt5=1;shield=1". Lets support see whether a lock
// can block anything on the user's iPhone. Counts only, no app identities.
// Older app builds do not send it, then nothing is recorded.
const blockSetupSchema = z.object({
    st: z.enum(['approved', 'denied', 'notDetermined']),
    apps: z.coerce.number().int().min(0).max(1000),
    cats: z.coerce.number().int().min(0).max(1000),
    mt5: z.coerce.number().int().min(0).max(1),
    shield: z.coerce.number().int().min(0).max(1),
});

function parseBlockSetupHeader(raw) {
    if (typeof raw !== 'string' || raw.length > 200) return null;
    const fields = {};
    for (const part of raw.split(';')) {
        const [key, value] = part.split('=');
        if (key && value !== undefined) fields[key.trim()] = value.trim();
    }
    const parsed = blockSetupSchema.safeParse(fields);
    if (!parsed.success) return null;
    const setup = parsed.data;
    return {
        ...setup,
        mt5: setup.mt5 === 1,
        shield: setup.shield === 1,
        // Same rule as BlockingManager.canBlock in the app.
        canBlock: setup.st === 'approved' && (setup.apps > 0 || setup.cats > 0 || setup.mt5 === 1),
    };
}

// Stores the setup when it changes (not every 5s poll) and logs a warning,
// once per day, when the user is locked while nothing can be blocked.
function recordBlockSetup(userId, user, rawHeader) {
    const setup = parseBlockSetupHeader(rawHeader);
    if (!setup || !UUID_V4_RE.test(String(userId))) return;
    const key = JSON.stringify(setup);
    if (user.blockSetupKey !== key) {
        const previous = user.blockSetup;
        user.blockSetupKey = key;
        user.blockSetup = setup;
        console.log(`[block-setup] ${String(userId).slice(0, 8)}: st=${setup.st} apps=${setup.apps} cats=${setup.cats} mt5=${setup.mt5} shield=${setup.shield} canBlock=${setup.canBlock}${previous ? ` (was canBlock=${previous.canBlock} shield=${previous.shield})` : ''}`);
        supabase.from('purchases')
            .update({ block_setup: setup, block_setup_at: new Date().toISOString() })
            .eq('user_id', String(userId).toLowerCase())
            .then(({ error }) => {
                if (error) console.error(`[block-setup] write failed for ${String(userId).slice(0, 8)}:`, error.message);
            })
            .catch(() => {});
    }
    if (user.isLocked && !setup.canBlock && user.unprotectedLockLoggedFor !== user.lastReset) {
        user.unprotectedLockLoggedFor = user.lastReset;
        console.log(`[lock-unprotected] ${String(userId).slice(0, 8)}: locked but nothing can be blocked on the device (st=${setup.st} apps=${setup.apps} cats=${setup.cats} mt5=${setup.mt5})`);
    }
}

async function getStoredTokens(licenseCode) {
    const { data } = await supabase
        .from('purchases')
        .select('emergency_tokens_remaining')
        .eq('license_code', licenseCode)
        .single();
    return data?.emergency_tokens_remaining ?? null;
}

async function saveTokens(licenseCode, tokens) {
    await supabase
        .from('purchases')
        .update({ emergency_tokens_remaining: tokens })
        .eq('license_code', licenseCode);
}

// UUID-based save — used for all Apple IAP users (the standard flow)
async function saveTokensByUserId(userId, tokens) {
    await supabase
        .from('purchases')
        .update({ emergency_tokens_remaining: tokens })
        .eq('user_id', userId);
}

async function saveDailyTrades(userId, count, dateStr) {
    await supabase
        .from('purchases')
        .update({ daily_trades_count: count, daily_trades_date: dateStr })
        .eq('user_id', userId);
}

// Emergency unlocks in trade mode give one extra trade by lowering tradesCount.
// That used to live in memory only: after a restart the old count came back
// from Supabase (or the seed recounted every close) and the user was locked
// again, token gone. The credits are stored with their day and subtracted from
// the recount. Own update call, so a missing column (migration 015 not run)
// can never break the other writes.
async function saveUnlockCredits(userId, credits, dateStr) {
    const { error } = await supabase
        .from('purchases')
        .update({ daily_unlock_credits: credits, daily_unlock_date: dateStr })
        .eq('user_id', userId);
    if (error) console.log(`[unlock-credits] save failed for ${String(userId).slice(0,8)}: ${error.message}`);
}

async function restoreUnlockCredits(userId, user, todayISO) {
    const { data, error } = await supabase
        .from('purchases')
        .select('daily_unlock_credits, daily_unlock_date')
        .eq('user_id', userId)
        .maybeSingle();
    if (error || !data) return;
    if (data.daily_unlock_date === todayISO && Number(data.daily_unlock_credits) > 0) {
        user.unlockCredits = Number(data.daily_unlock_credits);
    }
}

// ── Loss-limit mode helpers ────────────────────────────────────────────────
// Loss-mode columns are written in their OWN update calls, never merged into
// an existing update. If migration 009 has not run yet the write simply fails
// on its own and can never break max_trades, tokens or MT5 persistence.

function isLossModeOn(userId) {
    return LOSS_MODE_ENABLED || (!!userId && LOSS_MODE_TEST_USER_IDS.has(String(userId).toLowerCase()));
}

// True when this request comes from an app build that may use loss mode.
function isLossModeAvailable(req, userId) {
    if (!isLossModeOn(userId)) return false;
    return lossLimit.compareVersions(req.headers['x-app-version'], LOSS_MODE_MIN_APP_VERSION) >= 0;
}

function isLossMode(user) {
    return lossLimit.effectiveLimitMode(user, isLossModeOn(user.userId)) === 'loss';
}

async function saveDailyPnl(userId, user) {
    const { error } = await supabase
        .from('purchases')
        .update({
            daily_net_pnl: user.dailyNetPnl ?? 0,
            daily_pnl_date: user.lastReset,
            loss_unlock_pending: !!user.lossUnlockPending,
        })
        .eq('user_id', userId);
    if (error) debugLog(`[pnl] save failed for ${userId.slice(0, 8)}: ${error.message}`);
    // Own call (migration 028), so a missing column never blocks the save above.
    const { error: losingError } = await supabase
        .from('purchases')
        .update({ daily_losing_pnl: user.dailyLosingPnl ?? 0 })
        .eq('user_id', userId);
    if (losingError) debugLog(`[pnl] losing save failed for ${userId.slice(0, 8)}: ${losingError.message}`);
}

async function saveLimitSettings(userId, user) {
    const { error } = await supabase
        .from('purchases')
        .update({
            limit_mode: user.limitMode || lossLimit.DEFAULT_LIMIT_MODE,
            max_daily_loss: user.maxDailyLoss ?? null,
            pending_limit_mode: user.pendingLimitMode ?? null,
            pending_limit_value: user.pendingLimitValue ?? null,
        })
        .eq('user_id', userId);
    if (error) debugLog(`[limit] save failed for ${userId.slice(0, 8)}: ${error.message}`);
    // Own call (migration 028), so a missing column never blocks the save above.
    const { error: losingError } = await supabase
        .from('purchases')
        .update({
            loss_losing_only: !!user.lossLosingOnly,
            pending_loss_losing_only: typeof user.pendingLossLosingOnly === 'boolean' ? user.pendingLossLosingOnly : null,
        })
        .eq('user_id', userId);
    if (losingError) debugLog(`[limit] losing-only save failed for ${userId.slice(0, 8)}: ${losingError.message}`);
}

async function saveAccountCurrency(userId, currency) {
    const { error } = await supabase
        .from('purchases')
        .update({ account_currency: currency })
        .eq('user_id', userId);
    if (error) debugLog(`[currency] save failed for ${userId.slice(0, 8)}: ${error.message}`);
}

// Restore loss-mode state after a server restart. Separate query so missing
// columns (migration not yet applied) never block the rest of /status.
async function restoreLossLimitState(userId, user, todayISO) {
    const { data, error } = await supabase
        .from('purchases')
        .select('limit_mode, max_daily_loss, pending_limit_mode, pending_limit_value, daily_net_pnl, daily_pnl_date, loss_unlock_pending, account_currency')
        .eq('user_id', userId)
        .maybeSingle();
    if (error || !data) return;
    if (lossLimit.LIMIT_MODES.includes(data.limit_mode)) user.limitMode = data.limit_mode;
    if (data.max_daily_loss != null) user.maxDailyLoss = Number(data.max_daily_loss);
    if (lossLimit.LIMIT_MODES.includes(data.pending_limit_mode)) {
        user.pendingLimitMode = data.pending_limit_mode;
        user.pendingLimitValue = data.pending_limit_value != null ? Number(data.pending_limit_value) : null;
    }
    if (data.account_currency) user.accountCurrency = data.account_currency;
    if (data.daily_pnl_date === todayISO) {
        if (data.daily_net_pnl != null) user.dailyNetPnl = Number(data.daily_net_pnl);
        user.lossUnlockPending = data.loss_unlock_pending === true;
    }
    // "Only count losing trades" (migration 028). Separate query so a missing
    // column never blocks the restore above.
    const { data: losing, error: losingError } = await supabase
        .from('purchases')
        .select('loss_losing_only, pending_loss_losing_only, daily_losing_pnl')
        .eq('user_id', userId)
        .maybeSingle();
    if (losingError || !losing) return;
    user.lossLosingOnly = losing.loss_losing_only === true;
    user.pendingLossLosingOnly = typeof losing.pending_loss_losing_only === 'boolean' ? losing.pending_loss_losing_only : null;
    if (data.daily_pnl_date === todayISO && losing.daily_losing_pnl != null) {
        user.dailyLosingPnl = Number(losing.daily_losing_pnl);
    }
}

// Fetch the account's deposit currency once (loss limits are expressed in
// it). Fire-and-forget, throttled to one attempt per 10 minutes per user.
// Read-only call on the existing account: no new MetaAPI account, no cost.
async function maybeFetchAccountCurrency(userId, user) {
    if (user.accountCurrency || !user.metaApiAccountId) return;
    const nowMs = Date.now();
    if (user.lastCurrencyFetchAttempt && nowMs - user.lastCurrencyFetchAttempt < 10 * 60 * 1000) return;
    user.lastCurrencyFetchAttempt = nowMs;
    if (metakit.isMetaKitId(user.metaApiAccountId)) {
        try {
            const raw = await metakit.getCurrency(user.metaApiAccountId);
            const currency = typeof raw === 'string' ? raw.trim().toUpperCase().slice(0, 8) : null;
            if (!currency) return;
            user.accountCurrency = currency;
            saveAccountCurrency(userId, currency).catch(() => {});
            console.log(`[currency] ${userId.slice(0, 8)}: account currency ${currency} (metakit)`);
        } catch (e) {
            debugLog(`[currency] metakit fetch error for ${userId.slice(0, 8)}: ${e.message}`);
        }
        return;
    }
    // Legacy MetaAPI id (D-058): MetaAPI is no longer used, nothing to fetch.
}

// Clears today's loss-mode counters (account switch, onboarding reset).
function resetDailyPnl(user) {
    user.dailyNetPnl = 0;
    user.dailyLosingPnl = 0;
    user.pnlPositionCents = {};
    user.pnlDealIds = new Set();
    user.lossUnlockPending = false;
}

// =====================
// Subscription / access helpers
// =====================
// The iOS app polls /status every 5s, so we cache the subscription state per
// user to avoid hammering Supabase. Cache is invalidated whenever /purchase
// or the App Store Server Notifications V2 webhook updates the row, so any
// real state change is reflected within at most SUBSCRIPTION_CACHE_TTL_MS.
const SUBSCRIPTION_CACHE_TTL_MS = 60 * 1000;

// Grace window AFTER trial_ends_at before the MetaAPI account is undeployed.
// Covers Apple's billing retry plus accidental cancellations so users who
// re-subscribe within 48h keep their MT5 connection without reconnect setup.
const SUBSCRIPTION_GRACE_MS = 48 * 60 * 60 * 1000;

// Activation month: the one-time MT5 Activation license includes 30 days of
// full access. Only after that window does the user need the monthly
// subscription. The window starts at the later of the license purchase and
// the end of the 4-day app trial, so buying during the trial never costs the
// user trial days. Stored once in purchases.license_period_ends_at.
const ACTIVATION_PERIOD_MS = 30 * 24 * 60 * 60 * 1000;

function computeLicensePeriodEnd(purchasedAtMs, appTrialEndsAtMs) {
    const start = Math.max(purchasedAtMs, appTrialEndsAtMs || 0);
    return new Date(start + ACTIVATION_PERIOD_MS);
}

// Internal test devices with permanent access (the founder's own phone(s)).
// Comma-separated Keychain userIds in the Railway env var
// UNLIMITED_ACCESS_USER_IDS. Kept out of source on purpose: no userIds in git,
// and adding/removing a device is a Railway variable change, not a deploy.
// These users bypass every subscription/trial gate AND the cost-cleanup jobs
// that would otherwise undeploy their MetaAPI account after the trial.
const UNLIMITED_ACCESS_USER_IDS = new Set(
    (process.env.UNLIMITED_ACCESS_USER_IDS || '')
        .split(',')
        .map(id => id.trim().toLowerCase())
        .filter(Boolean)
);
function hasUnlimitedAccess(userId) {
    return !!userId && UNLIMITED_ACCESS_USER_IDS.has(String(userId).toLowerCase());
}

const subscriptionCache = new Map();

function invalidateSubscriptionCache(userId) {
    if (!userId) return;
    subscriptionCache.delete(userId);
}

async function getSubscriptionState(userId) {
    const cached = subscriptionCache.get(userId);
    if (cached && (Date.now() - cached.fetchedAt) < SUBSCRIPTION_CACHE_TTL_MS) {
        return cached;
    }
    const { data, error } = await supabase
        .from('purchases')
        .select('subscription_status, trial_ends_at, license_code, app_trial_started_at, app_trial_ends_at, license_period_ends_at')
        .eq('user_id', userId)
        .maybeSingle();
    if (error) {
        console.error(`[subscription] Supabase lookup failed for ${userId}:`, error.message);
        // Fail open on transient Supabase errors so a paying user is never
        // locked out by a database hiccup. The next refresh re-checks.
        return {
            status: null, trialEndsAt: null, hasLicense: false,
            appTrialStartedAt: null, appTrialEndsAt: null, licensePeriodEndsAt: null,
            fetchedAt: Date.now(), failedOpen: true,
        };
    }
    const state = {
        status: data?.subscription_status ?? null,
        trialEndsAt: data?.trial_ends_at ? new Date(data.trial_ends_at).getTime() : null,
        hasLicense: !!data?.license_code,
        // App-level trial: separate from Apple's subscription trial. See migration 002.
        appTrialStartedAt: data?.app_trial_started_at ? new Date(data.app_trial_started_at).getTime() : null,
        appTrialEndsAt: data?.app_trial_ends_at ? new Date(data.app_trial_ends_at).getTime() : null,
        // End of the activation month included with the license (migration 012).
        licensePeriodEndsAt: data?.license_period_ends_at ? new Date(data.license_period_ends_at).getTime() : null,
        fetchedAt: Date.now(),
        failedOpen: false,
    };
    subscriptionCache.set(userId, state);
    return state;
}

// True iff the user is currently in their 4-day free trial window.
function isAppTrialActive(state) {
    if (!state || !state.appTrialEndsAt) return false;
    return state.appTrialEndsAt > Date.now();
}

// True iff the user holds the license and is inside the activation month it
// includes. A refunded license clears license_code, so this turns false the
// moment Apple reports the refund, even though license_period_ends_at stays.
function isActivationPeriodActive(state) {
    if (!state || !state.hasLicense || !state.licensePeriodEndsAt) return false;
    return state.licensePeriodEndsAt > Date.now();
}

// True when the user is entitled to use trade-tracking features right now.
// Rules:
//   - In-app 4-day trial active: always allowed (covers brand new users who
//     haven't paid yet but are inside their free trial).
//   - License + activation month active: allowed (30 days included with the
//     one-time MT5 Activation, before the subscription is needed).
//   - 'active' or 'trialing': always allowed.
//   - 'expired' BUT trial_ends_at is still in the future: Apple sometimes
//     reports 'expired' during a billing retry window before the access
//     period has actually ended. Honour Apple's expiresDate as the source
//     of truth and keep the user active until then.
//   - 'expired' AND past trial_ends_at: blocked, UNLESS the in-app trial is
//     still running (rare edge case where someone subscribed, cancelled and
//     is back inside the original 4-day trial — let them finish it).
//   - App trial expired AND no active sub: blocked.
//   - status null AND app trial not started yet: treat as access. Brand new
//     user who hasn't connected MT5 yet — they're allowed to reach
//     /connect-mt5 which is what starts the trial.
async function isSubscriptionActive(userId) {
    if (hasUnlimitedAccess(userId)) return true;
    const state = await getSubscriptionState(userId);
    if (!state) return true;
    if (isAppTrialActive(state)) return true;
    // License holder inside the activation month included with the license.
    if (isActivationPeriodActive(state)) return true;
    if (state.status === 'active' || state.status === 'trialing') return true;
    if (state.status === 'expired') {
        if (state.trialEndsAt && state.trialEndsAt > Date.now()) return true;
        // Edge case: returning user whose old Apple ID had a cancelled sub
        // but who has NEVER started the in-app trial under this user_id.
        // Without this branch they can't reach /connect-mt5 to start their
        // first free trial. We grant access here exactly like pre-trial below.
        if (!state.appTrialStartedAt) return true;
        return false;
    }
    // status === null
    // If the in-app trial has already started AND ended without a paid sub,
    // the user is past their free trial and must subscribe.
    if (state.appTrialEndsAt && state.appTrialEndsAt <= Date.now()) return false;
    // Pre-trial (no MT5 connect yet) and no Apple data: allow. The trial will
    // start the moment they call /connect-mt5.
    return true;
}

// Used by the periodic cleanup job to find users whose MetaAPI account can
// be safely undeployed. Requires 'expired' status AND past the grace window.
async function isPastGracePeriod(userId) {
    if (hasUnlimitedAccess(userId)) return false;
    const state = await getSubscriptionState(userId);
    if (!state || state.status !== 'expired') return false;
    if (!state.trialEndsAt) return false;
    return (Date.now() - state.trialEndsAt) > SUBSCRIPTION_GRACE_MS;
}

// =====================
// APNs setup
// =====================
let apnProvider = null;
if (process.env.APNS_KEY_BASE64) {
    try {
        const apnKey = Buffer.from(process.env.APNS_KEY_BASE64, 'base64').toString('utf8');
        apnProvider = new apn.Provider({
            token: {
                key: apnKey,
                keyId: process.env.APNS_KEY_ID,
                teamId: process.env.APNS_TEAM_ID,
            },
            production: process.env.APNS_PRODUCTION === 'true'
        });
        console.log('APNs provider initialized');
    } catch (err) {
        console.error('APNs provider init failed (push notifications disabled):', err.message);
        apnProvider = null;
    }
}

// Returns { ok, error? } so callers that care (e.g. the admin send-push
// endpoint) can report per-recipient success/failure. Existing call sites
// that don't use the return value are unaffected.
//
// extraPayload is merged into the raw APNs payload (outside "aps"), which is
// how custom data reaches the iOS app's userInfo dictionary. The admin
// send-push endpoint uses this to carry { pushSendId, deepLink } so a tap can
// be attributed back to a specific send and optionally deep-link in-app.
// Existing callers that don't pass it are unaffected (empty payload).
async function sendPushNotification(deviceToken, title, body, extraPayload = {}) {
    if (!apn || !apnProvider) return { ok: false, error: 'APNs not configured' };
    if (!deviceToken) return { ok: false, error: 'No device token' };
    const notification = new apn.Notification();
    notification.expiry = Math.floor(Date.now() / 1000) + 3600;
    notification.badge = 1;
    notification.sound = 'default';
    notification.alert = { title, body };
    notification.topic = process.env.APNS_BUNDLE_ID || 'com.emotionlock.EmotionLock';
    notification.payload = extraPayload;
    // Lock pushes also wake the app in the background (content-available) so
    // it can apply the Screen Time shield without the user opening it.
    if (extraPayload && extraPayload.type === 'lock') notification.contentAvailable = true;
    try {
        const result = await apnProvider.send(notification, deviceToken);
        if (result.failed.length > 0) {
            const reason = result.failed[0].response?.reason || 'Unknown APNs failure';
            console.log('Push failed:', result.failed[0].response);
            return { ok: false, error: reason };
        }
        console.log('Push sent successfully');
        return { ok: true };
    } catch (err) {
        console.error('Push error:', err.message);
        return { ok: false, error: err.message };
    }
}

// Lock push plus bookkeeping for the reminder below. The app confirms by
// calling /status (foreground poll or background wake). The shield is applied
// by the app itself, so until that call we cannot assume anything is blocked.
const LOCK_PUSH_SUFFIX = 'Open EmotionLock to make sure your trading apps are blocked.';
const LOCK_REMINDER_DELAYS_MS = [3 * 60 * 1000, 15 * 60 * 1000];

async function sendLockPush(user, body) {
    user.lockPushAt = Date.now();
    user.lockAckAt = null;
    user.lockReminderCount = 0;
    return sendPushNotification(user.deviceToken, 'EmotionLock activated', body, { type: 'lock' });
}

// At most two reminders (after 3 and 15 minutes) while the user is locked and
// the app has not checked in since the lock push. Covers an app that was
// swiped away, where iOS does not deliver the background wake.
async function maybeSendLockReminder(userId, user) {
    if (!user || !user.isLocked || !user.lockPushAt || user.lockAckAt) return;
    const count = user.lockReminderCount || 0;
    if (count >= LOCK_REMINDER_DELAYS_MS.length) return;
    if (Date.now() - user.lockPushAt < LOCK_REMINDER_DELAYS_MS[count]) return;
    user.lockReminderCount = count + 1;
    console.log(`[lock-reminder] ${String(userId).slice(0,8)}: app has not checked in since the lock, reminder ${count + 1}/${LOCK_REMINDER_DELAYS_MS.length}`);
    if (!user.deviceToken) {
        // No push token (user declined notifications on an app build before
        // the always-register fix): neither the background wake nor this
        // reminder can reach the phone, so MT5 stays open until the user
        // happens to open EmotionLock (42C65965 and 77BFE0CD, 1-3 Dec).
        // Mail instead, at most once per Amsterdam day.
        if (count === 0) await sendLockMailNoPush(userId, user).catch(() => {});
        return;
    }
    if (user.notificationsAllowed === false && count === 0) {
        // Token but notifications off (iOS 2.19+): the background wake did
        // not land (app swiped away or Background App Refresh off) and the
        // reminder below stays invisible. Mail as well. The push still goes
        // out, because its content-available part can wake the app.
        await sendLockMailNoPush(userId, user).catch(() => {});
    }
    await sendPushNotification(
        user.deviceToken,
        'Your trading apps are not locked yet',
        'You reached your limit today. Open EmotionLock to lock your trading apps.',
        { type: 'lock' }
    );
}

// Fallback for a lock that cannot reach the phone by push. Once per day per
// user; the day check survives restarts through email_sends.
async function sendLockMailNoPush(userId, user) {
    const short = String(userId).slice(0, 8);
    const today = getAmsterdamDateStr(new Date());
    if (user.lockMailDate === today) return;
    user.lockMailDate = today;
    const email = await lookupUserEmail(userId);
    if (!email) {
        console.log(`[lock-mail] ${short}: no push token and no email on file`);
        return;
    }
    try {
        const { data } = await supabase
            .from('email_sends')
            .select('id')
            .eq('template_key', 'lock_no_push')
            .eq('to_email', email)
            .gte('created_at', new Date(Date.now() - 20 * 3600 * 1000).toISOString())
            .limit(1);
        if (Array.isArray(data) && data.length > 0) return;
    } catch (_) { /* send anyway: a duplicate beats a missed lock */ }
    const limitText = isLossMode(user)
        ? `your daily loss limit of ${lossLimit.formatMoney(user.maxDailyLoss, user.accountCurrency)}`
        : `your limit of ${user.maxTrades} trade${user.maxTrades > 1 ? 's' : ''} today`;
    const text = [
        'Hi,',
        '',
        `You reached ${limitText}, but your trading apps are not locked yet.`,
        'Open EmotionLock on your iPhone now and the lock is applied right away.',
        '',
        'Why you got this mail: notifications for EmotionLock are turned off on your iPhone, so we could not lock your apps in the background.',
        'Turn them on in Settings > EmotionLock > Notifications (and keep Background App Refresh on) and the lock will kick in automatically next time.',
        '',
        'Bart',
        'EmotionLock',
    ].join('\n');
    const html = text.split('\n').map(l => l ? `<p style="margin:0 0 8px">${l}</p>` : '').join('');
    const result = await sendUserMail({ to: email, subject: 'Your trading apps are not locked yet', text, html, templateKey: 'lock_no_push' });
    console.log(`[lock-mail] ${short}: ${user.deviceToken ? 'notifications off' : 'no push token'}, mail=${result}`);
    logActivity(userId, 'lock_mail_no_push', { mail: result === 'sent' });
}

// MT5 connection lost: tell the user (push + mail) and Bart (mail).
// Without this a user whose MetaAPI account drops off the broker notices
// nothing: no trades are counted and the lock never fires (994FB0B1, Bybit,
// 19 Nov 2026). Reconnecting in the app pushes the new password to the same
// MetaAPI account, so the user only has to reconnect once.
// Counts as down: any poll where the account is not DEPLOYED + CONNECTED or
// SYNCHRONIZING. Failed lookups (429/5xx/timeout) do not count. The clock
// starts at the first down poll and stops at the first healthy one.
const MT5_DOWN_NOTIFY_AFTER_MS = 20 * 60 * 1000;
const MT5_DOWN_NOTIFY_EVERY_MS = 24 * 3600 * 1000;

// System-wide outage alert: at most once per 3 hours.
const MT5_OUTAGE_ALERT_EVERY_MS = 3 * 3600 * 1000;
let mt5OutageAlertAt = 0;

// True when (almost) every tracked account is down at the same time. Then the
// cause is MetaAPI or our billing, not the user's broker login, and telling
// each user to reconnect is wrong (20 Nov 2026: 8 of 8 accounts down for
// hours after the balance top-up, users got "reconnect" mails anyway).
function isSystemWideMt5Outage() {
    const tracked = Object.values(userStates).filter(u => u && u.metaApiAccountId);
    if (tracked.length < 3) return false;
    const down = tracked.filter(u => u.mt5DownSince).length;
    return down / tracked.length >= 0.8;
}

function trackMt5Down(userId, user, isReady, accountInfo) {
    if (isReady) {
        user.mt5DownSince = null;
        return;
    }
    if (!user.mt5DownSince) user.mt5DownSince = Date.now();
    if (Date.now() - user.mt5DownSince < MT5_DOWN_NOTIFY_AFTER_MS) return;
    maybeNotifyMt5Down(userId, user, accountInfo).catch(err => {
        console.error(`[mt5-down] ${String(userId).slice(0, 8)}: notify failed:`, err?.message ?? err);
    });
}

async function lookupUserEmail(userId) {
    const uid = String(userId).toLowerCase();
    try {
        const { data: c } = await supabase.from('email_contacts').select('email').eq('user_id', uid).not('email', 'is', null).limit(1).maybeSingle();
        if (c?.email) return c.email;
        const { data: p } = await supabase.from('purchases').select('email').eq('user_id', uid).not('email', 'is', null).limit(1).maybeSingle();
        if (p?.email) return p.email;
        const { data: pr } = await supabase.from('profiles').select('email').eq('user_id', uid).not('email', 'is', null).limit(1).maybeSingle();
        return pr?.email || null;
    } catch {
        return null;
    }
}

function mt5DownEmail(server, sinceText) {
    const lines = [
        'Hi,',
        '',
        `EmotionLock lost the connection to your MT5 account${server ? ` (${server})` : ''} at ${sinceText}.`,
        'Until you reconnect, we cannot see your trades, so your trading apps will not lock when you reach your daily limit.',
        '',
        'It takes a minute to fix:',
        '1. Open EmotionLock and go to Settings, then MT5 account.',
        '2. Connect again with your account number, server and investor password. If you changed or reset your investor password, use the new one.',
        '',
        'Trades you already closed today are counted as soon as you are connected again.',
        '',
        'Questions? Just reply to this email.',
        '',
        'Bart',
        'EmotionLock',
    ];
    const text = lines.join('\n');
    const html = `<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;font-size:15px;line-height:1.6;color:#1a1a1a;max-width:520px">`
        + lines.map(l => l === '' ? '<br>' : `<div>${escapeHtml(l)}</div>`).join('')
        + '</div>';
    return { text, html };
}

async function maybeNotifyMt5Down(userId, user, accountInfo) {
    const short = String(userId).slice(0, 8);
    const now = Date.now();
    if (user._mt5DownNotifyBusy) return;
    if (isSystemWideMt5Outage()) {
        const now = Date.now();
        if (!mt5OutageAlertAt || now - mt5OutageAlertAt > MT5_OUTAGE_ALERT_EVERY_MS) {
            mt5OutageAlertAt = now;
            const tracked = Object.values(userStates).filter(u => u && u.metaApiAccountId);
            console.error(`[mt5-down] system-wide: ${tracked.filter(u => u.mt5DownSince).length} of ${tracked.length} accounts down, users not notified`);
            notifyAdmin({
                subject: 'URGENT: almost all MT5 accounts down at once',
                lines: [
                    `${tracked.filter(u => u.mt5DownSince).length} of ${tracked.length} tracked MT5 accounts are not connected.`,
                    'This points to MetaKit or billing, not to user logins. Users are NOT told to reconnect while this lasts.',
                    'Check the MetaKit dashboard (app.metakit.cloud: accounts, slots, payment method) and their status.',
                ],
            }).catch(() => {});
        }
        return;
    }
    if (user.mt5DownNotifiedAt && now - user.mt5DownNotifiedAt < MT5_DOWN_NOTIFY_EVERY_MS) return;
    if (connectMt5InFlight.has(userId)) return;
    user._mt5DownNotifyBusy = true;
    try {
        const uid = String(userId).toLowerCase();
        // Survives restarts: skip when an earlier process already warned.
        const { data: row, error: readErr } = await supabase
            .from('purchases').select('mt5_disconnect_notified_at').eq('user_id', uid).limit(1).maybeSingle();
        const storedAt = row?.mt5_disconnect_notified_at ? new Date(row.mt5_disconnect_notified_at).getTime() : 0;
        if (storedAt && now - storedAt < MT5_DOWN_NOTIFY_EVERY_MS) {
            user.mt5DownNotifiedAt = storedAt;
            return;
        }
        // Claim first, so a second poll cannot send it twice.
        user.mt5DownNotifiedAt = now;
        if (!readErr) {
            const { error: writeErr } = await supabase
                .from('purchases').update({ mt5_disconnect_notified_at: new Date(now).toISOString() }).eq('user_id', uid);
            if (writeErr) console.warn(`[mt5-down] ${short}: could not store notified_at: ${writeErr.message}`);
        }

        const sinceText = new Date(user.mt5DownSince || now).toLocaleString('en-GB', {
            timeZone: 'Europe/Amsterdam', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit',
        }) + ' (CET)';
        const server = user.mt5Server || accountInfo?.server || '';
        const stateText = accountInfo ? `${accountInfo.state}/${accountInfo.connectionStatus}` : 'unknown';

        const push = user.deviceToken
            ? await sendPushNotification(
                user.deviceToken,
                'MT5 connection lost',
                'We cannot see your trades right now, so your limit cannot lock. Tap to reconnect your MT5 account.',
                { type: 'mt5_reconnect', deepLink: 'mt5_connect' }
            )
            : { ok: false, error: 'no device token' };

        const email = await lookupUserEmail(userId);
        let mailResult = 'no email on file';
        if (email) {
            const { text, html } = mt5DownEmail(server, sinceText);
            mailResult = await sendUserMail({ to: email, subject: 'Action needed: reconnect your MT5 account', text, html, templateKey: 'mt5_disconnected' });
        }

        console.log(`[mt5-down] ${short}: down since ${sinceText} (${stateText}), push=${push.ok ? 'sent' : push.error}, mail=${mailResult}`);
        logActivity(userId, 'mt5_disconnect_notified', { server, state: stateText, push: !!push.ok, mail: mailResult === 'sent' });
        notifyAdmin({
            subject: `MT5 disconnected: ${short} (${server || 'unknown server'})`,
            lines: [
                'A user was told to reconnect MT5.',
                '',
                `User:       ${userId}`,
                `Server:     ${server || 'unknown'}`,
                `Login:      ${user.mt5Login || 'unknown'}`,
                `State:      ${stateText}`,
                `Down since: ${sinceText}`,
                `Push:       ${push.ok ? 'sent' : `not sent (${push.error})`}`,
                `Mail:       ${email ? `${mailResult} (${email})` : mailResult}`,
            ],
        }).catch(() => {});
    } finally {
        user._mt5DownNotifyBusy = false;
    }
}

// True when the app polled /status in the last minute, i.e. it is open.
function appIsPolling(user) {
    return !!user._lastSessionMs && (Date.now() - user._lastSessionMs) < 60 * 1000;
}

// =====================
// MT5 provider: MetaKit only (D-058)
// =====================
// MetaAPI is no longer used anywhere. The provider helpers below keep their
// historic names (deployMetaApiAccount, fetchMetaApiAccountInfo, ...) and the
// purchases column keeps its name (meta_api_account_id) so call sites and the
// Command Center stay unchanged. Every id stored there is either a MetaKit id
// ("mk:<id>") or a legacy MetaAPI id. A legacy id is treated as an account that
// no longer exists: the user is shown as not connected and reconnects in the
// app, which creates a MetaKit account. MetaAPI itself is never called.
function isLegacyMt5AccountId(accountId) {
    return !!accountId && !metakit.isMetaKitId(accountId);
}

function legacyAccountError(accountId) {
    const err = new Error(`Legacy MetaAPI account ${accountId} is no longer supported: NotFoundError`);
    err.code = 'MT5_LEGACY_ACCOUNT';
    return err;
}

// Turns a raw MetaAPI error into a message the iOS app can show the user
// as-is, instead of the one generic "please try again" every /connect-mt5
// failure used to return regardless of cause. createMetaApiAccount() and
// deployMetaApiAccount() both throw `new Error(\`... : ${responseBodyText}\`)`
// where responseBodyText is MetaAPI's raw JSON error body, e.g.:
//   {"error":"ValidationError","message":".dat file for server X not found...","details":{"code":"E_SRV_NOT_FOUND"}}
// We only special-case error shapes we recognize with confidence; anything
// else falls back to the original generic message so we never show a
// wrong or misleading "specific" reason.
function friendlyMt5ConnectError(err) {
    const fallback = 'Failed to connect MT5 account. Please try again.';
    const raw = err?.message || '';
    const jsonStart = raw.indexOf('{');
    if (jsonStart === -1) return fallback;
    let parsed;
    try {
        parsed = JSON.parse(raw.slice(jsonStart));
    } catch {
        return fallback;
    }
    const code = parsed?.details?.code;
    const errorType = parsed?.error;
    if (code === 'E_SRV_NOT_FOUND') {
        return 'Server name not recognized by the broker. Please check the exact server name in your MT5 app (Settings → Server), including spaces and capitalization, and try again.';
    }
    if (errorType === 'BrokerSettingsDetection') {
        return 'Your broker server is being set up for the first time. Please wait about a minute and try again.';
    }
    if (errorType === 'TooManyRequestsError') {
        return 'The broker connection service is temporarily busy. Please wait a few minutes and try again.';
    }
    if (errorType === 'TimeoutError') {
        return 'The connection to your broker timed out. Please try again in a moment.';
    }
    if (code === 'E_AUTH') {
        return 'Your broker rejected the login. Please check your MT5 account number and investor password and try again.';
    }
    if (errorType === 'ValidationError') {
        return 'Could not verify your MT5 account details. Please double-check the server, account number and password.';
    }
    return fallback;
}

// Starts the MetaKit account (it reconnects to the broker).
async function deployMetaApiAccount(accountId) {
    if (isLegacyMt5AccountId(accountId)) throw legacyAccountError(accountId);
    await metakit.startAccount(accountId);
}

// Pushes a new password (and server) to an existing MetaKit account. Used when
// a user reconnects the SAME server + login but the account never reached the
// broker, so a user who first typed a wrong password can fix it in the app.
async function updateMetaApiAccountPassword(accountId, { server, password }) {
    if (isLegacyMt5AccountId(accountId)) throw legacyAccountError(accountId);
    return metakit.updateConnection(accountId, { server, password });
}

// "Undeploy" deletes the MetaKit account so its paid slot is free for the next
// user (a stopped MetaKit account keeps its slot and keeps costing). A legacy
// MetaAPI id is a no-op: Bart removes those accounts at MetaAPI himself.
async function undeployMetaApiAccount(accountId) {
    if (isLegacyMt5AccountId(accountId)) return;
    try { await metakit.releaseAccount(accountId); } catch (e) { console.log('Undeploy warning (metakit):', e.message); }
}

// Fire-and-forget redeploy used when /status restores a user from Supabase.
// Skips users without access so a paywalled user never costs MetaAPI hours,
// and clears meta_api_undeployed_at on success so the cleanup sweep can
// undeploy the account again later. Fails open on a subscription lookup
// error: a Supabase hiccup must never leave a paying user undeployed.
async function redeployOnRestoreIfActive(userId, accountId) {
    try {
        let active = true;
        try {
            active = await isSubscriptionActive(userId);
        } catch (e) {
            console.error(`[status] subscription check failed for ${userId}:`, e.message);
        }
        if (!active) {
            console.log(`[status] Skipping redeploy for ${userId.slice(0,8)}: no active access`);
            return;
        }
        await deployMetaApiAccount(accountId);
        await supabase
            .from('purchases')
            .update({ meta_api_undeployed_at: null })
            .eq('user_id', userId);
    } catch (e) {
        console.log(`[status] Redeploy warning for ${userId}:`, e.message);
    }
}

async function undeployAndDeleteMetaApiAccount(accountId) {
    if (isLegacyMt5AccountId(accountId)) return;
    await metakit.releaseAccount(accountId);
}

// Asks MetaKit to reconnect the account to the broker. Used by the polling
// auto-recovery path when an account stays disconnected. Returns true on
// success, false on any failure (logged, never throws to the polling loop).
async function redeployMetaApiAccount(accountId) {
    if (isLegacyMt5AccountId(accountId)) return false;
    try { await metakit.startAccount(accountId); return true; }
    catch (e) { console.error(`[redeploy] MetaKit start failed for ${accountId}: ${e.message}`); return false; }
}

async function getMetaApiAccountInfo(accountId) {
    const { account } = await fetchMetaApiAccountInfo(accountId);
    return account;
}

// Account lookup that tells the caller WHY there is no account: a 404 means
// the account is really gone (or a legacy MetaAPI id), anything else (5xx,
// timeout) may be transient. The trade poller needs that difference.
async function fetchMetaApiAccountInfo(accountId) {
    if (isLegacyMt5AccountId(accountId)) return { account: null, status: 404 };
    return metakit.fetchAccountInfo(accountId);
}

// MT5 server names are case-insensitive for the broker and MetaAPI stores its
// own casing ("XMGlobal-MT5 12" for a user who typed "XMGLOBAL-MT5 12"). A
// case-sensitive compare treated a re-typed server as a different account and
// sent the user down the delete-and-create path.
function sameMt5Server(a, b) {
    return String(a ?? '').trim().toLowerCase() === String(b ?? '').trim().toLowerCase();
}

// Admin mail for every MT5 connect attempt (Bart, 23 Nov 2026): success
// (first connect = trial started, later = reconnect) and failure, with who,
// which server and login, which provider and what the user was shown. Never
// the password. Failures for the same user are mailed at most every 5 minutes
// (the app retries). Fire-and-forget.
const connectFailNotifiedAt = new Map();
async function notifyAdminConnect({ userId, ok, isFirst, server, login, accountId, error, userMessage }) {
    try {
        if (!ok) {
            const last = connectFailNotifiedAt.get(userId);
            if (last && Date.now() - last < 5 * 60 * 1000) return;
            connectFailNotifiedAt.set(userId, Date.now());
        }
        const { data: prof } = await supabase
            .from('profiles')
            .select('first_name, last_name, email')
            .ilike('user_id', userId)
            .maybeSingle();
        const fullName = prof ? `${prof.first_name ?? ''} ${prof.last_name ?? ''}`.trim() : '';
        const who = fullName || 'A user';
        const ctx = await adminUserContext(userId);
        const provider = 'MetaKit';
        const subject = ok
            ? (isFirst ? `Trial started (MT5 connected): ${fullName || 'a user'}` : `MT5 reconnected: ${fullName || 'a user'} (${server})`)
            : `MT5 connect FAILED: ${fullName || 'a user'} (${server})`;
        const lines = ok
            ? [
                isFirst ? `${who} just connected MT5. Their 4-day free trial has started.` : `${who} connected MT5 again.`,
            ]
            : [
                `${who} tried to connect MT5 and it did not work.`,
                '',
                `Shown in the app: ${userMessage}`,
                `Error:            ${String(error?.code || '')} ${String(error?.message || '').slice(0, 400)}`.trim(),
            ];
        lines.push(
            '',
            `Server:   ${server}`,
            `Login:    ${login}`,
            `Provider: ${provider}${accountId ? ` (${accountId})` : ''}`,
            '',
            `Country:   ${ctx.country}`,
            `Heard via: ${ctx.heardVia}`,
            '',
            `Email:   ${prof?.email ?? 'unknown'}`,
            `User ID: ${userId}`,
            `Time:    ${adminNotifyTimestamp()} (Europe/Amsterdam)`,
            '',
            'View in Command Center: https://emotionlock.app/command',
        );
        await notifyAdmin({ subject, lines });
    } catch (e) {
        console.error(`[connect-notify] ${String(userId).slice(0,8)}: ${e.message}`);
    }
}

// Creates (or recovers by name) the user's MetaKit account. MetaKit is the
// only MT5 provider (D-058): there is no fallback. A rejected login is thrown
// as is; a server MetaKit does not know yet becomes MT5_BROKER_NOT_SUPPORTED,
// anything else (slot brake, payment, MetaKit unreachable) MT5_PROVIDER_BUSY.
async function createOrRecoverMt5Account(server, login, password, userId) {
    try {
        const result = await metakit.createOrRecoverAccount(server, String(login), password, userId);
        console.log(`[connect-mt5] ${String(userId).slice(0,8)}: connected via MetaKit (${result.id}, recovered=${result.recovered})`);
        return result;
    } catch (e) {
        if (/ValidationError/.test(String(e?.message))) throw e;
        const reason = e?.reason || e?.name || 'error';
        console.log(`[connect-mt5] ${String(userId).slice(0,8)}: MetaKit could not connect ${server} (${reason}: ${e?.message})`);
        logActivity(userId, 'mt5_connect_failed', { server, reason, provider: 'metakit' });
        const unsupported = /^broker_/.test(String(reason));
        const err = new Error(`MetaKit ${reason}`);
        err.code = unsupported ? 'MT5_BROKER_NOT_SUPPORTED' : 'MT5_PROVIDER_BUSY';
        throw err;
    }
}

// =====================
// Reconnect nudge after a late purchase (D-059)
// =====================
// A trial without a purchase frees its MetaKit account (and slot) one day
// after the trial ends. Someone who buys after that has no MT5 account any
// more and must connect again with the investor password. The app shows the
// "Connect MT5" button, but we also tell the user right away by push and mail.
// Called after a recorded purchase and after an Apple resubscribe. Sends at
// most once per user per 24 hours. Fire-and-forget.
const reconnectNudgeSentAt = new Map();
async function nudgeReconnectIfAccountGone(userId, reason) {
    const uid = String(userId).toLowerCase();
    try {
        const last = reconnectNudgeSentAt.get(uid);
        if (last && Date.now() - last < 24 * 3600 * 1000) return;
        const { data: row } = await supabase
            .from('purchases')
            .select('meta_api_account_id, mt5_server, device_token')
            .eq('user_id', uid)
            .limit(1)
            .maybeSingle();
        if (!row?.mt5_server) return; // never connected: the normal connect flow covers it
        let gone = !row.meta_api_account_id || isLegacyMt5AccountId(row.meta_api_account_id);
        if (!gone) {
            const { status } = await fetchMetaApiAccountInfo(row.meta_api_account_id);
            gone = status === 404;
        }
        if (!gone) return;
        reconnectNudgeSentAt.set(uid, Date.now());

        const push = row.device_token
            ? await sendPushNotification(row.device_token, 'One step left: connect MT5',
                'Thanks for your purchase. Connect your MT5 account again so EmotionLock can protect your limit.',
                { type: 'mt5_reconnect', deepLink: 'mt5_connect' })
            : { ok: false, error: 'no device token' };
        const email = await lookupUserEmail(userId);
        let mail = 'no email on file';
        if (email) {
            const { text, html } = renderPlainMail([
                'Hi,',
                '',
                'Thanks for your purchase, your EmotionLock access is active.',
                '',
                `One step left: connect your MT5 account again${row.mt5_server ? ` (${row.mt5_server})` : ''}. We disconnected it while you had no active access, so EmotionLock cannot see your trades yet.`,
                '',
                'Open EmotionLock, tap Connect MT5 and enter your server, login number and investor (read-only) password. It takes about a minute.',
                '',
                'Questions? Just reply to this email.',
                '',
                'Bart',
                'EmotionLock',
            ]);
            mail = await sendUserMail({ to: email, subject: 'One step left: connect your MT5 account', text, html, templateKey: 'mt5_reconnect_after_purchase' });
        }
        console.log(`[reconnect-nudge] ${uid.slice(0, 8)} (${reason}): account gone, push=${push.ok ? 'sent' : push.error}, mail=${mail}`);
        logActivity(userId, 'mt5_reconnect_nudged', { reason, push: !!push.ok, mail: mail === 'sent' });
    } catch (e) {
        console.error(`[reconnect-nudge] ${uid.slice(0, 8)}: ${e.message}`);
    }
}

// =====================
// Broker server requests (D-058)
// =====================
// A user tries a server MetaKit does not list yet. We remember the request,
// mail the user once that we are adding it (Bart gets the "connect FAILED"
// mail with the server), and check MetaKit's broker list every hour. As soon
// as the server is listed, the user gets a mail and a push to connect again.
// Stored in public.mt5_server_requests (migration 023).
function serverRequestEmail(server) {
    const lines = [
        'Hi,',
        '',
        `You tried to connect your MT5 account on the server ${server}. Our MT5 connection provider does not support this server yet, so the connection did not go through.`,
        '',
        'We are adding it now. As soon as it works, we will send you an email and a notification, so you can connect with one tap.',
        '',
        'Is the server name not exactly right? You can find it in your MT5 app under Settings, then Server. Just try again with that name.',
        '',
        'Questions? Just reply to this email.',
        '',
        'Bart',
        'EmotionLock',
    ];
    return renderPlainMail(lines);
}

function serverReadyEmail(server) {
    const lines = [
        'Hi,',
        '',
        `Good news: your broker server ${server} now works with EmotionLock.`,
        '',
        'Open EmotionLock and connect your MT5 account again with your server, login number and investor (read-only) password. It takes about a minute.',
        '',
        'Questions? Just reply to this email.',
        '',
        'Bart',
        'EmotionLock',
    ];
    return renderPlainMail(lines);
}

function renderPlainMail(lines) {
    const text = lines.join('\n');
    const html = `<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;font-size:15px;line-height:1.6;color:#1a1a1a;max-width:520px">`
        + lines.map(l => l === '' ? '<br>' : `<div>${escapeHtml(l)}</div>`).join('')
        + '</div>';
    return { text, html };
}

// Records the request and mails the user once per user and server.
// Fire-and-forget from the connect handler.
async function handleUnsupportedServer(userId, server, login) {
    const uid = String(userId).toLowerCase();
    const serverKey = String(server).trim();
    try {
        const { data: existing, error: readErr } = await supabase
            .from('mt5_server_requests')
            .select('id, user_mailed_at')
            .eq('user_id', uid)
            .ilike('server', serverKey)
            .eq('status', 'pending')
            .limit(1)
            .maybeSingle();
        if (readErr) throw new Error(readErr.message);
        let requestId = existing?.id;
        if (!requestId) {
            const { data: inserted, error: insErr } = await supabase
                .from('mt5_server_requests')
                .insert({ user_id: uid, server: serverKey, login: String(login || '') || null, status: 'pending' })
                .select('id')
                .single();
            if (insErr) throw new Error(insErr.message);
            requestId = inserted.id;
        }
        if (existing?.user_mailed_at) return;
        const email = await lookupUserEmail(userId);
        if (!email) {
            console.log(`[server-request] ${uid.slice(0,8)}: ${serverKey} recorded, no email on file`);
            return;
        }
        const { text, html } = serverRequestEmail(serverKey);
        const mail = await sendUserMail({ to: email, subject: `We're adding your broker server ${serverKey}`, text, html, templateKey: 'mt5_server_request' });
        await supabase.from('mt5_server_requests').update({ user_mailed_at: new Date().toISOString() }).eq('id', requestId);
        console.log(`[server-request] ${uid.slice(0,8)}: ${serverKey} recorded, user mail ${mail}`);
    } catch (e) {
        console.error(`[server-request] ${uid.slice(0,8)}: ${serverKey}: ${e.message}`);
    }
}

// Hourly: for every pending request whose server MetaKit now lists, mail and
// push the user and mark the request as notified. One admin summary per run.
async function checkPendingServerRequests() {
    try {
        // A request nobody can fulfil (typo in the server name, broker without
        // MT5) stops being checked after 30 days.
        await supabase.from('mt5_server_requests')
            .update({ status: 'expired' })
            .eq('status', 'pending')
            .lt('created_at', new Date(Date.now() - 30 * 24 * 3600 * 1000).toISOString());
        const { data: pending, error } = await supabase
            .from('mt5_server_requests')
            .select('id, user_id, server')
            .eq('status', 'pending')
            .limit(200);
        if (error) throw new Error(error.message);
        if (!pending || pending.length === 0) return;
        const ready = [];
        for (const req of pending) {
            if (await metakit.isServerListed(req.server)) ready.push(req);
        }
        if (ready.length === 0) return;
        const done = [];
        for (const req of ready) {
            const email = await lookupUserEmail(req.user_id);
            let mail = 'no email on file';
            if (email) {
                const { text, html } = serverReadyEmail(req.server);
                mail = await sendUserMail({ to: email, subject: `Your broker server ${req.server} now works with EmotionLock`, text, html, templateKey: 'mt5_server_ready' });
            }
            const { data: p } = await supabase.from('purchases').select('device_token').eq('user_id', req.user_id).limit(1).maybeSingle();
            const push = p?.device_token
                ? await sendPushNotification(p.device_token, 'Your broker works now', `${req.server} is supported. Tap to connect your MT5 account.`, { type: 'mt5_reconnect', deepLink: 'mt5_connect' })
                : { ok: false, error: 'no device token' };
            await supabase.from('mt5_server_requests')
                .update({ status: 'notified', notified_at: new Date().toISOString() })
                .eq('id', req.id);
            done.push(`  - ${req.server}  user ${String(req.user_id).slice(0, 8)}  mail=${mail}  push=${push.ok ? 'sent' : push.error}`);
        }
        console.log(`[server-request] ${done.length} request(s) now supported by MetaKit, users notified`);
        notifyAdmin({
            subject: `[EmotionLock] ${done.length} broker server(s) now supported, users notified`,
            lines: [
                'MetaKit now lists these servers. The users who asked for them got a mail and a push to connect:',
                '',
                ...done,
                '',
                `Time (Europe/Amsterdam): ${adminNotifyTimestamp()}`,
            ],
        }).catch(() => {});
    } catch (e) {
        console.error('[server-request] hourly check failed:', e.message);
    }
}

setTimeout(() => {
    checkPendingServerRequests().catch(() => {});
    setInterval(() => checkPendingServerRequests().catch(() => {}), 60 * 60 * 1000);
}, 7 * 60 * 1000);

// Returns the deals array, or null when the fetch failed. null must never be
// treated as "no deals": the caller then skips this cycle WITHOUT moving
// lastDealCheck forward, so the same window is fetched again next poll.
// Returning [] on failure used to let the first-poll seed complete with zero
// deals while MetaAPI was still connecting (HTTP 504 "not connected to broker
// yet"), which silently and permanently dropped every trade closed before it.
async function getDeals(accountId, region, fromTime, toTime) {
    if (isLegacyMt5AccountId(accountId)) return null;
    return metakit.getDeals(accountId, fromTime, toTime);
}

// Clock skew between MetaAPI's "UTC" deal timestamps and real UTC.
// Seen on SharkFunded-live (Nov 2026): MetaAPI stamped deals about 11 to 13
// hours in the past, so a trade made at 02:22 UTC landed before Amsterdam
// midnight and fell outside our "today" fetch window. Nothing was counted and
// the user was never locked. We measure the skew from MetaAPI's own
// server-time (same conversion as the deals) and shift the fetch window by it.
// Cached per user for 10 minutes. Small skews (under 30 min) are ignored.
const TIME_SKEW_TTL_MS = 10 * 60 * 1000;
const TIME_SKEW_MIN_MS = 30 * 60 * 1000;
// A change of an already known skew is only applied when a second
// measurement at least 3 minutes later gives the same value (raw difference
// within 90 seconds). A live clock agrees with itself, a tick frozen at
// market close does not, because it falls further behind every minute.
const TIME_SKEW_CONFIRM_GAP_MS = 3 * 60 * 1000;
const TIME_SKEW_CONFIRM_TOLERANCE_MS = 90 * 1000;

async function getServerTime(accountId, region) {
    if (isLegacyMt5AccountId(accountId)) return null;
    return metakit.quoteServerTime(accountId);
}

// One-time (per user, per process) production log of how MetaAPI stamps time
// for this account: its server-time, and the newest deals of the last 4 days
// with both their "UTC" time and the broker wall-clock time. Read-only, no
// effect on counting. Lets support verify clock skew per broker from the logs.
async function logTimeDiagnostics(userId, user) {
    // Diagnostic only, costs a quote lookup (up to 8 symbols) and a 4-day deal
    // fetch per user. On a restart that burst pushed MetaKit past its limit of
    // 120 requests per minute, so the time offset could not be measured and
    // the seed fell back to 0. Off unless TIME_DIAG=1 is set on Railway.
    if (process.env.TIME_DIAG !== '1') return;
    if (user.timeDiagLogged) return;
    user.timeDiagLogged = true;
    try {
        const nowMs = Date.now();
        const st = await getServerTime(user.metaApiAccountId, user.mt5Region);
        const from = new Date(nowMs - 4 * 24 * 3600 * 1000).toISOString();
        const to = new Date(nowMs + 24 * 3600 * 1000).toISOString();
        const deals = await getDeals(user.metaApiAccountId, user.mt5Region, from, to);
        const list = Array.isArray(deals) ? deals : [];
        const future = list.filter(d => d.time && new Date(d.time).getTime() > nowMs).length;
        const last = list.slice(-3).map(d => `${d.id}:${d.entryType}:time=${d.time}:broker=${d.brokerTime}`).join(' | ');
        console.log(`[time-diag] ${userId.slice(0,8)} server=${user.mt5Server} now=${new Date(nowMs).toISOString()} serverTime=${st ? `${st.time}/broker=${st.brokerTime}` : 'unavailable'} deals4d=${deals === null ? 'fetch-failed' : list.length} future=${future} last=[${last}]`);
    } catch (e) {
        console.log(`[time-diag] ${userId.slice(0,8)} failed: ${e.message}`);
    }
}

// MetaAPI converts broker wall-clock time to "UTC" with an offset it detects
// per broker. server-time exposes that offset (brokerTime minus time). Real MT5
// brokers run between UTC and UTC+3. On SharkFunded-live MetaAPI assumed +14h
// while the broker really runs at +2h, so every deal was stamped 12 hours
// early. When the assumed offset is implausible and exactly 12h away from a
// plausible one, we treat it as that 12h mix-up and correct for it.
// Returns the number of ms to ADD to a MetaAPI deal time to get real UTC
// (0 for every normal account), or null when it could not be measured yet.
function parseBrokerWallClock(str) {
    if (typeof str !== 'string') return NaN;
    return Date.parse(str.trim().replace(' ', 'T') + 'Z');
}

// The confirmed offset is stored per MT5 account (purchases.time_skew_ms,
// migration 024), so a restart starts from it instead of from 0. Without this
// the first measurement after a restart was used unconfirmed: on a weekend a
// frozen MetaKit tick could set a wrong offset, and when MetaKit was
// unreachable the seed fell back to 0 and counted yesterday's deals as today's
// (78C0C833 on 29 Nov: 22 -> 42 trades). Own select/update calls, so a missing
// column can never break other reads or writes.
async function loadStoredTimeSkew(userId, accountId) {
    const { data, error } = await supabase
        .from('purchases')
        .select('time_skew_ms, time_skew_account_id')
        .eq('user_id', userId)
        .maybeSingle();
    if (error || !data) return null;
    if (data.time_skew_account_id !== accountId) return null;
    const ms = Number(data.time_skew_ms);
    return data.time_skew_ms === null || !Number.isFinite(ms) ? null : ms;
}

async function saveStoredTimeSkew(userId, user, skew) {
    if (user.timeSkewStored === skew && user.timeSkewStoredFor === user.metaApiAccountId) return;
    const { error } = await supabase
        .from('purchases')
        .update({ time_skew_ms: skew, time_skew_account_id: user.metaApiAccountId })
        .eq('user_id', userId);
    if (error) {
        console.log(`[time-skew] ${userId.slice(0,8)}: save failed: ${error.message}`);
        return;
    }
    user.timeSkewStored = skew;
    user.timeSkewStoredFor = user.metaApiAccountId;
}

async function getMetaTimeSkewMs(userId, user) {
    // A skew learned from a live trade (see selectTodayDeals) wins until the
    // user switches account or the server restarts.
    if (user.timeSkewLearnedFor && user.timeSkewLearnedFor === user.metaApiAccountId) {
        return user.timeSkewMs || 0;
    }
    // After a restart: start from the stored, confirmed offset for this
    // account. A different measurement then needs the second, equal
    // measurement below (D-068) before it replaces it.
    if (user.timeSkewMs == null && user.timeSkewLoadedFor !== user.metaApiAccountId) {
        user.timeSkewLoadedFor = user.metaApiAccountId;
        const stored = await loadStoredTimeSkew(userId, user.metaApiAccountId);
        if (stored !== null && user.timeSkewMs == null) {
            user.timeSkewMs = stored;
            user.timeSkewStored = stored;
            user.timeSkewStoredFor = user.metaApiAccountId;
            console.log(`[time-skew] ${userId.slice(0,8)}: restored stored offset ${(stored / 3600000).toFixed(2)}h`);
        }
    }
    if (user.timeSkewCheckedAt && (Date.now() - user.timeSkewCheckedAt) < TIME_SKEW_TTL_MS) {
        return user.timeSkewMs || 0;
    }
    const st = await getServerTime(user.metaApiAccountId, user.mt5Region);
    if (!st) return user.timeSkewMs ?? null; // keep last known value, retry next poll
    const HOUR = 3600000;
    const QUARTER = 15 * 60 * 1000;
    const round15 = (ms) => Math.round(ms / QUARTER) * QUARTER;
    const metaNow = new Date(st.time).getTime();
    if (!Number.isFinite(metaNow)) return user.timeSkewMs ?? null;
    user.timeSkewCheckedAt = Date.now();

    // Part 1: MetaAPI's own clock versus ours (normally 0).
    const clockRaw = Date.now() - metaNow;
    let skew = Math.abs(clockRaw) < TIME_SKEW_MIN_MS ? 0 : round15(clockRaw);

    // Part 2: implausible broker offset that is a 12h mix-up.
    const brokerNow = parseBrokerWallClock(st.brokerTime);
    let assumed = null;
    if (Number.isFinite(brokerNow)) {
        assumed = round15(brokerNow - metaNow);
        if (assumed > 4 * HOUR || assumed < -1 * HOUR) {
            const candidate = [assumed - 12 * HOUR, assumed + 12 * HOUR].find(c => c >= 0 && c <= 3 * HOUR);
            if (candidate !== undefined) skew += assumed - candidate;
        }
    }

    if (skew !== (user.timeSkewMs || 0) && user.timeSkewMs != null) {
        const p = user.timeSkewPending;
        const confirmed = p && p.skew === skew
            && Date.now() - p.at >= TIME_SKEW_CONFIRM_GAP_MS
            && Math.abs(p.raw - clockRaw) <= TIME_SKEW_CONFIRM_TOLERANCE_MS;
        if (!confirmed) {
            user.timeSkewPending = { skew, raw: clockRaw, at: Date.now() };
            // Measure again in TIME_SKEW_CONFIRM_GAP_MS instead of the full TTL.
            user.timeSkewCheckedAt = Date.now() - TIME_SKEW_TTL_MS + TIME_SKEW_CONFIRM_GAP_MS;
            console.log(`[time-skew] ${userId.slice(0,8)}: new offset ${(skew / HOUR).toFixed(2)}h measured, waiting for confirmation (keeping ${((user.timeSkewMs || 0) / HOUR).toFixed(2)}h)`);
            return user.timeSkewMs || 0;
        }
    }
    user.timeSkewPending = null;

    if (skew !== (user.timeSkewMs || 0)) {
        const h = (ms) => (ms / HOUR).toFixed(2);
        console.log(`[time-skew] ${userId.slice(0,8)}: server=${user.mt5Server} MetaKit time=${st.time} brokerTime=${st.brokerTime} assumedOffset=${assumed === null ? 'n/a' : h(assumed) + 'h'} now=${new Date().toISOString()} skew=${h(skew)}h (was ${h(user.timeSkewMs || 0)}h)`);
        if (skew !== 0) {
            // The skew lives in memory only, so it is measured again after
            // every restart. Mail once per user and offset, not per restart.
            notifyAdminOnce({
                subject: `[EmotionLock] MetaKit time offset corrected (${h(skew)}h) for user ${userId.slice(0,8)}`,
                lines: [
                    `User: ${userId}`,
                    `Server: ${user.mt5Server}`,
                    `MetaKit server-time: ${st.time} (broker ${st.brokerTime})`,
                    `MetaKit assumed broker offset: ${assumed === null ? 'n/a' : h(assumed) + 'h'}`,
                    `Real now: ${new Date().toISOString()}`,
                    `The trade poller shifts its day window by ${h(skew)}h for this account.`,
                    `Time (Europe/Amsterdam): ${adminNotifyTimestamp()}`,
                ],
            }).catch(() => {});
        }
    }
    const prevSkew = user.timeSkewMs;
    user.timeSkewMs = skew;
    // Store only a confirmed value: the same as the previous measurement, or a
    // change that passed the second measurement above. A first measurement
    // alone (fresh connect without a stored value) is used but not stored, so
    // a single frozen tick never ends up in Supabase.
    if (prevSkew != null) saveStoredTimeSkew(userId, user, skew).catch(() => {});
    return skew;
}

// Picks today's deals out of a wide fetch (the day window plus 14h on both
// sides). Normal case: a deal is today's when its (skew-corrected) time falls
// inside the day window. Safety net for brokers whose timestamps are off in a
// way we do not know yet: while we are polling continuously, a close deal with
// a ticket number higher than anything seen before can only have happened
// since the previous poll. If its timestamp still falls outside the window,
// the timestamp is wrong, not the trade: count it, learn the offset from it
// and mail the admin. Never fires on the first poll, after a gap or after an
// account switch, so late-synced old history cannot be mistaken for a trade.
const DEAL_WINDOW_MARGIN_MS = 14 * 3600000;
const DEAL_CONTINUOUS_MS = 2 * 60 * 1000;

function selectTodayDeals(userId, user, wideDeals, fromMs, toMs) {
    const nowMs = Date.now();
    const base = (user.dealBaseline && user.dealBaseline.accountId === user.metaApiAccountId) ? user.dealBaseline : null;
    const continuous = !!base && (nowMs - base.at) < DEAL_CONTINUOUS_MS;
    const prevMax = base ? base.maxId : -1;
    let maxId = prevMax;
    const today = [];
    for (const d of wideDeals) {
        if (!d) continue;
        const t = new Date(d.time).getTime();
        const idNum = Number(d.id);
        if (Number.isFinite(idNum) && idNum > maxId) maxId = idNum;
        if (Number.isFinite(t) && t >= fromMs && t <= toMs) {
            today.push(d);
            continue;
        }
        const isClose = d.entryType === 'DEAL_ENTRY_OUT' || d.entryType === 'DEAL_ENTRY_INOUT';
        if (continuous && isClose && d.type !== 'DEAL_TYPE_BALANCE'
            && Number.isFinite(idNum) && idNum > prevMax && Number.isFinite(t)
            // Only when the corrected timestamp is really off. A trade closed
            // seconds before midnight and first seen just after it belongs to
            // yesterday and must not be counted today.
            && Math.abs(nowMs - (t + (user.timeSkewMs || 0))) >= TIME_SKEW_MIN_MS
            && !user.processedDealIds.has(d.id)) {
            today.push(d);
            const QUARTER = 15 * 60 * 1000;
            const learned = Math.round((nowMs - t) / QUARTER) * QUARTER;
            const before = user.timeSkewMs || 0;
            user.timeSkewMs = learned;
            user.timeSkewLearnedFor = user.metaApiAccountId;
            saveStoredTimeSkew(userId, user, learned).catch(() => {});
            console.log(`[time-anomaly] ${userId.slice(0,8)}: new close deal ${d.id} stamped ${d.time} (broker ${d.brokerTime}) while now=${new Date(nowMs).toISOString()}. Counted as today, skew ${(before / 3600000).toFixed(2)}h -> ${(learned / 3600000).toFixed(2)}h`);
            notifyAdmin({
                subject: `[EmotionLock] Trade with wrong timestamp counted for user ${userId.slice(0,8)}`,
                lines: [
                    `User: ${userId}`,
                    `Server: ${user.mt5Server}`,
                    `Deal ${d.id} (${d.symbol || '?'}) stamped ${d.time}, broker time ${d.brokerTime}`,
                    `Seen at: ${new Date(nowMs).toISOString()}`,
                    `It is a new ticket seen during continuous polling, so it was counted as today's trade.`,
                    `Learned time offset: ${(learned / 3600000).toFixed(2)}h (was ${(before / 3600000).toFixed(2)}h).`,
                    `Time (Europe/Amsterdam): ${adminNotifyTimestamp()}`,
                ],
            }).catch(() => {});
        }
    }
    user.dealBaseline = { accountId: user.metaApiAccountId, maxId, at: nowMs };
    return today;
}

// Fetch the account's currently OPEN positions. Used to decide whether a
// position is fully closed: if a positionId that had a close deal no longer
// appears here, the whole position is closed (so the trade can be counted).
// Returns an array of position objects on success, or null when the call
// fails. null means "unknown" so callers can degrade safely instead of
// mistaking a failed lookup for "no open positions".
async function getOpenPositions(accountId, region) {
    if (isLegacyMt5AccountId(accountId)) return null;
    return metakit.getOpenPositions(accountId);
}

// Aggregate a subsequent partial close into the already-recorded trade.
// A single position closed in multiple chunks produces multiple close deals
// sharing one positionId. The first close creates the todayDeals entry and
// counts as 1 trade; later partials are summed into that same entry here so
// the displayed P&L reflects the whole position instead of only the first
// chunk. The trade count is never touched (1 position = 1 trade).
// Profit handling: sum only non-null values. If both existing and incoming
// profit are null, leave it null (no financial data, e.g. some crypto deals).
function aggregatePartialClose(user, positionId, dealProfit) {
    if (!user.todayDeals) return;
    const entry = user.todayDeals.find(d => d.positionId === positionId);
    if (!entry) return;
    if (dealProfit === null || dealProfit === undefined) return;
    entry.profit = (entry.profit ?? 0) + dealProfit;
}

// A trade is only counted once the WHOLE position is closed. While a position
// is partially closed (still open with a remaining volume), its close deals
// accumulate here in user.openPositions keyed by positionId. The trade is
// neither counted nor shown in todayDeals until finalizeClosedPosition runs.
// Profit is summed across partials (null = no financial data, left null).
// symbol/direction/price are captured from the first close deal seen.
function recordPartialClose(user, positionId, deal) {
    if (!user.openPositions) user.openPositions = {};
    let p = user.openPositions[positionId];
    if (!p) {
        p = user.openPositions[positionId] = {
            symbol: deal.symbol || '',
            direction: deal.type === 'DEAL_TYPE_SELL' ? 'Long' : 'Short',
            price: deal.price ?? null,
            profit: null,
        };
    }
    const dealProfit = deal.profit ?? null;
    if (dealProfit !== null && dealProfit !== undefined) {
        p.profit = (p.profit ?? 0) + dealProfit;
    }
    return p;
}

// Finalize a fully-closed position: this is the single place where a trade is
// actually counted. Moves the pending position into todayDeals, marks it in
// processedPositionIds so overlap re-sends never recount it, and increments
// tradesCount unless countWinningTrades is on and the TOTAL position P&L is
// not a win. Does NOT persist (callers save once per poll). Returns true if
// it incremented tradesCount.
function finalizeClosedPosition(user, positionId) {
    const p = user.openPositions ? user.openPositions[positionId] : null;
    if (!p) return false;
    delete user.openPositions[positionId];
    if (!user.processedPositionIds) user.processedPositionIds = new Set();
    user.processedPositionIds.add(positionId);
    if (!user.todayDeals) user.todayDeals = [];

    const totalProfit = p.profit;
    user.todayDeals.push({
        positionId,
        symbol: p.symbol,
        direction: p.direction,
        price: p.price,
        profit: totalProfit,
    });

    // countWinningTrades: losing/breakeven trades are shown but not counted.
    // profit null = no financial data (e.g. some crypto), counted as a trade.
    const isWin = totalProfit !== null && totalProfit > 0;
    if (user.countWinningTrades && totalProfit !== null && !isWin) return false;

    user.tradesCount++;
    return true;
}

// =====================
// License codes
// =====================
const DEFAULT_TOKENS = 2;

// Validate license code against Supabase purchases table
async function isValidLicenseCode(code) {
    const { data } = await supabase
        .from('purchases')
        .select('license_code')
        .eq('license_code', code)
        .maybeSingle();
    return !!data;
}

// =====================
// User state
// =====================
const userStates = {};

// Idempotency set for IAP transactions (survives within process lifetime)
const processedIAPTransactions = new Set();

// Per-user mutex for /connect-mt5. Prevents concurrent calls from creating
// duplicate MetaAPI accounts (each account costs money per hour).
// Map<userId, startedAtMs>. Held until the handler has really finished, not
// until the client hangs up: the iOS app gives up after 90s while a MetaAPI
// create can take longer, and releasing on 'close' let the user's retry run a
// second create next to the first (5A3343C3 on 4 Nov 2026). The age cap only
// exists so a hung MetaAPI call can never block a user for good.
const connectMt5InFlight = new Map();
const CONNECT_MT5_LOCK_MAX_MS = 5 * 60 * 1000;

// Returns the calendar date string ("YYYY-MM-DD") in Europe/Amsterdam.
// Used by the trade-polling loop so the daily reset boundary matches the
// rule "midnight Europe/Amsterdam" regardless of the server's UTC clock.
function getAmsterdamDateStr(date = new Date()) {
    const parts = new Intl.DateTimeFormat('en-CA', {
        timeZone: 'Europe/Amsterdam',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
    }).formatToParts(date);
    const y = parts.find(p => p.type === 'year')?.value ?? '1970';
    const m = parts.find(p => p.type === 'month')?.value ?? '01';
    const d = parts.find(p => p.type === 'day')?.value ?? '01';
    return `${y}-${m}-${d}`;
}

function initUser(userId) {
    // The iOS app sends its UUID in upper case, Supabase stores lower case.
    // If a state already exists under the other spelling (startup restore),
    // move it to the spelling this caller uses instead of creating a second
    // state, which would mean double polling and double pushes.
    if (!userStates[userId] && typeof userId === 'string') {
        const alt = [userId.toUpperCase(), userId.toLowerCase()].find(k => k !== userId && userStates[k]);
        if (alt) {
            userStates[userId] = userStates[alt];
            userStates[userId].userId = userId;
            delete userStates[alt];
        }
    }
    if (!userStates[userId]) {
        userStates[userId] = {
            userId, // lets per-user helpers (recordDailySummary) know whose state this is
            tradesCount: 0,
            isLocked: false,
            emergencyUnlocked: false,
            emergencyTokens: DEFAULT_TOKENS,
            // Use Amsterdam date so the lastReset value matches the daily-reset
            // boundary used everywhere else (polling loop, /status). A UTC
            // value here would cause an immediate "reset" on the first poll
            // after 22:00 UTC even though the Amsterdam day hasn't changed.
            lastReset: getAmsterdamDateStr(),
            firstSetupComplete: false,
            lastTokenReset: new Date().toISOString(),
            maxTrades: 1,
            // F4: Only count winning trades when true (profit > 0). Default false = count all closes.
            countWinningTrades: false,
            deviceToken: null,
            metaApiAccountId: null,
            mt5Connected: false,
            mt5Server: null,
            mt5Login: null,
            mt5Region: 'vint-hill',
            processedDealIds: new Set(),
            // Partial-fill collapse: a single trade may produce multiple MetaAPI
            // deals if the broker splits the close into chunks. We want one
            // tradesCount++ per unique position the user opened+closed today,
            // not per partial fill. processedPositionIds tracks which positions
            // already counted this day; cleared on daily reset alongside
            // processedDealIds. We still record every individual deal id so
            // the overlap window doesn't reprocess them.
            processedPositionIds: new Set(),
            // Positions that have started closing but aren't fully closed yet.
            // Keyed by positionId; profit accumulates across partial closes.
            // A trade is only counted (moved to todayDeals + tradesCount++)
            // once the whole position is closed. Cleared on daily reset.
            openPositions: {},
            todayDeals: [],
            lastDealCheck: null,
            // MT5 sync status surfaced to the iOS app via /status so the UI can
            // show "connecting" vs "disconnected, retry" vs "synchronizing"
            // instead of an opaque 0/N counter when something upstream is wrong.
            // Updated by checkUserTrades each poll based on MetaAPI accountInfo.
            mt5SyncStatus: 'not_connected',
            mt5SyncStatusAt: null,
            // Throttle for the auto-redeploy path. Without this a stuck account
            // would get hammered with redeploy calls every 15s, racking up
            // unnecessary MetaAPI traffic and never giving the broker time to
            // resync. 3 minutes is enough for a normal undeploy+deploy cycle
            // (~30-60s) plus broker sync (~30-60s) plus a safety margin.
            lastRedeployAttempt: null,
            // Loss-limit mode (see lossLimit.js). limitMode 'trades' keeps the
            // historical behaviour. maxTrades is never cleared when a user picks
            // loss mode, so rolling the feature back restores their old limit.
            userId,
            limitMode: lossLimit.DEFAULT_LIMIT_MODE,
            maxDailyLoss: null,
            pendingLimitMode: null,
            pendingLimitValue: null,
            // Realized net P&L of today (profit + commission + swap + fee) in
            // account currency. Computed for every user (shadow mode), only
            // used for locking when loss mode is effective.
            dailyNetPnl: 0,
            pnlDealIds: new Set(),
            // "Only count losing trades": sum of today's losing positions
            // (<= 0) and the per-position totals it is built from.
            lossLosingOnly: false,
            pendingLossLosingOnly: null,
            dailyLosingPnl: 0,
            pnlPositionCents: {},
            // Set by an emergency unlock in loss mode: one extra trade, the
            // lock can only come back once the next position has closed.
            lossUnlockPending: false,
            accountCurrency: null,
            lastCurrencyFetchAttempt: null,
        };
    }
}

// The X-Local-Date header is supplied by the app. Trusting it let a client end
// the trading day whenever it wanted (any date other than lastReset reset the
// counters and lifted the lock). The app formats it in Europe/Amsterdam time,
// so a genuine value always equals the server's own Amsterdam date. Anything
// else is ignored and the server date is used. Per-user local reset (D-061)
// will replace this with a server-side time zone, not a client date.
function sanitizeLocalDate(headerValue) {
    if (typeof headerValue !== 'string' || headerValue === '') return null;
    const serverToday = getAmsterdamDateStr();
    if (headerValue !== serverToday) {
        debugLog(`[local-date] ignored client date ${String(headerValue).slice(0, 20)} (server ${serverToday})`);
        return null;
    }
    return headerValue;
}

// Returns the user's state, restored from Supabase when this process has not
// seen the user yet (first contact after a restart). Every route that reads or
// changes tokens, limits or the lock must go through this: a bare initUser()
// gives factory defaults (limit 1, 2 tokens, firstSetupComplete false), and a
// write based on those overwrote the real values in Supabase.
async function ensureUserLoaded(userId, localDate = null) {
    const isNewUser = !userStates[userId]
        && !(typeof userId === 'string' && (userStates[userId.toUpperCase()] || userStates[userId.toLowerCase()]));
    initUser(userId);
    const user = userStates[userId];
    if (isNewUser) {
        user._restoring = restoreUserFromSupabase(userId, user, localDate);
        try { await user._restoring; } finally { user._restoring = null; }
    } else if (user._restoring) {
        await user._restoring.catch(() => {});
    }
    return user;
}

function checkDailyReset(user, localDateStr) {
    // Canonical reset boundary is Europe/Amsterdam (CLAUDE.md). The iOS app
    // sends x-local-date already formatted in Amsterdam time, so it should
    // match. The fallback (no header) used to be UTC, which caused the
    // polling loop to wipe state hours before the user's actual local
    // midnight. Now both paths use Amsterdam.
    const today = localDateStr || getAmsterdamDateStr();
    if (user.lastReset !== today) {
        // Store the day that just ended before its counters are wiped.
        recordDailySummary(user);
        user.tokensUsedToday = 0;
        user.wasLockedToday = false;
        user.tradesCount = 0;
        user.isLocked = false;
        user.emergencyUnlocked = false;
        user.unlockCredits = 0;
        user.lockPushAt = null;
        user.lastReset = today;
        user.processedDealIds = new Set();
        user.processedPositionIds = new Set();
        user.openPositions = {};
        user.todayDeals = [];
        resetDailyPnl(user);
        // A limit-mode switch always waits for the daily reset, so it can
        // never be used to escape a lock that is active today.
        if (user.pendingLimitMode && lossLimit.applyPendingLimitMode(user)) {
            console.log(`[limit] ${String(user.userId).slice(0, 8)}: switched to ${user.limitMode} mode at daily reset`);
            if (user.userId) saveLimitSettings(user.userId, user).catch(() => {});
        }
        // Turning "only count losing trades" off waits for the reset too.
        if (typeof user.pendingLossLosingOnly === 'boolean' && lossLimit.applyPendingLosingOnly(user)) {
            console.log(`[limit] ${String(user.userId).slice(0, 8)}: lossLosingOnly ${user.lossLosingOnly} at daily reset`);
            if (user.userId) saveLimitSettings(user.userId, user).catch(() => {});
        }
    }
}

// Writes the outcome of the day in user.lastReset to daily_summaries, the
// source of GET /history (Stats screen). Called right before the daily reset
// wipes the counters. Fire-and-forget: a missing table or a network error must
// never block or delay the reset itself. Users without an MT5 connection and
// without trades have nothing worth recording.
function recordDailySummary(user) {
    if (!user || !user.userId || !UUID_V4_RE.test(String(user.userId)) || !user.lastReset) return;
    if (!user.mt5Connected && !user.tradesCount) return;
    const row = {
        user_id: String(user.userId).toLowerCase(),
        day: user.lastReset,
        limit_mode: isLossMode(user) ? 'loss' : 'trades',
        trades_count: user.tradesCount || 0,
        max_trades: user.maxTrades,
        net_pnl: lossLimit.toCents(user.dailyNetPnl ?? 0) / 100,
        max_daily_loss: user.maxDailyLoss ?? null,
        was_locked: !!(user.isLocked || user.wasLockedToday),
        tokens_used: user.tokensUsedToday || 0,
    };
    supabase.from('daily_summaries')
        .upsert(row, { onConflict: 'user_id,day' })
        .then(({ error }) => {
            if (error) console.error(`[history] summary write failed for ${row.user_id.slice(0, 8)}:`, error.message);
        })
        .catch(() => {});
}

// UTC offset of Europe/Amsterdam (in minutes) at a given instant.
function amsterdamOffsetMinutesAt(ms) {
    const parts = new Intl.DateTimeFormat('en-GB', {
        timeZone: 'Europe/Amsterdam', hourCycle: 'h23',
        year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
    }).formatToParts(new Date(ms));
    const v = (t) => Number(parts.find(p => p.type === t)?.value ?? 0);
    const asUtc = Date.UTC(v('year'), v('month') - 1, v('day'), v('hour'), v('minute'));
    return Math.round((asUtc - ms) / 60000);
}

// Returns the UTC Date for midnight Amsterdam time on the given date string
// ("YYYY-MM-DD"). Reads the offset AT midnight itself (two passes, since the
// first guess may sit on the other side of a switch), so it stays exact on the
// clock-change days (last Sunday of March/October). The previous version
// sampled noon, which is one hour off at midnight on those two days.
function getAmsterdamMidnight(dateStr) {
    const wallMidnightUtc = Date.parse(dateStr + 'T00:00:00Z');
    let guess = wallMidnightUtc - amsterdamOffsetMinutesAt(wallMidnightUtc) * 60000;
    guess = wallMidnightUtc - amsterdamOffsetMinutesAt(guess) * 60000;
    return new Date(guess);
}

// ISO timestamp of the next daily reset: midnight Europe/Amsterdam, the same
// boundary checkDailyReset and BlockingManager use. Sent to the app so its
// unlock countdown follows the server clock and is correct in any time zone.
function getNextAmsterdamResetIso(now = new Date()) {
    const next = new Date(getAmsterdamDateStr(now) + 'T12:00:00Z');
    next.setUTCDate(next.getUTCDate() + 1);
    return getAmsterdamMidnight(next.toISOString().slice(0, 10)).toISOString();
}

// Get day-of-week (0=Sun) and hour in Europe/Amsterdam, correct across CET/CEST transitions.
// Previous implementation hardcoded UTC+1, which drifted one hour during summer time (CEST).
function getAmsterdamDayHour(date) {
    const parts = new Intl.DateTimeFormat('en-GB', {
        timeZone: 'Europe/Amsterdam',
        weekday: 'short',
        hour: '2-digit',
        hour12: false,
    }).formatToParts(date);
    const weekdayShort = parts.find(p => p.type === 'weekday')?.value ?? 'Mon';
    const hourStr = parts.find(p => p.type === 'hour')?.value ?? '0';
    const dayMap = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
    // Intl may return "24" for midnight in some locales; normalize.
    const hour = parseInt(hourStr, 10) % 24;
    return { day: dayMap[weekdayShort] ?? 0, hour };
}

function shouldResetWeeklyTokens(lastTokenReset) {
    // If we have no record of the last reset (e.g. after a server restart),
    // do NOT reset. initUser already starts with DEFAULT_TOKENS and the real
    // value is loaded from Supabase in the isNewUser block that follows.
    // Returning true here would overwrite Supabase with 2 before the restore runs.
    if (!lastTokenReset) return false;
    const now = new Date();
    const last = new Date(lastTokenReset);
    const nowAms = getAmsterdamDayHour(now);
    const lastAms = getAmsterdamDayHour(last);
    const isResetTime = nowAms.day === 0 && nowAms.hour >= 22;
    const wasBeforeReset = lastAms.day !== 0 || lastAms.hour < 22;
    const daysDiff = Math.floor((now - last) / (1000 * 60 * 60 * 24));
    return (isResetTime && daysDiff >= 1 && wasBeforeReset) || daysDiff >= 7;
}

function checkWeeklyTokenReset(user, userId) {
    if (shouldResetWeeklyTokens(user.lastTokenReset)) {
        const nowIso = new Date().toISOString();
        user.emergencyTokens = DEFAULT_TOKENS;
        user.lastTokenReset = nowIso;
        // Persist reset — prefer userId (Apple IAP), fall back to licenseCode (legacy).
        // Also stamp last_token_reset so the global sweep knows this user is up-to-date.
        if (userId) {
            saveTokensByUserId(userId, DEFAULT_TOKENS).catch(() => {});
            supabase.from('purchases')
                .update({ last_token_reset: nowIso })
                .eq('user_id', userId)
                .then(() => {}).catch(() => {});
        } else if (user.licenseCode) {
            saveTokens(user.licenseCode, DEFAULT_TOKENS).catch(() => {});
            supabase.from('purchases')
                .update({ last_token_reset: nowIso })
                .eq('license_code', user.licenseCode)
                .then(() => {}).catch(() => {});
        }
    }
}

// =====================
// MetaApi trade polling
// =====================
// Count from the moment of connecting (Bart, 23 Nov 2026): when a user links
// an MT5 account (first connect or a different account), trades closed
// earlier that day on that account are not counted and do not move the daily
// P&L. A reconnect of the same account keeps counting as before. The moment
// is stored in purchases.mt5_count_from_at so a restart keeps it.
// skewMs: the ms to add to a provider deal time to get real UTC.
function excludePreConnectDeals(user, deals, skewMs) {
    const from = user.countFromMs;
    if (!from || user.countFromDate !== getAmsterdamDateStr() || !Array.isArray(deals)) {
        return { countable: deals, excludedIds: [] };
    }
    const countable = [];
    const excludedIds = [];
    for (const d of deals) {
        const t = Date.parse(d && d.time);
        if (Number.isFinite(t) && t + (skewMs || 0) < from) excludedIds.push(d.id);
        else countable.push(d);
    }
    return { countable, excludedIds };
}

function markExcludedDeals(user, excludedIds) {
    if (!excludedIds.length) return;
    if (!(user.pnlDealIds instanceof Set)) user.pnlDealIds = new Set();
    for (const id of excludedIds) {
        user.processedDealIds.add(id);
        user.pnlDealIds.add(id);
    }
}

async function checkUserTrades(userId) {
    const user = userStates[userId];
    if (!user) return;
    if (user._restoring) return; // state is still loading from Supabase
    if (!user.mt5Connected) return;
    if (!user.metaApiAccountId) return;

    // Use Europe/Amsterdam local date for the daily reset boundary, not UTC.
    // Without this, the 15s polling loop wipes processedDealIds + tradesCount
    // hours BEFORE the user's actual local midnight (between 00:00 UTC and
    // ~02:00 CET). The iOS app's /status poll uses x-local-date for the same
    // reason, and these two sources must agree or trades get double-counted.
    checkDailyReset(user, getAmsterdamDateStr());

    const polledAccountId = user.metaApiAccountId;
    try {
        const { account: accountInfo, status: infoStatus } = await fetchMetaApiAccountInfo(polledAccountId);
        // The lookup takes a moment. If the user reset onboarding, disconnected
        // or switched accounts meanwhile, this result is about an account we no
        // longer own: acting on it (auto-deploy) is how a reset left a deployed
        // orphan behind on 3 Nov 2026 (BF51A60B, e14c0ac9).
        if (userStates[userId] !== user || user.metaApiAccountId !== polledAccountId || !user.mt5Connected) {
            return;
        }
        if (!accountInfo) {
            if (infoStatus === 404) {
                // The account no longer exists at MetaKit (deleted manually or
                // by a cleanup), or it is a legacy MetaAPI id (D-058). Stop
                // polling and show the user as not connected, so the app
                // offers "Connect MT5" again. In memory only: the Supabase row
                // is left untouched and the connect flow handles the stale id.
                console.log(`[trades] ${userId.slice(0,8)}: MT5 account ${user.metaApiAccountId} no longer exists (404). Marking MT5 as disconnected, polling stopped.`);
                user.mt5Connected = false;
                user.mt5SyncStatus = 'not_connected';
            } else {
                console.log(`[trades] ${userId.slice(0,8)}: MetaKit account lookup failed (HTTP ${infoStatus}), will retry (id: ${user.metaApiAccountId})`);
                user.mt5SyncStatus = 'unknown';
            }
            user.mt5SyncStatusAt = new Date().toISOString();
            return;
        }

        if (accountInfo.region) user.mt5Region = accountInfo.region;

        // Derive a UX-friendly sync status from the raw MetaAPI fields so
        // the iOS app can surface "MT5 is reconnecting" or "tap to reconnect"
        // instead of silently showing 0/N when the upstream broker link is
        // down. Stored on user state, returned via /status.
        let syncStatus = 'unknown';
        if (accountInfo.state === 'DEPLOYED') {
            if (accountInfo.connectionStatus === 'CONNECTED') syncStatus = 'connected';
            else if (accountInfo.connectionStatus === 'SYNCHRONIZING') syncStatus = 'synchronizing';
            else if (accountInfo.connectionStatus === 'DISCONNECTED') syncStatus = 'disconnected';
            else syncStatus = 'unknown';
        } else if (accountInfo.state === 'DEPLOYING') {
            syncStatus = 'deploying';
        } else if (accountInfo.state === 'UNDEPLOYED' || accountInfo.state === 'UNDEPLOYING') {
            syncStatus = 'undeployed';
        }
        user.mt5SyncStatus = syncStatus;
        user.mt5SyncStatusAt = new Date().toISOString();

        const isReady = accountInfo.state === 'DEPLOYED' &&
            (accountInfo.connectionStatus === 'CONNECTED' || accountInfo.connectionStatus === 'SYNCHRONIZING');
        if (isReady) {
            user.disconnectedSince = null;
            user.redeployCycles = 0;
        }
        if (isReady && !user.accountCurrency) maybeFetchAccountCurrency(userId, user).catch(() => {});
        trackMt5Down(userId, user, isReady, accountInfo);

        debugLog(`[trades] ${userId.slice(0,8)}: state=${accountInfo.state} status=${accountInfo.connectionStatus} region=${user.mt5Region} ready=${isReady}`);

        if (!isReady) {
            // Auto-recovery: silent failure prevention.
            // Two stuck states can leave a paying user with no trade tracking
            // and no signal that something is wrong:
            //   1. DEPLOYED + DISCONNECTED — account is up but broker link
            //      dropped. Just calling /deploy is a no-op when state is
            //      already DEPLOYED, so we need redeployMetaApiAccount
            //      (undeploy -> wait -> deploy) to force a fresh sync.
            //   2. UNDEPLOYED while user still has access — either cleanup
            //      raced with a re-subscribe, or someone manually undeployed,
            //      or MetaAPI's own housekeeping kicked in. Plain /deploy
            //      is enough.
            // Throttle so we don't hammer MetaAPI: max one attempt per
            // REDEPLOY_THROTTLE_MS per user. The check is fire-and-forget;
            // the next poll cycle sees the new state and either continues
            // normally (account back to CONNECTED) or retries after throttle.
            //
            // DISCONNECTED is also the normal state for a freshly (re)deployed
            // account while MetaAPI is still connecting to the broker, which
            // can take several minutes on a server it has not seen before. We
            // used to redeploy every 3 minutes from the very first DISCONNECTED
            // poll, which restarted that connection attempt each time, so a new
            // account could never finish connecting. Now we only intervene
            // after the account has been DISCONNECTED continuously for
            // DISCONNECTED_GRACE_MS, and at most once per REDEPLOY_THROTTLE_MS.
            const REDEPLOY_THROTTLE_MS = 10 * 60 * 1000;
            const DISCONNECTED_GRACE_MS = 10 * 60 * 1000;
            const nowMs = Date.now();
            const canRetry = !user.lastRedeployAttempt ||
                (nowMs - user.lastRedeployAttempt) > REDEPLOY_THROTTLE_MS;

            const isDisconnected = accountInfo.state === 'DEPLOYED' && accountInfo.connectionStatus === 'DISCONNECTED';
            if (isDisconnected) {
                if (!user.disconnectedSince) user.disconnectedSince = nowMs;
            } else {
                user.disconnectedSince = null;
            }
            // Back off when redeploys do not help: 10, 20, 40, then 60 min.
            // After the MetaAPI outage of 19-20 Nov 2026 every account needed
            // more than 10 min to reach the broker, and a redeploy every
            // 10 min restarted that attempt each time, so none ever connected.
            const graceMs = Math.min(DISCONNECTED_GRACE_MS * 2 ** (user.redeployCycles || 0), 60 * 60 * 1000);
            const disconnectedLongEnough = isDisconnected &&
                (nowMs - user.disconnectedSince) > graceMs;

            if (canRetry && disconnectedLongEnough) {
                user.lastRedeployAttempt = nowMs;
                user.disconnectedSince = null; // fresh grace window after the redeploy
                user.redeployCycles = (user.redeployCycles || 0) + 1;
                console.log(`[trades] ${userId.slice(0,8)}: account DEPLOYED+DISCONNECTED for over ${Math.round(graceMs / 60000)} min, triggering redeploy cycle ${user.redeployCycles}`);
                redeployMetaApiAccount(user.metaApiAccountId).then(ok => {
                    console.log(`[trades] ${userId.slice(0,8)}: redeploy ${ok ? 'completed' : 'failed'}`);
                });
            } else if ((accountInfo.state === 'UNDEPLOYED' || accountInfo.state === 'UNDEPLOYING')
                && (!user.lastRedeployAttempt || (nowMs - user.lastRedeployAttempt) > (user.autoDeployBackoffMs || REDEPLOY_THROTTLE_MS))) {
                user.lastRedeployAttempt = nowMs;
                console.log(`[trades] ${userId.slice(0,8)}: account ${accountInfo.state} but user is active, triggering deploy`);
                deployMetaApiAccount(user.metaApiAccountId).then(() => {
                    user.autoDeployBackoffMs = null;
                }).catch(e => {
                    // An account whose broker login no longer works (wrong or
                    // changed password, expired prop-firm account) fails every
                    // time. Retrying it every 10 minutes forever burned the
                    // deploy quota and drew MetaAPI 429s onto healthy users.
                    // Back off: 20m, 40m, ... up to 6h. A reconnect in the app
                    // goes through /connect-mt5 and is not affected.
                    const rejected = /ValidationError/.test(e.message);
                    if (rejected) {
                        user.autoDeployBackoffMs = Math.min((user.autoDeployBackoffMs || REDEPLOY_THROTTLE_MS) * 2, 6 * 3600 * 1000);
                        user.mt5SyncStatus = 'disconnected';
                    }
                    console.error(`[trades] ${userId.slice(0,8)}: auto-deploy failed${rejected ? ` (next try in ${Math.round(user.autoDeployBackoffMs / 60000)} min)` : ''}: ${e.message.slice(0, 300)}`);
                });
            }
            return;
        }

        // Incremental fetch: only pull deals since last successful check (with 60s overlap for safety).
        // Falls back to today-midnight on first run or after a daily reset.
        // Use Amsterdam midnight (not UTC) so the fetch window matches the daily reset boundary.
        const todayMidnight = getAmsterdamMidnight(user.lastReset);
        const now = new Date();

        let fromDate;
        if (!user.lastDealCheck) {
            // First poll after connecting or server restart.
            // Fetch all of today's deals to:
            // 1. Seed processedDealIds so the overlap window doesn't double-count.
            // 2. Rebuild todayDeals for the status display.
            // 3. Reconcile tradesCount: previously this branch ignored seen
            //    closes on the assumption that tradesCount was already
            //    restored from Supabase. That assumption breaks for a brand
            //    new MT5 connect, where Supabase still says 0 but the user
            //    has already placed and closed a trade while the MetaAPI
            //    account was deploying (1-3 min window). Those trades got
            //    added to processedDealIds and silently swallowed.
            //    Fix: count valid closes in the seed and bump tradesCount
            //    to max(tradesCount, seedCloseCount). Never decrement.
            logTimeDiagnostics(userId, user).catch(() => {});
            const seedSkewRaw = await getMetaTimeSkewMs(userId, user);
            if (seedSkewRaw === null) {
                // Without the offset the seed could classify yesterday's deals
                // as today's. Retry a few polls before falling back to 0.
                user.skewSeedRetries = (user.skewSeedRetries || 0) + 1;
                if (user.skewSeedRetries <= 5) {
                    console.log(`[trades] ${userId.slice(0,8)}: time offset not available yet, seed postponed (attempt ${user.skewSeedRetries}/5)`);
                    return;
                }
            }
            user.skewSeedRetries = 0;
            const seedSkew = seedSkewRaw ?? 0;
            const seedDealsAll = await getDeals(user.metaApiAccountId, user.mt5Region, new Date(todayMidnight.getTime() - seedSkew).toISOString(), (seedSkew ? new Date(now.getTime() - seedSkew + 5 * 60 * 1000) : now).toISOString());
            if (seedDealsAll === null) {
                console.log(`[trades] ${userId.slice(0,8)}: seed fetch failed (account not ready yet?), retrying next poll`);
                return;
            }
            const { countable: seedDeals, excludedIds: seedExcluded } = excludePreConnectDeals(user, seedDealsAll, seedSkew);
            if (seedExcluded.length) {
                console.log(`[trades] ${userId.slice(0,8)}: ${seedExcluded.length} deal(s) from before the MT5 connect today not counted`);
            }
            // Rebuild today's view from scratch since the seed represents the
            // full picture of today's deals as MetaAPI sees them.
            user.todayDeals = [];
            user.processedPositionIds = new Set();
            user.openPositions = {};

            // Phase 1: accumulate every close into its pending position.
            for (const deal of seedDeals) {
                user.processedDealIds.add(deal.id);
                const isTradeClose = deal.entryType === 'DEAL_ENTRY_OUT' || deal.entryType === 'DEAL_ENTRY_INOUT';
                if (!isTradeClose || deal.type === 'DEAL_TYPE_BALANCE') continue;
                const positionId = deal.positionId || `_deal_${deal.id}`;
                recordPartialClose(user, positionId, deal);
            }

            // Today's realized net P&L, recomputed from the full seed.
            lossLimit.recomputePnl(user, seedDeals);
            markExcludedDeals(user, seedExcluded);

            // Phase 2: count only positions that are fully closed (not in the
            // live positions list). Positions still partially open stay pending
            // in user.openPositions and get counted on a later poll when closed.
            const seedLivePositions = await getOpenPositions(user.metaApiAccountId, user.mt5Region);
            const seedLiveIds = seedLivePositions ? new Set(seedLivePositions.map(p => String(p.id))) : null;
            // Never decrement: tradesCount may already hold a higher value
            // restored from Supabase. Recompute from scratch, then take the max.
            const restoredCount = user.tradesCount;
            user.tradesCount = 0;
            for (const positionId of Object.keys(user.openPositions)) {
                const stillOpen = seedLiveIds !== null && seedLiveIds.has(String(positionId));
                if (stillOpen) continue;
                finalizeClosedPosition(user, positionId);
            }
            // Emergency unlocks used today each bought one extra trade.
            if (user.unlockCredits > 0) user.tradesCount = Math.max(0, user.tradesCount - user.unlockCredits);
            const seedCloseCount = user.tradesCount; // fully-closed, count-eligible positions today
            user.lastDealCheck = now.toISOString();

            if (seedCloseCount >= restoredCount) {
                if (seedCloseCount !== restoredCount) {
                    console.log(`[trades] ${userId.slice(0,8)}: seed reconciled tradesCount ${restoredCount} -> ${seedCloseCount} (MetaKit shows ${seedCloseCount} fully-closed positions today)`);
                    saveDailyTrades(userId, user.tradesCount, user.lastReset).catch(() => {});
                }
                if (!isLossMode(user) && user.tradesCount >= user.maxTrades && !user.isLocked) {
                    user.isLocked = true;
                    user.wasLockedToday = true;
                    debugLog(`User ${userId}: trade limit reached during seed reconcile`);
                    // Always push, also when the app is open (Bart, 23 Nov
                    // 2026): the lock push is the moment the user is told,
                    // same as a lock from a new trade. The app shows it as a
                    // banner in the foreground too.
                    sendLockPush(user, `You've reached your limit of ${user.maxTrades} trade${user.maxTrades > 1 ? 's' : ''} today. ${LOCK_PUSH_SUFFIX}`).catch(() => {});
                }
            } else {
                // Recomputed count is lower than the restored value (e.g. a
                // position is still partially open this session). Never decrement.
                user.tradesCount = restoredCount;
            }

            if (isLossMode(user) && !user.isLocked && !user.lossUnlockPending
                && lossLimit.isLossLimitReached(lossLimit.limitPnl(user), user.maxDailyLoss)) {
                // Always push, same as the trade-mode seed path above.
                user.isLocked = true;
                user.wasLockedToday = true;
                sendLockPush(user, `You've reached your daily loss limit of ${lossLimit.formatMoney(user.maxDailyLoss, user.accountCurrency)}. ${LOCK_PUSH_SUFFIX}`).catch(() => {});
                debugLog(`User ${userId}: loss limit reached during seed reconcile`);
            }
            saveDailyPnl(userId, user).catch(() => {});
            console.log(`[pnl-shadow] ${userId.slice(0,8)}: seed dailyNetPnl=${user.dailyNetPnl} mode=${isLossMode(user) ? 'loss' : 'trades'} trades=${user.tradesCount}`);

            debugLog(`[trades] ${userId.slice(0,8)}: first check, seeded ${seedDeals.length} deals, ${Object.keys(user.openPositions).length} still-open position(s), ${seedCloseCount} fully-closed, tradesCount=${user.tradesCount}`);
            return;
        }

        // Always fetch the whole day. MetaAPI fills in deal history
        // asynchronously after a (re)deploy, so a deal can show up with a
        // timestamp older than our last check. With a sliding window
        // (lastDealCheck minus 60s) such deals were skipped forever, which is
        // exactly what happened to a fresh SharkFunded account: the seed ran
        // on an empty, still-syncing history and every close before that
        // point was lost. processedDealIds and pnlDealIds already dedupe, so
        // re-reading earlier deals never double counts.
        fromDate = todayMidnight;

        // Shift the window into MetaAPI's clock when its timestamps are skewed
        // (see getMetaTimeSkewMs). skew is 0 for every normal account.
        const skew = (await getMetaTimeSkewMs(userId, user)) ?? 0;
        const fromMs = fromDate.getTime() - skew;
        const toMs = now.getTime() - skew + 5 * 60 * 1000;
        const fromTime = new Date(fromMs).toISOString();
        const toTime = new Date(toMs).toISOString();

        // Fetch wider than the day window so a deal with a wrong timestamp is
        // still seen (selectTodayDeals decides what belongs to today).
        const wideDeals = await getDeals(
            user.metaApiAccountId, user.mt5Region,
            new Date(fromMs - DEAL_WINDOW_MARGIN_MS).toISOString(),
            new Date(toMs + DEAL_WINDOW_MARGIN_MS).toISOString()
        );
        if (wideDeals === null) {
            // Keep lastDealCheck where it is so this window is fetched again.
            return;
        }
        const { countable: deals, excludedIds: lateExcluded } = excludePreConnectDeals(user, selectTodayDeals(userId, user, wideDeals, fromMs, toMs), skew);
        markExcludedDeals(user, lateExcluded);

        debugLog(`[trades] ${userId.slice(0,8)}: fetched ${deals.length} deals from ${fromTime} to ${toTime}`);
        if (deals.length !== user.lastDealsSeen) {
            // Production-visible, only on change, so support can see whether
            // MetaAPI returns any history at all for a user.
            console.log(`[trades] ${userId.slice(0,8)}: ${deals.length} deal(s) today (was ${user.lastDealsSeen ?? 'n/a'})`);
            user.lastDealsSeen = deals.length;
        }
        if (deals.length > 0) {
            debugLog(`[trades] ${userId.slice(0,8)}: deal types:`, deals.map(d => `${d.id} ${d.entryType} ${d.type} profit=${d.profit}`).join(' | '));
        }

        let newTradesDetected = false;
        let positionClosed = false;

        // Loss mode (and shadow logging): fold every new trade deal of this
        // window into today's net P&L, entries included (commission).
        const pnlChanged = lossLimit.applyDealsToPnl(user, deals);

        // Phase 1: accumulate close deals per position. A trade is NOT counted
        // here. Partial closes of the same position are summed into a pending
        // entry (user.openPositions) and only counted once the whole position
        // is closed (phase 2). Positions already counted just fold any late
        // partial profit into their existing overview entry.
        const touchedPositions = new Set();
        for (const deal of deals) {
            if (user.processedDealIds.has(deal.id)) continue;

            // Count on close only (DEAL_ENTRY_OUT closes an existing position,
            // DEAL_ENTRY_INOUT closes and immediately reverses in one step)
            const isTradeClose = deal.entryType === 'DEAL_ENTRY_OUT' || deal.entryType === 'DEAL_ENTRY_INOUT';
            if (!isTradeClose) continue;

            // Balance/deposit entries are never real trades
            if (deal.type === 'DEAL_TYPE_BALANCE') continue;

            user.processedDealIds.add(deal.id);

            // Fallback to deal.id when positionId is missing so unrelated deals
            // don't collapse together. A synthetic _deal_ id never matches a
            // live position, so it's treated as immediately fully closed below.
            const positionId = deal.positionId || `_deal_${deal.id}`;
            const dealProfit = deal.profit ?? null;

            if (user.processedPositionIds.has(positionId)) {
                // Already counted (or finalized via fallback): fold late profit in.
                aggregatePartialClose(user, positionId, dealProfit);
                debugLog(`[trades] ${userId.slice(0,8)}: late partial folded into counted position ${positionId} (deal ${deal.id} profit=${dealProfit})`);
                continue;
            }

            recordPartialClose(user, positionId, deal);
            touchedPositions.add(positionId);
        }

        // Phase 2: count positions that are now FULLY closed. A position is
        // fully closed when it no longer appears in the live MetaAPI positions
        // list. We only query positions when at least one close happened this
        // poll, to avoid an extra API call on idle polls.
        if (touchedPositions.size > 0) {
            const livePositions = await getOpenPositions(user.metaApiAccountId, user.mt5Region);
            // null = positions lookup failed. We can't verify full close, so we
            // degrade to the safe-for-discipline behaviour: count the close now
            // rather than risk never locking. liveIds null triggers that path.
            const liveIds = livePositions ? new Set(livePositions.map(p => String(p.id))) : null;
            if (liveIds === null) {
                console.log(`[trades] ${userId.slice(0,8)}: positions lookup failed, finalizing ${touchedPositions.size} position(s) as fallback (count-on-close)`);
            }

            for (const positionId of touchedPositions) {
                const stillOpen = liveIds !== null && liveIds.has(String(positionId));
                if (stillOpen) {
                    debugLog(`[trades] ${userId.slice(0,8)}: position ${positionId} partially closed, still open, waiting for full close`);
                    continue;
                }
                positionClosed = true;
                const counted = finalizeClosedPosition(user, positionId);
                if (counted) {
                    newTradesDetected = true;
                    console.log(`User ${userId}: position ${positionId} fully closed, trade counted. Total: ${user.tradesCount}/${user.maxTrades}`);
                }
            }

            // Persist once per poll if anything was counted, so a server restart
            // doesn't reset the count mid-day.
            if (newTradesDetected) {
                saveDailyTrades(userId, user.tradesCount, user.lastReset).catch(() => {});
                logActivity(userId, 'trade', { total: user.tradesCount, max: user.maxTrades });
            }
        }

        if (!isLossMode(user) && newTradesDetected && user.tradesCount >= user.maxTrades && !user.isLocked) {
            user.isLocked = true;
            user.wasLockedToday = true;
            logActivity(userId, 'limit_reached', { max: user.maxTrades });
            debugLog(`User ${userId}: trade limit reached, sending push`);
            await sendLockPush(
                user,
                `You've reached your limit of ${user.maxTrades} trade${user.maxTrades > 1 ? 's' : ''} today. ${LOCK_PUSH_SUFFIX}`
            );
        }

        if (isLossMode(user)) {
            const decision = lossLimit.decideLossLock(user, { positionClosed, pnlChanged });
            if (decision === 'lock') {
                user.isLocked = true;
                user.wasLockedToday = true;
                const limitText = lossLimit.formatMoney(user.maxDailyLoss, user.accountCurrency);
                logActivity(userId, 'loss_limit_reached', { max: user.maxDailyLoss, pnl: user.dailyNetPnl, losingPnl: user.dailyLosingPnl, losingOnly: !!user.lossLosingOnly, currency: user.accountCurrency });
                console.log(`User ${userId}: loss limit reached (${lossLimit.limitPnl(user)} of -${user.maxDailyLoss}${user.lossLosingOnly ? ', losing trades only' : ''}), sending push`);
                await sendLockPush(
                    user,
                    `You've reached your daily loss limit of ${limitText}. ${LOCK_PUSH_SUFFIX}`
                );
            }
        }
        if (pnlChanged || positionClosed) {
            saveDailyPnl(userId, user).catch(() => {});
            console.log(`[pnl-shadow] ${userId.slice(0,8)}: dailyNetPnl=${user.dailyNetPnl} losing=${user.dailyLosingPnl} mode=${isLossMode(user) ? 'loss' : 'trades'} trades=${user.tradesCount} locked=${user.isLocked}`);
        }

        user.lastDealCheck = new Date().toISOString();

    } catch (err) {
        console.error(`Error checking trades for user ${userId}:`, err.message);
    }
}

// Poll every 15 seconds.
// Skip users whose subscription has expired beyond the access window. The
// MetaAPI account itself isn't undeployed yet — that happens in the periodic
// cleanup job after the 48h grace — but there is no point polling deals for
// a paywalled user who can't see them anyway.
// Users are checked by a small pool of workers instead of one after another:
// a single slow account (MetaAPI 504s can take a minute) used to delay every
// user behind it, so a lock could arrive minutes late. A cycle never overlaps
// the previous one, so the same user is never checked twice at the same time.
const POLL_CONCURRENCY = 4;
let pollCycleRunning = false;

async function pollOneUser(userId) {
    try {
        const active = await isSubscriptionActive(userId);
        if (!active) return;
    } catch (e) {
        // Fail open: a Supabase hiccup must never starve a paying user
        // of trade tracking. Log and keep polling for this cycle.
        console.error(`[poll] subscription check failed for ${userId}:`, e.message);
    }
    const u = userStates[userId];
    // MetaKit users: webhooks deliver trades within seconds, so the regular
    // poll is only the safety net, every METAKIT_POLL_MS (60s). Polling them
    // every 15s would hit MetaKit's 120 requests/minute per key at ~15 users.
    if (u && metakit.isMetaKitId(u.metaApiAccountId) && u.lastDealCheck
        && u._mkPolledAt && Date.now() - u._mkPolledAt < metakit.cfg.pollMs) {
        await maybeSendLockReminder(userId, u).catch(() => {});
        return;
    }
    await runTradeCheck(userId);
    if (u && metakit.isMetaKitId(u.metaApiAccountId)) u._mkPolledAt = Date.now();
    await maybeSendLockReminder(userId, userStates[userId]).catch(() => {});
}

// One trade check per user at a time. A MetaKit webhook can arrive while the
// poller is checking the same user: the second request then runs once more
// right after the first instead of in parallel.
async function runTradeCheck(userId) {
    const user = userStates[userId];
    if (!user) return;
    if (user._tradeCheckRunning) {
        user._tradeCheckAgain = true;
        return;
    }
    user._tradeCheckRunning = true;
    try {
        do {
            user._tradeCheckAgain = false;
            await checkUserTrades(userId);
        } while (user._tradeCheckAgain && userStates[userId] === user);
    } finally {
        user._tradeCheckRunning = false;
    }
}

setInterval(async () => {
    if (pollCycleRunning) return;
    pollCycleRunning = true;
    const startedAt = Date.now();
    try {
        const queue = Object.keys(userStates);
        const worker = async () => {
            while (queue.length > 0) {
                const userId = queue.shift();
                try {
                    await pollOneUser(userId);
                } catch (e) {
                    console.error(`[poll] ${String(userId).slice(0,8)} failed:`, e.message);
                }
            }
        };
        await Promise.all(Array.from({ length: POLL_CONCURRENCY }, worker));
    } finally {
        pollCycleRunning = false;
        const tookMs = Date.now() - startedAt;
        if (tookMs > 60000) console.log(`[poll] slow cycle: ${Math.round(tookMs / 1000)}s`);
    }
}, 15000);

// =====================
// MetaAPI cost cleanup — runs hourly
// =====================
// MetaAPI bills per account per hour. When a subscription expires, undeploy
// the account after the 48h grace window so we stop paying for users who
// can no longer access the app. The account row is kept (not deleted) so a
// re-subscribe later can redeploy the existing account instead of forcing
// the user through MT5 reconnect again. meta_api_undeployed_at is stamped
// so we know the deploy state without round-tripping to MetaAPI.
async function cleanupExpiredMetaApiAccounts() {
    try {
        const { data: candidates, error } = await supabase
            .from('purchases')
            .select('user_id, meta_api_account_id, trial_ends_at, subscription_status, meta_api_undeployed_at, license_code, license_period_ends_at')
            .eq('subscription_status', 'expired')
            .not('meta_api_account_id', 'is', null);

        if (error) {
            console.error('[cleanup] Supabase query failed:', error.message);
            return;
        }

        const now = Date.now();
        let undeployed = 0;

        for (const row of (candidates ?? [])) {
            // Re-evaluate grace per row so the check matches isPastGracePeriod
            // exactly without trusting any cached value.
            if (hasUnlimitedAccess(row.user_id)) continue;
            // Expired sub but still inside the license's activation month
            // (e.g. subscribed early, then cancelled): keep MT5 deployed.
            if (row.license_code && row.license_period_ends_at
                && new Date(row.license_period_ends_at).getTime() > now) continue;
            const trialEndsAt = row.trial_ends_at ? new Date(row.trial_ends_at).getTime() : null;
            if (!trialEndsAt) continue;
            if ((now - trialEndsAt) <= SUBSCRIPTION_GRACE_MS) continue;

            // Already undeployed and not redeployed since? Skip to avoid
            // hammering MetaAPI with redundant undeploy calls every hour.
            if (row.meta_api_undeployed_at) continue;

            try {
                await undeployMetaApiAccount(row.meta_api_account_id);
                await supabase
                    .from('purchases')
                    .update({ meta_api_undeployed_at: new Date().toISOString() })
                    .eq('user_id', row.user_id);

                // Drop in-memory state so the next foregrounding (after
                // re-subscribe) re-reads Supabase and restores cleanly.
                if (userStates[row.user_id]) {
                    userStates[row.user_id].mt5Connected = false;
                }
                invalidateSubscriptionCache(row.user_id);

                console.log(`[cleanup] Undeployed MetaKit ${row.meta_api_account_id} for expired user ${row.user_id.slice(0,8)}`);
                undeployed++;
            } catch (e) {
                console.error(`[cleanup] Undeploy failed for ${row.user_id}:`, e.message);
            }
        }

        if (undeployed > 0) {
            console.log(`[cleanup] Hourly sweep undeployed ${undeployed} MetaKit account(s).`);
        }
    } catch (err) {
        console.error('[cleanup] Unexpected error:', err.message);
    }
}

// Hourly sweep. setInterval drifts over weeks but that is acceptable for a
// cost-cleanup job that runs 24x/day. Initial delay 5 min after boot so we
// don't fire before the process has finished warming up.
setTimeout(() => {
    cleanupExpiredMetaApiAccounts().catch(() => {});
    setInterval(() => cleanupExpiredMetaApiAccounts().catch(() => {}), 60 * 60 * 1000);
}, 5 * 60 * 1000);

// Orphan MetaKit accounts are handled by runMetaKitMaintenance below (D-050).

// =====================
// MetaKit (D-048, D-050): webhooks, hourly maintenance, admin view
// =====================
// Finds the user that owns a MetaKit account. Memory first; a user who is not
// in memory (app closed since a restart) is restored from Supabase so the
// trade still counts and the lock push still goes out.
async function findUserByMetaKitAccount(prefixedId) {
    for (const [uid, state] of Object.entries(userStates)) {
        if (state && state.metaApiAccountId === prefixedId) return uid;
    }
    const { data, error } = await supabase
        .from('purchases')
        .select('user_id')
        .eq('meta_api_account_id', prefixedId)
        .limit(1)
        .maybeSingle();
    if (error || !data?.user_id) return null;
    const userId = String(data.user_id).toUpperCase();
    if (!UUID_V4_RE.test(userId)) return null;
    if (userStates[userId] || userStates[userId.toLowerCase()]) return userStates[userId] ? userId : userId.toLowerCase();
    if (!(await isSubscriptionActive(userId))) return null;
    initUser(userId);
    const restored = userStates[userId];
    restored._restoring = restoreUserFromSupabase(userId, restored, null);
    try { await restored._restoring; } finally { restored._restoring = null; }
    console.log(`[metakit-webhook] restored ${userId.slice(0,8)} from Supabase for a webhook`);
    return userId;
}

// PUBLIC ROUTE: MetaKit webhook deliveries. Authenticated by the HMAC
// signature (METAKIT_WEBHOOK_SECRET), checked on the raw body before parsing.
// The event is only a signal: the trade check that follows reads the deals
// from MetaKit and counts exactly as the poller does.
const metakitWebhookLimiter = appWriteLimiter(3000);
app.post('/webhooks/metakit', metakitWebhookLimiter, async (req, res) => {
    const raw = Buffer.isBuffer(req.body) ? req.body.toString('utf8') : '';
    const sig = metakit.checkSignature(raw, req.get('X-MetaKit-Signature'));
    if (!sig.ok) {
        // Logged once per 10 minutes so a wrong secret is visible without
        // flooding the logs (never logs the secret or the body).
        if (!global.__mkSigWarnAt || Date.now() - global.__mkSigWarnAt > 10 * 60 * 1000) {
            global.__mkSigWarnAt = Date.now();
            console.error(`[metakit-webhook] rejected: ${sig.reason} (event=${req.get('X-MetaKit-Event') || '?'}, bodyBytes=${raw.length}, contentType=${req.get('content-type') || '?'})`);
        }
        return res.status(400).json({ error: 'invalid_signature' });
    }
    let body;
    try { body = JSON.parse(raw); } catch { return res.status(400).json({ error: 'invalid_json' }); }
    res.sendStatus(200); // acknowledge within MetaKit's 5s, process after

    try {
        const event = String(req.get('X-MetaKit-Event') || body.event || '');
        const accountId = metakit.webhookAccountId(body);
        if (!accountId) return;
        const userId = await findUserByMetaKitAccount(accountId);
        if (!userId) {
            debugLog(`[metakit-webhook] ${event} for ${accountId}: no active user`);
            return;
        }
        const user = userStates[userId];
        if (!user) return;
        if (event.startsWith('trade.') || event.startsWith('position.') || event.startsWith('order.')) {
            user._mkLastTradeEventAt = Date.now();
            await runTradeCheck(userId);
            user._mkPolledAt = Date.now();
        } else if (event === 'account.invalid_credentials' || event === 'account.error' || event === 'account.connected') {
            console.log(`[metakit-webhook] ${userId.slice(0,8)}: ${event}`);
            await runTradeCheck(userId); // refreshes mt5SyncStatus and the down-tracking
        }
    } catch (e) {
        console.error('[metakit-webhook] processing failed:', e.message);
    }
});

async function runMetaKitMaintenance() {
    if (!metakit.isConfigured()) return;
    let linkedIds;
    try {
        linkedIds = new Set();
        const PAGE = 1000;
        for (let from = 0; ; from += PAGE) {
            const { data, error } = await supabase
                .from('purchases')
                .select('meta_api_account_id')
                .like('meta_api_account_id', 'mk:%')
                .range(from, from + PAGE - 1);
            if (error) throw new Error(error.message);
            for (const row of data ?? []) linkedIds.add(row.meta_api_account_id);
            if (!data || data.length < PAGE) break;
        }
        for (const state of Object.values(userStates)) {
            if (metakit.isMetaKitId(state?.metaApiAccountId)) linkedIds.add(state.metaApiAccountId);
        }
    } catch (e) {
        console.error('[metakit-maintenance] Supabase read failed, orphan check skipped:', e.message);
        linkedIds = null;
    }
    const inFlightUserIds = new Set([...connectMt5InFlight.keys()].map(u => String(u).toLowerCase()));
    await metakit.runMaintenance({ linkedIds, inFlightUserIds });
}

setTimeout(() => {
    runMetaKitMaintenance().catch(e => console.error('[metakit-maintenance] failed:', e.message));
    setInterval(() => runMetaKitMaintenance().catch(e => console.error('[metakit-maintenance] failed:', e.message)), 60 * 60 * 1000);
}, 12 * 60 * 1000);

// Admin: slot pool, accounts and settings at a glance.
app.get('/admin/metakit', async (req, res) => {
    if (!isValidAdminKey(req.headers['x-admin-key'])) return res.status(401).json({ error: 'Unauthorized' });
    try {
        res.json(await metakit.summary());
    } catch (e) {
        res.status(500).json({ error: 'metakit_summary_failed' });
    }
});

// =====================
// Trial expiry push scheduler
// =====================
// Sends two pushes ahead of every user's app_trial_ends_at:
//   - 24h before: "Your free trial ends tomorrow"
//   - 1h before:  "Your free trial expires in 1 hour"
//
// Each push is idempotent: the *_at column is stamped on send and the query
// excludes rows that already have it set, so duplicate notifications are
// impossible even if the scheduler is restarted mid-cycle.
//
// Window widths (24h ± 1h and 1h ± 7.5min) are intentionally larger than the
// 5-min scheduler tick so a notification cannot slip through if the loop is
// briefly delayed by Railway autoscaling or a slow Supabase query.
async function runTrialNotificationScheduler() {
    if (!apnProvider) return; // No push pipeline configured, nothing to do.

    const now = Date.now();
    const ONE_HOUR_MS = 60 * 60 * 1000;
    const ONE_MIN_MS = 60 * 1000;

    // ---- 24h pre-expiry pushes ----
    try {
        const lower24 = new Date(now + 23 * ONE_HOUR_MS).toISOString();
        const upper24 = new Date(now + 25 * ONE_HOUR_MS).toISOString();
        const { data: due24, error: err24 } = await supabase
            .from('purchases')
            .select('user_id, device_token, app_trial_ends_at')
            .gte('app_trial_ends_at', lower24)
            .lte('app_trial_ends_at', upper24)
            .is('trial_notified_24h_at', null);
        if (err24) {
            console.error('[trial-push] 24h query failed:', err24.message);
        } else {
            for (const row of (due24 ?? [])) {
                if (!row.device_token) continue;
                try {
                    await sendPushNotification(
                        row.device_token,
                        'Your free trial ends tomorrow',
                        "You've got 24 hours left of EmotionLock. Activate to keep using it without interruption."
                    );
                    await supabase
                        .from('purchases')
                        .update({ trial_notified_24h_at: new Date().toISOString() })
                        .eq('user_id', row.user_id);
                    console.log(`[trial-push] 24h notice sent to ${row.user_id.slice(0,8)}`);
                    // Admin signal: a user's trial is ~24h from expiring — a
                    // conversion/churn moment worth knowing about. Piggybacks on
                    // the once-only trial_notified_24h_at stamp above, so it can
                    // never fire twice for the same user. Best-effort profile
                    // lookup for a readable name/email.
                    supabase
                        .from('profiles')
                        .select('first_name, last_name, email')
                        .ilike('user_id', row.user_id)
                        .maybeSingle()
                        .then(async ({ data: prof }) => {
                            const fullName = prof ? `${prof.first_name ?? ''} ${prof.last_name ?? ''}`.trim() : '';
                            const customerEmail = prof?.email ?? 'unknown';
                            const ctx = await adminUserContext(row.user_id);
                            notifyAdmin({
                                subject: `Trial ending soon (~24h): ${fullName || 'a user'}`,
                                lines: [
                                    `${fullName || 'A user'}'s free trial ends in about 24 hours.`,
                                    '',
                                    `Country:      ${ctx.country}`,
                                    `Heard via:    ${ctx.heardVia}`,
                                    '',
                                    `Email:        ${customerEmail}`,
                                    `User ID:      ${row.user_id}`,
                                    `Trial ends:   ${row.app_trial_ends_at}`,
                                    `Time (notice):${adminNotifyTimestamp()} (Europe/Amsterdam)`,
                                    '',
                                    'View in Command Center: https://emotionlock.app/command',
                                ],
                            }).catch(() => {});
                        })
                        .catch(() => {});
                } catch (e) {
                    console.error(`[trial-push] 24h send failed for ${row.user_id}:`, e.message);
                }
            }
        }
    } catch (e) {
        console.error('[trial-push] 24h block error:', e.message);
    }

    // ---- 1h pre-expiry pushes ----
    // Window runs from "now" (lower bound) to "+68min" (upper bound). The wide
    // lower bound catches users whose trial is about to expire within the next
    // hour even if a previous scheduler tick was missed (e.g. Railway restart
    // or a slow Supabase query). The 24h push is the long-warning; the 1h
    // push is the last-call. Better to send slightly early than not at all.
    // We deliberately do not push AFTER expiry (which would be confusing) —
    // the upper bound is the only filter we need on the future side.
    try {
        const lower1 = new Date(now).toISOString();                     // now
        const upper1 = new Date(now + 68 * ONE_MIN_MS).toISOString();   // 68 min
        const { data: due1, error: err1 } = await supabase
            .from('purchases')
            .select('user_id, device_token, app_trial_ends_at')
            .gte('app_trial_ends_at', lower1)
            .lte('app_trial_ends_at', upper1)
            .is('trial_notified_1h_at', null);
        if (err1) {
            console.error('[trial-push] 1h query failed:', err1.message);
        } else {
            for (const row of (due1 ?? [])) {
                if (!row.device_token) continue;
                try {
                    await sendPushNotification(
                        row.device_token,
                        'Your free trial ends in 1 hour',
                        'Activate now to keep your trade limit protection running.'
                    );
                    await supabase
                        .from('purchases')
                        .update({ trial_notified_1h_at: new Date().toISOString() })
                        .eq('user_id', row.user_id);
                    console.log(`[trial-push] 1h notice sent to ${row.user_id.slice(0,8)}`);
                } catch (e) {
                    console.error(`[trial-push] 1h send failed for ${row.user_id}:`, e.message);
                }
            }
        }
    } catch (e) {
        console.error('[trial-push] 1h block error:', e.message);
    }

    // ---- Activation month ending pushes ----
    // The license includes 30 days of access (license_period_ends_at). Two
    // reminders before it ends, only for users without an active sub:
    //   - 3 days before: early heads-up
    //   - 1 day before:  last call
    // Same idempotency pattern as the trial pushes: stamp on send, exclude
    // stamped rows. Windows are wide so a missed tick never skips a user.
    const activationReminders = [
        {
            column: 'activation_notified_3d_at',
            lowerMs: 24 * ONE_HOUR_MS,
            upperMs: 72 * ONE_HOUR_MS,
            title: 'Your included month ends in 3 days',
            body: 'Subscribe to keep EmotionLock protecting your trading after your included month.',
        },
        {
            column: 'activation_notified_1d_at',
            lowerMs: 0,
            upperMs: 24 * ONE_HOUR_MS,
            title: 'Your included month ends tomorrow',
            body: 'Subscribe now so your trade limit and app blocking keep working without a gap.',
        },
    ];
    for (const reminder of activationReminders) {
        try {
            const { data: due, error: errDue } = await supabase
                .from('purchases')
                .select('user_id, device_token, license_period_ends_at, subscription_status, license_code')
                .gt('license_period_ends_at', new Date(now + reminder.lowerMs).toISOString())
                .lte('license_period_ends_at', new Date(now + reminder.upperMs).toISOString())
                .not('license_code', 'is', null)
                .is(reminder.column, null);
            if (errDue) {
                console.error(`[activation-push] ${reminder.column} query failed:`, errDue.message);
                continue;
            }
            for (const row of (due ?? [])) {
                const subActive = row.subscription_status === 'active' || row.subscription_status === 'trialing';
                // Stamp even when skipped so the row is not re-evaluated every tick.
                const shouldSend = !subActive && !!row.device_token && !hasUnlimitedAccess(row.user_id);
                try {
                    if (shouldSend) {
                        await sendPushNotification(row.device_token, reminder.title, reminder.body);
                    }
                    await supabase
                        .from('purchases')
                        .update({ [reminder.column]: new Date().toISOString() })
                        .eq('user_id', row.user_id);
                    if (shouldSend) console.log(`[activation-push] ${reminder.column} sent to ${row.user_id.slice(0,8)}`);
                } catch (e) {
                    console.error(`[activation-push] send failed for ${row.user_id}:`, e.message);
                }
            }
        } catch (e) {
            console.error(`[activation-push] ${reminder.column} block error:`, e.message);
        }
    }

    // ---- Cost cleanup: undeploy MetaAPI for users whose trial expired and
    // never paid. Without this, an abandoned trial keeps incurring MetaAPI
    // hourly cost indefinitely. We wait 24h past trial_ends_at before
    // undeploying to give legitimate paying users time to complete their
    // license + sub purchase without their MT5 connection going dark.
    try {
        const trialGraceCutoff = new Date(now - 24 * ONE_HOUR_MS).toISOString();
        const { data: abandoned, error: errAbandoned } = await supabase
            .from('purchases')
            .select('user_id, meta_api_account_id, app_trial_ends_at, subscription_status, license_code, license_period_ends_at, meta_api_undeployed_at')
            .lte('app_trial_ends_at', trialGraceCutoff)
            .not('meta_api_account_id', 'is', null)
            .is('meta_api_undeployed_at', null);
        if (errAbandoned) {
            console.error('[trial-push] Abandoned query failed:', errAbandoned.message);
        } else {
            for (const row of (abandoned ?? [])) {
                // Skip users who paid: license + active or trialing sub means
                // they are a real paying customer, hands off their MT5.
                const subActive = row.subscription_status === 'active' || row.subscription_status === 'trialing';
                if (subActive && row.license_code) continue;
                // License holder inside the activation month, or less than 24h
                // past it: same grace as after the trial before we undeploy.
                if (row.license_code && row.license_period_ends_at
                    && new Date(row.license_period_ends_at).getTime() > now - 24 * ONE_HOUR_MS) continue;
                if (hasUnlimitedAccess(row.user_id)) continue;
                try {
                    await undeployMetaApiAccount(row.meta_api_account_id);
                    await supabase
                        .from('purchases')
                        .update({ meta_api_undeployed_at: new Date().toISOString() })
                        .eq('user_id', row.user_id);
                    if (userStates[row.user_id]) {
                        userStates[row.user_id].mt5Connected = false;
                    }
                    invalidateSubscriptionCache(row.user_id);
                    console.log(`[trial-push] Undeployed abandoned trial MetaKit for ${row.user_id.slice(0,8)}`);
                } catch (e) {
                    console.error(`[trial-push] Undeploy failed for ${row.user_id}:`, e.message);
                }
            }
        }
    } catch (e) {
        console.error('[trial-push] Cost cleanup block error:', e.message);
    }
}

// 5-minute tick. Same boot-delay pattern as cleanupExpiredMetaApiAccounts.
setTimeout(() => {
    runTrialNotificationScheduler().catch(() => {});
    setInterval(() => runTrialNotificationScheduler().catch(() => {}), 5 * 60 * 1000);
}, 5 * 60 * 1000);

// Referral program (D-081), hourly: rewards past the 14-day refund window
// become available, friend mails that waited for new codes are retried.
setTimeout(() => {
    referrals.runReferralJobs().catch(e => console.error('[referral] jobs failed:', e.message));
    setInterval(() => referrals.runReferralJobs().catch(e => console.error('[referral] jobs failed:', e.message)), 60 * 60 * 1000);
}, 6 * 60 * 1000);

// =====================
// Weekly token reset sweep
// =====================
// The on-activity check (checkWeeklyTokenReset) only fires when a user opens
// the app. A user who never contacts the backend between two Sundays would
// keep stale tokens server-side until their next /status — Supabase reads
// from elsewhere (admin, Command Center) would see the wrong value.
//
// This sweep runs every 15 minutes and, when "now" in Europe/Amsterdam is
// Sunday >= 22:00 OR Monday before the next sweep boundary, finds all
// purchases rows whose last_token_reset is before the most recent Sunday
// 22:00 cutoff and updates emergency_tokens_remaining = 2 + stamps the
// reset timestamp. The query is idempotent: rows already at 2 with a
// fresh last_token_reset are skipped by the cutoff comparison.

// Returns the Date of the most recent Sunday 22:00 Europe/Amsterdam.
// Anchors the reset boundary correctly across CET/CEST and across week
// boundaries (e.g. Tuesday morning -> last reset was 3 days ago).
function lastSundayResetCutoff(now = new Date()) {
    // Walk back at most 8 days and find the latest Sunday 22:00 Amsterdam
    // that is in the past. We rely on getAmsterdamDayHour() which already
    // handles DST correctly.
    for (let i = 0; i <= 8; i++) {
        // Sample at hour granularity is enough — we only need to find the
        // Sunday 22:00 boundary, not exact second precision.
        for (let hOffset = 0; hOffset < 24; hOffset++) {
            const candidate = new Date(now.getTime() - (i * 24 + hOffset) * 60 * 60 * 1000);
            if (candidate > now) continue;
            const ams = getAmsterdamDayHour(candidate);
            if (ams.day === 0 && ams.hour === 22) {
                // Snap to the start of that Amsterdam hour by zeroing minutes/seconds.
                candidate.setUTCMinutes(0, 0, 0);
                return candidate;
            }
        }
    }
    // Fallback: 7 days ago. Should never reach this in practice.
    return new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
}

async function sweepWeeklyTokenReset() {
    try {
        const now = new Date();
        const cutoff = lastSundayResetCutoff(now);
        const cutoffIso = cutoff.toISOString();

        // Only sweep if the cutoff is in the past (i.e. we have crossed the
        // most recent Sunday 22:00). lastSundayResetCutoff always returns a
        // past moment, so this is effectively always true — kept explicit
        // for readability.
        if (cutoff > now) return;

        // Find rows whose last_token_reset is missing or older than the
        // cutoff. These are users who have not been reset for this week yet.
        const { data: stale, error } = await supabase
            .from('purchases')
            .select('user_id, emergency_tokens_remaining, last_token_reset')
            .or(`last_token_reset.is.null,last_token_reset.lt.${cutoffIso}`);

        if (error) {
            console.error('[token-sweep] query failed:', error.message);
            return;
        }

        let reset = 0;
        for (const row of (stale ?? [])) {
            if (!row.user_id) continue;
            // Skip rows that already have full tokens AND a non-null reset
            // timestamp — they were swept earlier or freshly initialised.
            // We use this defensive check so an outage that wipes
            // last_token_reset to null doesn't flip 0-token users back to 2
            // unfairly mid-week. Wait — actually that IS what we want on a
            // Sunday boundary. So: only the cutoff comparison gates this.
            const { error: updErr } = await supabase
                .from('purchases')
                .update({
                    emergency_tokens_remaining: DEFAULT_TOKENS,
                    last_token_reset: now.toISOString(),
                })
                .eq('user_id', row.user_id);
            if (updErr) {
                console.error(`[token-sweep] update failed for ${row.user_id}:`, updErr.message);
                continue;
            }
            // Refresh in-memory state if loaded so the next /status returns
            // the swept value immediately.
            // userStates is keyed by the app's userId (uppercase UUID), while
            // purchases.user_id comes back lowercase. Look up both spellings,
            // otherwise the in-memory state keeps the old token count and
            // /status keeps showing it until the next server restart.
            const uid = String(row.user_id);
            const memKey = [uid.toUpperCase(), uid.toLowerCase(), uid].find(k => userStates[k]);
            if (memKey) {
                userStates[memKey].emergencyTokens = DEFAULT_TOKENS;
                userStates[memKey].lastTokenReset = now.toISOString();
            }
            reset++;
        }

        if (reset > 0) {
            console.log(`[token-sweep] Reset emergency tokens for ${reset} user(s). Cutoff: ${cutoffIso}`);
        }
    } catch (err) {
        console.error('[token-sweep] Unexpected error:', err.message);
    }
}

// 15-minute tick. The 5-min boot delay matches the other schedulers so
// we don't fire before Supabase + MetaAPI clients are warm.
setTimeout(() => {
    sweepWeeklyTokenReset().catch(() => {});
    setInterval(() => sweepWeeklyTokenReset().catch(() => {}), 15 * 60 * 1000);
}, 5 * 60 * 1000);

// =====================
// Routes
// =====================

// PUBLIC ROUTE: health check — no auth needed, returns no sensitive data
app.get('/', (req, res) => {
    res.json({ status: 'EmotionLock backend running' });
});

// PUBLIC ROUTE: license activation — validates licenseCode against Supabase, no session needed
app.post('/activate', activateLimiter, async (req, res) => {
    try {
    const { licenseCode } = req.body;
    if (!licenseCode) return res.status(400).json({ error: 'licenseCode required' });

    const key = String(licenseCode).slice(0, 50).toUpperCase().trim();
    if (key.length < 5) return res.status(400).json({ error: 'Invalid license code format' });

    // Validate against Supabase — works after every server restart
    const valid = await isValidLicenseCode(key);
    if (!valid) return res.status(404).json({ error: 'Invalid license code' });

    initUser(key);
    userStates[key].licenseCode = key;

    // Load persistent token count from Supabase (survives server restarts)
    const storedTokens = await getStoredTokens(key);
    if (storedTokens !== null) {
        userStates[key].emergencyTokens = storedTokens;
        console.log(`Restored ${storedTokens} tokens from Supabase for ${key}`);
    } else {
        // First time: save the default to Supabase
        await saveTokens(key, userStates[key].emergencyTokens);
    }

    // Restore MT5 connection from Supabase if available
    const { data: purchase } = await supabase
        .from('purchases')
        .select('meta_api_account_id, mt5_server, mt5_login, max_trades')
        .eq('license_code', key)
        .maybeSingle();

    if (purchase?.meta_api_account_id && !isLegacyMt5AccountId(purchase.meta_api_account_id)) {
        userStates[key].metaApiAccountId = purchase.meta_api_account_id;
        if (purchase?.mt5_server) {
            userStates[key].mt5Server = purchase.mt5_server;
            userStates[key].mt5Login = purchase.mt5_login;
            userStates[key].mt5Connected = true;
            debugLog(`Restored MT5 connection for user`);
        }
    }
    if (purchase?.max_trades) userStates[key].maxTrades = purchase.max_trades;

    console.log(`License activated: ${key}`);
    res.json({ success: true, userId: key });
    } catch (err) {
        console.error('Activate error:', err.message);
        res.status(500).json({ error: 'Failed to activate license. Please try again.' });
    }
});

const connectMt5Schema = z.object({
    server:   z.string().min(1).max(100),
    login:    z.union([z.string().min(1).max(20), z.number().int().positive()]),
    password: z.string().min(1).max(128),
});

// PUBLIC ROUTE: MT5 connect — no session auth, but requires a valid userId (licenseCode) in userStates.
//               Rate-limited to 10 requests/hour per IP. Credentials are forwarded to MetaApi only.
app.post('/connect-mt5/:userId', mt5Limiter, async (req, res) => {
    const { userId } = req.params;
    if (!UUID_V4_RE.test(userId)) {
        return res.status(400).json({ error: 'Invalid userId format.' });
    }

    const parsed = connectMt5Schema.safeParse(req.body);
    if (!parsed.success) {
        return res.status(400).json({ error: 'Invalid input.', details: parsed.error.issues.map(i => i.message) });
    }
    const { server, login, password } = parsed.data;

    if (!userStates[userId]) {
        return res.status(404).json({ error: 'User not found. Activate your license first.' });
    }

    // Per-user mutex. A second concurrent /connect-mt5 call for the same user
    // (e.g. flaky network retry, double-tap, foregrounding race) must NOT
    // race the first call through createOrRecoverMt5Account — both calls
    // would see an empty Supabase row, both would invoke create, and we
    // would end up with two MetaAPI accounts named EmotionLock-${userId},
    // each billed hourly. Returning 409 keeps the client side simple: the
    // iOS app retries on next /status anyway.
    const inFlightSince = connectMt5InFlight.get(userId);
    if (inFlightSince && Date.now() - inFlightSince < CONNECT_MT5_LOCK_MAX_MS) {
        // The app shows `error` as-is, so it must read as a sentence.
        return res.status(409).json({
            error: 'Your previous connection attempt is still running. Please wait a minute and check again.',
            code: 'connect_in_progress',
        });
    }
    const lockStamp = Date.now();
    connectMt5InFlight.set(userId, lockStamp);
    try {
        await connectMt5Locked(res, userId, server, login, password);
    } finally {
        if (connectMt5InFlight.get(userId) === lockStamp) connectMt5InFlight.delete(userId);
    }
});

// Body of POST /connect-mt5, always run while holding connectMt5InFlight.
async function connectMt5Locked(res, userId, server, login, password) {
    // Block new MT5 connections for users whose subscription has expired.
    // Without this gate a paywalled user could trigger a new MetaAPI account
    // creation (or redeploy of an existing one) and immediately start
    // accruing hourly cost without us getting paid.
    try {
        const active = await isSubscriptionActive(userId);
        if (!active) {
            return res.status(402).json({
                error: 'subscription_expired',
                message: 'Your EmotionLock subscription is no longer active. Re-subscribe to reconnect MT5.',
            });
        }
    } catch (e) {
        console.error(`[connect-mt5] subscription check failed for ${userId}:`, e.message);
        // Fail open: don't block a paying user on a Supabase glitch.
    }

    try {
        // Check Supabase for an existing MetaAPI account for this user.
        // Also pull app_trial_started_at so we know whether this connect is
        // the moment that should start the 4-day free trial clock.
        const { data: savedAccount } = await supabase
            .from('purchases')
            .select('meta_api_account_id, mt5_server, mt5_login, app_trial_started_at, app_trial_ends_at')
            .eq('user_id', userId)
            .maybeSingle();

        // Risk #4: detect duplicate MT5 credentials across user_ids.
        // Scenario: user wipes Keychain (factory reset, restore from backup
        // without Keychain sync, or Apple ID switch) → app generates a fresh
        // userId on next launch → reconnect MT5 with same broker creds →
        // backend safety net (findMetaApiAccountByName) only looks for
        // "EmotionLock-${userId}" so it doesn't see the old account → new
        // MetaAPI account created. Both accounts now bill hourly until
        // someone notices.
        //
        // Variant 1 (safe): observe and notify. We DO NOT auto-claim the old
        // account because two real users could legitimately share one demo
        // MT5 account, and silently transferring ownership is irreversible.
        // Admin gets an email and decides via /admin/metaapi-accounts/:id.
        //
        // Throttle: only fire on the user's first-ever connect (no trial
        // timestamp yet) so a single recurring user with a duplicate doesn't
        // spam the inbox on every reconnect.
        const isFirstConnectForDupeCheck = !savedAccount?.app_trial_started_at;
        if (isFirstConnectForDupeCheck) {
            try {
                const { data: dupes } = await supabase
                    .from('purchases')
                    .select('user_id, meta_api_account_id, mt5_server, mt5_login, subscription_status, app_trial_ends_at, created_at')
                    .eq('mt5_server', server)
                    .eq('mt5_login', String(login))
                    .neq('user_id', userId)
                    .not('meta_api_account_id', 'is', null);
                if (dupes && dupes.length > 0) {
                    console.log(`[connect-mt5] Duplicate MT5 detected: ${dupes.length} other user(s) already linked to ${server}/${login} (new user ${userId})`);
                    const lines = [
                        `New /connect-mt5 from user ${userId} matches MT5 credentials already claimed by ${dupes.length} other user_id(s).`,
                        ``,
                        `New user: ${userId}`,
                        `MT5 server: ${server}`,
                        `MT5 login: ${login}`,
                        ``,
                        `Likely cause: Keychain reset, restore-from-backup, or Apple ID switch by the same person. The old MetaKit account(s) are now orphaned and still billing hourly.`,
                        ``,
                        `Existing users with same MT5 creds:`,
                        ...dupes.map(d => `  - user_id=${d.user_id} metaApiAccountId=${d.meta_api_account_id} sub=${d.subscription_status} trial_ends=${d.app_trial_ends_at} created=${d.created_at}`),
                        ``,
                        `If old user is abandoned, clean up via:`,
                        `  DELETE /admin/metaapi-accounts/{old_meta_api_account_id}`,
                        ``,
                        `Time (Europe/Amsterdam): ${adminNotifyTimestamp()}`,
                    ];
                    notifyAdmin({
                        subject: `[EmotionLock] Duplicate MT5 detected for user ${userId.slice(0,8)}`,
                        lines,
                    }).catch(() => {});
                }
            } catch (e) {
                console.error(`[connect-mt5] Duplicate MT5 check failed for ${userId}:`, e.message);
                // Fail open: a Supabase glitch must never block a legitimate connect.
            }
        }

        const existingMetaApiId = savedAccount?.meta_api_account_id || userStates[userId].metaApiAccountId;
        // Fall back to in-memory state when the Supabase row isn't populated yet.
        // Without this, every reconnect creates a new MetaAPI account.
        const existingServer = savedAccount?.mt5_server ?? userStates[userId].mt5Server;
        const existingLogin  = savedAccount?.mt5_login  ?? userStates[userId].mt5Login;
        const isSameAccount = !!existingMetaApiId &&
            sameMt5Server(existingServer, server) &&
            String(existingLogin ?? '') === String(login);

        // Provider switch (D-050): with MetaKit-first on, a user still on a
        // MetaAPI account moves to MetaKit the moment they reconnect (the only
        // moment we have their password). Same MT5 account, so today's
        // counters stay: deal tickets are the broker's and identical at both
        // providers. The old MetaAPI account is removed by the branch below.
        const migrateToMetaKit = isSameAccount && isLegacyMt5AccountId(existingMetaApiId);
        if (migrateToMetaKit) {
            console.log(`[connect-mt5] ${userId.slice(0,8)}: moving from MetaAPI ${existingMetaApiId} to MetaKit`);
        }

        let accountId;
        let accountRegion = null;
        if (isSameAccount && !migrateToMetaKit) {
            // Same server + login: redeploy the existing account, no new account needed.
            // If the account was manually deleted in MetaAPI, fall through and create a fresh one.
            const { account: info, status: infoStatus } = await fetchMetaApiAccountInfo(existingMetaApiId);
            if (info) {
                console.log(`Reusing existing MetaKit account for user ${userId}`);
                accountId = existingMetaApiId;
                if (info.connectionStatus === 'CONNECTED') {
                    // Healthy account: keep the working credentials untouched.
                    await deployMetaApiAccount(accountId);
                } else {
                    // Never reached the broker (or lost it): the stored password
                    // may be the wrong one. Push the password the user just
                    // entered, then cycle deploy so MetaAPI uses it.
                    console.log(`[connect-mt5] ${userId.slice(0,8)}: existing account is ${info.state}/${info.connectionStatus}, updating password and redeploying`);
                    await updateMetaApiAccountPassword(accountId, {
                        name: info.name || `EmotionLock-${userId}`,
                        server: info.server || server,
                        password,
                    });
                    const ok = await redeployMetaApiAccount(accountId);
                    if (!ok) throw new Error(`MetaKit redeploy after password update failed for ${accountId}`);
                }
                if (info.region) accountRegion = info.region;
            } else if (infoStatus !== 404) {
                // 429/5xx: MetaAPI could not tell us whether the account still
                // exists. Creating now would duplicate a live account, so fail
                // this attempt and let the user retry.
                throw new Error(`MetaKit account lookup failed (HTTP ${infoStatus}) for ${existingMetaApiId}, not creating a new account`);
            } else {
                console.log(`Existing MetaKit account not found, creating or recovering for user ${userId}`);
                const result = await createOrRecoverMt5Account(server, String(login), password, userId);
                accountId = result.id;
                accountRegion = result.region;
            }
        } else {
            // Different account: delete old (if any), then create or recover via safety net.
            // The safety net protects against orphans when Supabase + in-memory are both empty
            // (server restart with stale data) so we never create a duplicate MetaAPI account.
            if (existingMetaApiId) {
                try {
                    await undeployAndDeleteMetaApiAccount(existingMetaApiId);
                } catch (e) {
                    console.log('Cleanup old account warning:', e.message);
                }
            }
            console.log(`Creating or recovering MetaKit account for user ${userId} on ${server}...`);
            const result = await createOrRecoverMt5Account(server, String(login), password, userId);
            accountId = result.id;
            accountRegion = result.region;
        }

        userStates[userId].metaApiAccountId = accountId;
        userStates[userId].mt5Server = server;
        userStates[userId].mt5Login = String(login);
        userStates[userId].mt5Connected = true;
        // Surface "connecting" immediately so the iOS app can show the right
        // state right after /connect-mt5 returns, before the first poll has
        // had time to fetch real accountInfo. checkUserTrades overwrites this
        // within 15s with the actual state from MetaAPI.
        userStates[userId].mt5SyncStatus = 'connecting';
        userStates[userId].mt5SyncStatusAt = new Date().toISOString();
        // Manual reconnect resets the redeploy throttle so the polling loop
        // doesn't refuse to help if a previous redeploy attempt was recent.
        userStates[userId].lastRedeployAttempt = null;
        // Only clear the processed-deal log when switching to a different account.
        // Keeping it for same-account reconnects prevents today's closes from being double-counted.
        // Count from connect (D-052, D-056): also for a user moving from MetaAPI
        // to MetaKit. MetaAPI was down, so their trades earlier today were never
        // tracked and must not suddenly count. Counters already stored today stay
        // (the seed never lowers tradesCount).
        if (!isSameAccount || migrateToMetaKit) {
            const countFromMs = Date.now();
            userStates[userId].countFromMs = countFromMs;
            userStates[userId].countFromDate = getAmsterdamDateStr(new Date(countFromMs));
            supabase.from('purchases')
                .update({ mt5_count_from_at: new Date(countFromMs).toISOString() })
                .eq('user_id', userId)
                .then(({ error }) => { if (error) console.log(`[connect-mt5] count-from save failed for ${userId.slice(0,8)}: ${error.message}`); })
                .catch(() => {});
        }
        if (!isSameAccount) {
            userStates[userId].processedDealIds = new Set();
            userStates[userId].processedPositionIds = new Set();
            userStates[userId].openPositions = {};
            userStates[userId].tradesCount = 0;
            saveDailyTrades(userId, 0, userStates[userId].lastReset).catch(() => {});
            // A different account has its own P&L and possibly another currency.
            resetDailyPnl(userStates[userId]);
            userStates[userId].accountCurrency = null;
            userStates[userId].lastCurrencyFetchAttempt = null;
            saveDailyPnl(userId, userStates[userId]).catch(() => {});
            saveAccountCurrency(userId, null).catch(() => {});
        }
        if (accountRegion) userStates[userId].mt5Region = accountRegion;
        console.log(`MT5 connected for user ${userId.slice(0,8)}: accountId=${accountId} region=${accountRegion || 'unknown (will detect on first poll)'}`);

        // Persist MT5 connection to Supabase so it survives server restarts.
        // Upsert (not update) because users coming through /reset-after-onboarding
        // do not yet have a purchases row if they haven't completed an IAP
        // purchase, and a silent UPDATE no-op would lose the MT5 link on the
        // next server restart. The unique index on user_id (partial,
        // WHERE user_id IS NOT NULL) makes this safe.
        //
        // First-ever MT5 connect for this user starts the 4-day free trial.
        // We only set the trial timestamps if they're null on the existing row
        // — never overwrite, so reconnects do not extend the trial.
        const mt5Patch = {
            user_id: userId,
            meta_api_account_id: accountId,
            mt5_server: server,
            mt5_login: String(login),
            // A fresh connect means the account is live again. A stale stamp
            // from the abandoned-trial sweep kept startup-restore from picking
            // the user up after a backend restart (929CB198 bought a license,
            // reconnected, and stayed marked undeployed, 1 Dec).
            meta_api_undeployed_at: null,
        };
        const isFirstMt5Connect = !savedAccount?.app_trial_started_at;
        if (isFirstMt5Connect) {
            const trialStart = new Date();
            const trialEnd = new Date(trialStart.getTime() + 4 * 24 * 60 * 60 * 1000);
            mt5Patch.app_trial_started_at = trialStart.toISOString();
            mt5Patch.app_trial_ends_at = trialEnd.toISOString();
            console.log(`[connect-mt5] Starting 4-day free trial for user ${userId.slice(0,8)}, ends at ${trialEnd.toISOString()}`);
        }
        const { error: mt5SaveErr } = await supabase.from('purchases').upsert(mt5Patch, { onConflict: 'user_id' });
        if (mt5SaveErr) {
            console.error(`Failed to persist MT5 for ${userId}:`, mt5SaveErr.message);
            // Safeguard: we hebben een MetaAPI-account aangemaakt/gedeployed maar konden
            // het niet in de database koppelen. Undeploy het account zodat het niet als
            // wees blijft draaien en kosten maakt, en meld de app dat het koppelen faalde
            // (bij een nieuwe poging wordt hetzelfde account hergebruikt via de naam-lookup).
            undeployMetaApiAccount(accountId).catch(() => {});
            logActivity(userId, 'mt5_connect_failed', { reason: 'db_persist_failed' });
            notifyAdminConnect({ userId, ok: false, server, login: String(login), accountId, error: new Error(`db persist failed: ${mt5SaveErr.message}`), userMessage: 'Connecting failed. Please try again.' });
            return res.status(500).json({ error: 'connect_failed', message: 'Connecting failed. Please try again.' });
        }
        logActivity(userId, 'mt5_connected', { server, login: String(login) });
        if (isFirstMt5Connect) logActivity(userId, 'trial_started', {});
        // Referral: mail the friend's 20% code (D-081). After the DB write, so
        // app_trial_started_at is there. Never touches the MT5 account.
        if (isFirstMt5Connect) referrals.onTrialStarted(userId).catch(e => console.error('[referral] trial hook failed:', e.message));
        // Trial start (or any MT5 reconnect) is a state change worth invalidating
        // the cache for so the next /status poll sees the fresh values.
        invalidateSubscriptionCache(userId);

        debugLog(`MT5 connected for user ${userId}`);
        res.json({
            success: true,
            message: 'Connecting... it may take a few minutes to fully sync.'
        });

        // Fire-and-forget admin mail for every successful connect: first
        // connect (trial started) and reconnects alike.
        notifyAdminConnect({ userId, ok: true, isFirst: isFirstMt5Connect, server, login: String(login), accountId });
        // Connected: any broker server request this user still had open is done.
        supabase.from('mt5_server_requests')
            .update({ status: 'resolved', notified_at: new Date().toISOString() })
            .eq('user_id', userId.toLowerCase())
            .eq('status', 'pending')
            .then(() => {}, () => {});

    } catch (err) {
        let status = 500;
        let message;
        if (err?.code === 'MT5_BROKER_NOT_SUPPORTED') {
            status = 503;
            message = "We can't connect to this broker server yet. We're adding it now and will let you know as soon as it works.";
            handleUnsupportedServer(userId, server, login).catch(() => {});
        } else if (err?.code === 'MT5_PROVIDER_BUSY') {
            status = 503;
            message = 'The broker connection service is temporarily busy. Please try again in a few minutes.';
        } else {
            console.error(`MT5 connect error for ${userId}:`, err.message);
            message = friendlyMt5ConnectError(err);
        }
        notifyAdminConnect({ userId, ok: false, server, login: String(login), error: err, userMessage: message });
        res.status(status).json({ error: message });
    }
}

// Disconnect MT5 account
app.delete('/connect-mt5/:userId', async (req, res) => {
    const { userId } = req.params;
    const user = userStates[userId];

    if (!user) return res.status(404).json({ error: 'User not found' });
    if (!user.metaApiAccountId) return res.status(400).json({ error: 'No MT5 account connected' });

    try {
        // Undeploy only — keep the MetaAPI account so it can be reused on reconnect
        await undeployMetaApiAccount(user.metaApiAccountId);
        user.mt5Connected = false;
        user.mt5Server = null;
        user.mt5Login = null;
        user.mt5SyncStatus = 'not_connected';
        user.mt5SyncStatusAt = new Date().toISOString();
        // Keep meta_api_account_id, mt5_server, mt5_login in Supabase so reconnect can reuse the account

        console.log(`MT5 disconnected for user ${userId}`);
        logActivity(userId, 'mt5_disconnected', {});
        res.json({ success: true });
    } catch (err) {
        console.error(`MT5 disconnect error for ${userId}:`, err.message);
        res.status(500).json({ error: 'Failed to disconnect MT5 account. Please try again.' });
    }
});


// PUBLIC ROUTE: status polling — called by the iOS app every 5s. UserId is the Keychain UUID
//               (non-guessable). Returns only non-sensitive trade state.
// Loads a user's persisted state from Supabase into the in-memory state.
// Used by /status on first contact and by the startup restore, so both paths
// stay identical.
async function restoreUserFromSupabase(userId, user, localDate) {
    // Two separate queries so a missing column never blocks MT5 restoration.
    const { data: purchase, error: purchaseErr } = await supabase
        .from('purchases')
        .select('meta_api_account_id, mt5_server, mt5_login, max_trades, emergency_tokens_remaining, count_winning_trades, first_setup_complete, last_token_reset, device_token')
        .eq('user_id', userId)
        .maybeSingle();

    if (purchaseErr) {
        console.error(`[status] Supabase query failed for ${userId}:`, purchaseErr.message);
    }

    // No row exists yet, but we no longer auto-create one here.
    // /purchase is now the authoritative path that inserts a purchases
    // row when a real Apple IAP transaction is recorded. Auto-creating
    // from /status was abused by scanners polling random UUIDs, which
    // polluted the purchases table with thousands of empty rows
    // indistinguishable from real users in the Command Center.
    // If purchase is null, the in-memory defaults from initUser stand;
    // they will persist correctly once /purchase or /connect-mt5 runs.

    // The push token used to live in memory only, so after every restart
    // lock pushes silently failed ("No device token") until the app
    // happened to register again.
    if (purchase?.device_token && !user.deviceToken) user.deviceToken = purchase.device_token;

    // Own query (migration 025), same reason as above: a missing column must
    // not block the MT5 restore. null = app build before 2.19.
    if (user.notificationsAllowed === undefined) {
        const { data: notif, error: notifErr } = await supabase
            .from('purchases')
            .select('notifications_allowed')
            .eq('user_id', userId)
            .maybeSingle();
        if (!notifErr && typeof notif?.notifications_allowed === 'boolean') {
            user.notificationsAllowed = notif.notifications_allowed;
        }
    }

    if (purchase?.emergency_tokens_remaining != null) {
        user.emergencyTokens = purchase.emergency_tokens_remaining;
    }

    // A legacy MetaAPI id (D-058) is not restored: the user shows as not
    // connected and the app offers "Connect MT5", which creates a MetaKit
    // account. The id stays in Supabase so the connect flow recognises the
    // same MT5 account and Bart can still look it up.
    if (purchase?.meta_api_account_id && !isLegacyMt5AccountId(purchase.meta_api_account_id)) {
        user.metaApiAccountId = purchase.meta_api_account_id;
        if (purchase.mt5_server) {
            user.mt5Server = purchase.mt5_server;
            user.mt5Login = purchase.mt5_login;
            user.mt5Connected = true;
            // Connecting is the honest state: account is restored but
            // we don't yet know its live MetaAPI status. First poll
            // overwrites with the real value within 15s.
            user.mt5SyncStatus = 'connecting';
            user.mt5SyncStatusAt = new Date().toISOString();
            console.log(`[status] Restored MT5 connection for ${userId}`);
            // Only redeploy for users who still have access. This used
            // to deploy unconditionally, so after every server restart
            // an expired user opening the app got their account
            // redeployed, and the cleanup sweep never undeployed it
            // again because meta_api_undeployed_at was already stamped.
            redeployOnRestoreIfActive(userId, purchase.meta_api_account_id);
        }
    }
    if (purchase?.max_trades) user.maxTrades = purchase.max_trades;
    // F4: Restore countWinningTrades preference from Supabase
    if (purchase?.count_winning_trades != null) user.countWinningTrades = purchase.count_winning_trades;
    // One-shot latch for the initial-setup loophole — survives restarts.
    if (purchase?.first_setup_complete === true) user.firstSetupComplete = true;
    // Restore last_token_reset so the on-activity check has the right
    // anchor and doesn't fire a spurious extra reset after a restart.
    if (purchase?.last_token_reset) user.lastTokenReset = purchase.last_token_reset;
    // Loss-limit mode state (own query, tolerant of missing columns).
    await restoreLossLimitState(userId, user, localDate || getAmsterdamDateStr());

    // Restore today's trade count (separate query — daily_trades columns added later).
    // Amsterdam fallback so the comparison against daily_trades_date is
    // consistent with the polling loop's reset boundary.
    const todayISO = localDate || getAmsterdamDateStr();
    const { data: tradeData } = await supabase
        .from('purchases')
        .select('daily_trades_count, daily_trades_date')
        .eq('user_id', userId)
        .maybeSingle();

    await restoreUnlockCredits(userId, user, todayISO);
    // Count-from moment of today's MT5 connect (own query, tolerant of a missing column).
    try {
        const { data: cf } = await supabase.from('purchases').select('mt5_count_from_at').eq('user_id', userId).maybeSingle();
        if (cf?.mt5_count_from_at) {
            const ms = Date.parse(cf.mt5_count_from_at);
            if (Number.isFinite(ms) && getAmsterdamDateStr(new Date(ms)) === todayISO) {
                user.countFromMs = ms;
                user.countFromDate = todayISO;
            }
        }
    } catch (_) { /* column missing: count the whole day as before */ }

    if (tradeData?.daily_trades_date === todayISO && tradeData?.daily_trades_count > 0) {
        user.tradesCount = tradeData.daily_trades_count;
        user.lastReset = todayISO;
        if (!isLossMode(user) && user.tradesCount >= user.maxTrades) {
            user.isLocked = true;
            user.wasLockedToday = true;
        }
        console.log(`[status] Restored ${tradeData.daily_trades_count} trades for ${userId} (date: ${todayISO})`);
    }
    if (isLossMode(user) && !user.lossUnlockPending
        && lossLimit.isLossLimitReached(lossLimit.limitPnl(user), user.maxDailyLoss)) {
        user.isLocked = true;
        user.wasLockedToday = true;
    }
}

app.get('/status/:userId', statusLimiter, async (req, res) => {
    // Live poll endpoint (iOS hits this every 5s) — never let a client, proxy
    // or CDN cache a response here. No Cache-Control was set before, which
    // let iOS's own URLCache serve a stale body for repeat GETs to the same
    // URL (same userId, no query string), surviving app relaunch and making
    // tradesCount/isLocked look frozen with no visible error.
    res.set('Cache-Control', 'no-store');
    try {
        const { userId } = req.params;
        // Validate before anything is created: an invalid id used to get a
        // userStates entry that was never cleaned up.
        if (!UUID_V4_RE.test(userId)) {
            return res.status(400).json({ error: 'Invalid userId format.' });
        }
        const localDate = sanitizeLocalDate(req.headers['x-local-date']);
        // "New" means no state under any spelling: initUser adopts a state
        // that the startup restore stored in upper case.
        const isNewUser = !userStates[userId]
            && !(typeof userId === 'string' && (userStates[userId.toUpperCase()] || userStates[userId.toLowerCase()]));
        initUser(userId);
        const user = userStates[userId];
        checkDailyReset(user, localDate);
        recordBlockSetup(userId, user, req.headers['x-block-setup']);

        // Engagement (spoor 1): throttled "laatst gezien" + sessie-logging.
        // /status wordt elke 5s gepolld, dus we schrijven last_seen hooguit eens
        // per 5 min, en tellen een nieuwe sessie (app-open) pas na een gat van
        // 30 min zonder polls. UUID-guard houdt scanner-probes uit de log.
        // Any /status call after a lock push means the app is running and will
        // apply the shield itself.
        if (user.lockPushAt && !user.lockAckAt) user.lockAckAt = Date.now();
        // A background wake from a lock push is not a user session: keep it
        // out of last_seen and the app_active log.
        const isBackgroundWake = req.headers['x-background-fetch'] === '1';
        if (UUID_V4_RE.test(userId) && !isBackgroundWake) {
            const _nowMs = Date.now();
            const appVersion = sanitizeAppVersion(req.headers['x-app-version']);
            // Persist at most every 5 min, or at once when the version changed
            // (user just updated the app).
            if (!user._lastSeenPersistMs || _nowMs - user._lastSeenPersistMs > 5 * 60 * 1000
                || (appVersion && appVersion !== user._appVersion)) {
                user._lastSeenPersistMs = _nowMs;
                if (appVersion) user._appVersion = appVersion;
                touchLastSeen(userId, appVersion);
            }
            if (!user._lastSessionMs || _nowMs - user._lastSessionMs > 30 * 60 * 1000) {
                logActivity(userId, 'app_active', {});
            }
            user._lastSessionMs = _nowMs;
        }

        // On first contact or server restart, sync state with Supabase.
        // checkWeeklyTokenReset runs AFTER this block so it sees the correct
        // persisted token count, not the default value from initUser.
        if (isNewUser) {
            // Reject obviously malformed userIds before any work. This keeps
            // the rate limiter accounting honest and avoids hitting Supabase
            // for every scanner probe.
            if (!UUID_V4_RE.test(userId)) {
                return res.status(400).json({ error: 'Invalid userId format.' });
            }
            user._restoring = restoreUserFromSupabase(userId, user, localDate);
            try { await user._restoring; } finally { user._restoring = null; }
        } else if (user._restoring) {
            // Startup restore is still loading this user: wait, so the app
            // never sees factory defaults.
            await user._restoring.catch(() => {});
        }

        // Run weekly reset after Supabase restore so we compare against the real
        // persisted token count, not the initUser default.
        checkWeeklyTokenReset(user, userId);

        // Subscription gate. The iOS app already paywalls locally via
        // hasAccess in StoreKitManager, so this is defense in depth + a
        // clear signal for any client that didn't refresh entitlements yet
        // (e.g. an older app version, or a foregrounding race condition).
        // We deliberately keep this last so user state is loaded and ready
        // the moment the user re-subscribes.
        try {
            const active = await isSubscriptionActive(userId);
            if (!active) {
                return res.status(402).json({
                    error: 'subscription_expired',
                    message: 'Your EmotionLock subscription is no longer active.',
                    subscriptionExpired: true,
                    // Surface mt5Connected so the iOS app knows whether a
                    // reconnect prompt is required after re-subscribing.
                    mt5Connected: user.mt5Connected,
                });
            }
        } catch (e) {
            console.error(`[status] subscription check failed for ${userId}:`, e.message);
            // Fail open: serve the cached state rather than locking out a
            // paying user on a Supabase transient.
        }

        // Trial info — surface enough for the iOS app to render the trial
        // banner and decide between PaywallView and ContentView locally.
        // We pull the freshest state here rather than reading the cached
        // version because trial expiry crosses minute boundaries that the
        // 60s cache could miss.
        const subState = await getSubscriptionState(userId);
        const unlimited = hasUnlimitedAccess(userId);
        const trialActive = unlimited ? false : isAppTrialActive(subState);
        // Unlimited test devices report no trial end, so a Release build's
        // StoreKitManager treats them as pre-trial (hasAccess = true) instead
        // of flipping to the paywall once the real trial date has passed.
        const trialEndsAt = unlimited ? null : subState.appTrialEndsAt;
        let trialDaysRemaining = null;
        if (trialEndsAt) {
            const msLeft = trialEndsAt - Date.now();
            trialDaysRemaining = Math.max(0, Math.ceil(msLeft / (24 * 60 * 60 * 1000)));
        }
        const activationEndsAt = (!unlimited && subState.hasLicense) ? subState.licensePeriodEndsAt : null;
        let activationDaysRemaining = null;
        if (activationEndsAt) {
            const msLeft = activationEndsAt - Date.now();
            activationDaysRemaining = Math.max(0, Math.ceil(msLeft / (24 * 60 * 60 * 1000)));
        }

        res.json({
            tradesCount: user.tradesCount,
            isLocked: user.isLocked,
            emergencyUnlocked: user.emergencyUnlocked,
            emergencyTokens: user.emergencyTokens,
            mt5Connected: user.mt5Connected,
            mt5Server: user.mt5Server ?? null,
            mt5Login: user.mt5Login ?? null,
            // MT5 sync status surfaced so the iOS app can distinguish
            // "we're still syncing, hang on" from "broker link is dropped,
            // tap to reconnect" from "everything is fine". Updated every
            // poll cycle by checkUserTrades. Values:
            //   not_connected | connecting | deploying | synchronizing
            //   | connected | disconnected | undeployed | unknown
            mt5SyncStatus: user.mt5SyncStatus ?? 'not_connected',
            mt5SyncStatusAt: user.mt5SyncStatusAt ?? null,
            maxTrades: user.maxTrades,
            countWinningTrades: user.countWinningTrades ?? false,
            // Next daily reset (midnight Europe/Amsterdam) as an ISO timestamp,
            // so the app can show the unlock moment in the user's own time zone.
            nextResetAt: getNextAmsterdamResetIso(),
            // Loss-limit fields. Only sent to app builds that support loss
            // mode, so older builds keep receiving the exact same response.
            ...(isLossModeAvailable(req, userId) ? lossLimitStatusFields(user) : {}),
            // Explicitly serialize: positionId is internal (used only to
            // aggregate partial closes), never exposed to the client.
            todayDeals: (user.todayDeals ?? []).map(d => ({
                symbol: d.symbol,
                direction: d.direction,
                price: d.price,
                profit: d.profit,
            })),
            // App-level free trial (4 days from first MT5 connect).
            trialActive,
            trialStartedAt: (!unlimited && subState.appTrialStartedAt) ? new Date(subState.appTrialStartedAt).toISOString() : null,
            trialEndsAt: trialEndsAt ? new Date(trialEndsAt).toISOString() : null,
            trialDaysRemaining,
            // Activation month included with the license. Null when the user
            // has no license (or on unlimited test devices).
            activationEndsAt: activationEndsAt ? new Date(activationEndsAt).toISOString() : null,
            activationDaysRemaining,
        });
    } catch (err) {
        console.error(`Status error for ${req.params.userId}:`, err.message);
        res.status(500).json({ error: 'Failed to fetch status. Please try again.' });
    }
});

const settingsSchema = z.object({
    maxTrades: z.number().int().min(1).max(10).optional(),
    // F4: When true, only winning trades (profit > 0) count toward the daily limit.
    countWinningTrades: z.boolean().optional(),
    // Loss-limit mode. limitMode schedules a switch for the next daily reset
    // (applied immediately only during the free initial setup).
    limitMode: z.enum(lossLimit.LIMIT_MODES).optional(),
    maxDailyLoss: z.number()
        .refine(lossLimit.isValidMaxDailyLoss, { message: `maxDailyLoss must be between ${lossLimit.MAX_DAILY_LOSS_MIN} and ${lossLimit.MAX_DAILY_LOSS_MAX} with at most 2 decimals` })
        .optional(),
    // Loss mode only: measure the limit against losing trades only.
    lossLosingOnly: z.boolean().optional(),
});

// Serialized loss-limit state for /status and /settings responses.
function lossLimitStatusFields(user) {
    return {
        limitMode: isLossMode(user) ? 'loss' : 'trades',
        maxDailyLoss: user.maxDailyLoss ?? null,
        dailyNetPnl: user.dailyNetPnl ?? 0,
        // "Only count losing trades": the option, a scheduled off for the
        // next reset, and today's sum of losing trades (<= 0).
        lossLosingOnly: !!user.lossLosingOnly,
        pendingLossLosingOnly: typeof user.pendingLossLosingOnly === 'boolean' ? user.pendingLossLosingOnly : null,
        dailyLosingPnl: user.dailyLosingPnl ?? 0,
        accountCurrency: user.accountCurrency ?? null,
        pendingLimitMode: user.pendingLimitMode ?? null,
        pendingLimitValue: user.pendingLimitValue ?? null,
        lossUnlockPending: !!user.lossUnlockPending,
        // True while a limit change is still the free first setup, so the
        // app can show "free" instead of a token cost.
        freeLimitChange: isFreeInitialLimitSetup(user),
        lossModeAvailable: true,
    };
}

// Free once: the user has never completed a settings change and has not
// traded or been locked today, so a first choice cannot escape anything.
function isFreeInitialLimitSetup(user) {
    return !user.firstSetupComplete
        && !user.isLocked
        && user.tradesCount === 0
        && lossLimit.toCents(user.dailyNetPnl ?? 0) === 0
        && lossLimit.toCents(user.dailyLosingPnl ?? 0) === 0;
}

// Spend one emergency token for a limit change. Returns an error body or null.
function spendLimitChangeToken(userId, user) {
    checkWeeklyTokenReset(user, userId);
    if (user.emergencyTokens <= 0) {
        return {
            error: 'no_tokens',
            message: 'No emergency tokens left. You cannot change your limit.',
            isLocked: user.isLocked,
            emergencyTokens: user.emergencyTokens,
        };
    }
    user.emergencyTokens -= 1;
    user.tokensUsedToday = (user.tokensUsedToday || 0) + 1;
    saveTokensByUserId(userId, user.emergencyTokens).catch(() => {});
    return null;
}

// Mode switch request. Outside the free initial setup a switch is scheduled
// for the next daily reset (free of charge, can never lift today's lock).
// Returns an error body or null. Mutates user.
function applyLimitModeRequest(user, { limitMode, maxTrades, maxDailyLoss }) {
    const current = user.limitMode || lossLimit.DEFAULT_LIMIT_MODE;
    if (limitMode === current) {
        // Same mode as today: cancels any scheduled switch.
        user.pendingLimitMode = null;
        user.pendingLimitValue = null;
        return null;
    }
    const value = limitMode === 'loss' ? maxDailyLoss : (maxTrades ?? user.maxTrades);
    if (limitMode === 'loss' && !lossLimit.isValidMaxDailyLoss(value)) {
        return { error: 'max_daily_loss_required', message: 'Choose a daily loss limit to switch to loss mode.' };
    }
    if (isFreeInitialLimitSetup(user)) {
        user.limitMode = limitMode;
        if (limitMode === 'loss') user.maxDailyLoss = value;
        else user.maxTrades = value;
        user.pendingLimitMode = null;
        user.pendingLimitValue = null;
        user.firstSetupComplete = true;
        return null;
    }
    user.pendingLimitMode = limitMode;
    user.pendingLimitValue = value;
    return null;
}

// Change of the loss amount itself. Same rules as a maxTrades change: one
// token up or down (free during initial setup), then re-evaluate the lock.
// Returns an error body or null. Mutates user.
function applyMaxDailyLossChange(userId, user, maxDailyLoss) {
    if ((user.limitMode || lossLimit.DEFAULT_LIMIT_MODE) !== 'loss') {
        // Not in loss mode yet: only allowed to adjust a scheduled switch.
        if (user.pendingLimitMode === 'loss') {
            user.pendingLimitValue = maxDailyLoss;
            return null;
        }
        return { error: 'wrong_mode', message: 'Switch to loss mode before setting a loss limit.' };
    }
    if (maxDailyLoss === user.maxDailyLoss) return null;
    if (!isFreeInitialLimitSetup(user)) {
        const tokenError = spendLimitChangeToken(userId, user);
        if (tokenError) return tokenError;
    }
    const wasLocked = user.isLocked;
    user.maxDailyLoss = maxDailyLoss;
    user.firstSetupComplete = true;
    if (lossLimit.isLossLimitReached(lossLimit.limitPnl(user), user.maxDailyLoss)) {
        user.isLocked = true;
        user.wasLockedToday = true;
        user.emergencyUnlocked = false;
    } else if (wasLocked) {
        user.isLocked = false;
        user.emergencyUnlocked = true;
        user.lossUnlockPending = false;
    }
    return null;
}

// "Only count losing trades" toggle. On is stricter and applies now (and may
// lock right away); off waits for the daily reset (see lossLimit.js).
// Returns an error body or null. Mutates user.
function applyLosingOnlyChange(user, value) {
    if ((user.limitMode || lossLimit.DEFAULT_LIMIT_MODE) !== 'loss') {
        return { error: 'wrong_mode', message: 'This option is only available with a daily loss limit.' };
    }
    lossLimit.applyLosingOnlyRequest(user, value, { freeSetup: isFreeInitialLimitSetup(user) });
    if (user.lossLosingOnly && !user.isLocked && !user.lossUnlockPending
        && lossLimit.isLossLimitReached(lossLimit.limitPnl(user), user.maxDailyLoss)) {
        user.isLocked = true;
        user.wasLockedToday = true;
        user.emergencyUnlocked = false;
    }
    return null;
}

// /settings branch for requests that carry limitMode and/or maxDailyLoss.
// A plain maxTrades change in trade mode keeps using the original handler.
function handleLossModeSettings(userId, user, body, res) {
    const { limitMode, maxTrades, maxDailyLoss, countWinningTrades, lossLosingOnly } = body;
    const modeBefore = user.limitMode || lossLimit.DEFAULT_LIMIT_MODE;
    if (limitMode !== undefined) {
        const err = applyLimitModeRequest(user, { limitMode, maxTrades, maxDailyLoss });
        if (err) return res.status(400).json(err);
    }
    // maxDailyLoss already consumed as the value of a switch made or scheduled
    // in this same request; otherwise it is a change of the current amount.
    const consumedBySwitch = limitMode === 'loss' && modeBefore !== 'loss';
    if (maxDailyLoss !== undefined && !consumedBySwitch) {
        const err = applyMaxDailyLossChange(userId, user, maxDailyLoss);
        if (err) return res.status(400).json(err);
    }
    if (lossLosingOnly !== undefined) {
        const wasLocked = user.isLocked;
        const err = applyLosingOnlyChange(user, lossLosingOnly);
        if (err) return res.status(400).json(err);
        if (!wasLocked && user.isLocked) {
            sendLockPush(user, `You've reached your daily loss limit of ${lossLimit.formatMoney(user.maxDailyLoss, user.accountCurrency)}. ${LOCK_PUSH_SUFFIX}`).catch(() => {});
        }
    }
    if (countWinningTrades !== undefined) user.countWinningTrades = countWinningTrades;

    saveLimitSettings(userId, user).catch(() => {});
    supabase.from('purchases').update({
        max_trades: user.maxTrades,
        count_winning_trades: user.countWinningTrades,
        first_setup_complete: user.firstSetupComplete,
    }).eq('user_id', userId).then(() => {}).catch(() => {});
    logActivity(userId, 'limit_settings_changed', {
        limitMode: user.limitMode, maxDailyLoss: user.maxDailyLoss, pendingLimitMode: user.pendingLimitMode,
        lossLosingOnly: !!user.lossLosingOnly, pendingLossLosingOnly: user.pendingLossLosingOnly ?? null,
    });

    return res.json({
        success: true,
        maxTrades: user.maxTrades,
        isLocked: user.isLocked,
        emergencyTokens: user.emergencyTokens,
        emergencyUnlocked: user.emergencyUnlocked,
        countWinningTrades: user.countWinningTrades,
        tradesCount: user.tradesCount,
        ...lossLimitStatusFields(user),
    });
}

// PUBLIC ROUTE: user settings — called by iOS app. UserId is the Keychain UUID (non-guessable).
app.post('/settings/:userId', settingsLimiter, async (req, res) => {
    try {
        const { userId } = req.params;
        if (!UUID_V4_RE.test(userId)) {
            return res.status(400).json({ error: 'Invalid userId format.' });
        }

        const parsed = settingsSchema.safeParse(req.body);
        if (!parsed.success) {
            return res.status(400).json({ error: 'Invalid input.', details: parsed.error.issues.map(i => i.message) });
        }
        const { maxTrades, countWinningTrades, limitMode, maxDailyLoss } = parsed.data;

        // Restore from Supabase first. Without this, a settings call as the
        // first request after a restart worked on factory defaults: a free
        // limit change (looked like initial setup) and tokens reset to 2.
        const user = await ensureUserLoaded(userId);

        // Loss-limit mode requests are only accepted from supporting app
        // builds while the feature flag is on for this user.
        const wantsLossFeature = limitMode !== undefined || maxDailyLoss !== undefined
            || parsed.data.lossLosingOnly !== undefined;
        if (wantsLossFeature) {
            if (!isLossModeAvailable(req, userId)) {
                return res.status(403).json({ error: 'loss_mode_unavailable', message: 'This setting is not available yet.' });
            }
            return handleLossModeSettings(userId, user, parsed.data, res);
        }
        if (maxTrades !== undefined && isLossMode(user)) {
            return res.status(400).json({ error: 'wrong_mode', message: 'Your limit is a daily loss amount, not a number of trades.' });
        }

        if (maxTrades !== undefined && maxTrades !== user.maxTrades) {
            // Initial setup: free ONLY once per user, when the backend still
            // has the factory default (1) AND the user has not yet completed
            // their first setup (firstSetupComplete=false). The previous
            // condition (maxTrades===1 && tradesCount===0 && tokens===2) was
            // exploitable: every Monday after the Sunday token reset, a user
            // whose limit happened to be 1 (and who hadn't traded yet that
            // day) could change their limit for free. The firstSetupComplete
            // flag is a one-shot latch persisted to Supabase so the loophole
            // closes the moment the user makes their first real settings call.
            const isInitialSetup = !user.firstSetupComplete
                && user.maxTrades === 1
                && user.tradesCount === 0
                && user.emergencyTokens === DEFAULT_TOKENS;

            if (!isInitialSetup) {
                // Any other change to the trade limit costs 1 emergency token — up or down.
                // This prevents gaming the system by quietly lowering the limit mid-day.
                checkWeeklyTokenReset(user, userId);
                if (user.emergencyTokens <= 0) {
                    return res.status(400).json({
                        error: 'no_tokens',
                        message: 'No emergency tokens left. You cannot change your trade limit.',
                        isLocked: user.isLocked,
                        emergencyTokens: user.emergencyTokens,
                    });
                }
                user.emergencyTokens -= 1;
                user.tokensUsedToday = (user.tokensUsedToday || 0) + 1;
                saveTokensByUserId(userId, user.emergencyTokens).catch(() => {});
            }

            const wasLocked = user.isLocked;
            user.maxTrades = maxTrades;

            // One-shot latch: any successful maxTrades change closes the
            // initial-setup loophole permanently. Persisted to Supabase
            // below so a server restart can't re-open it.
            user.firstSetupComplete = true;

            // Re-evaluate lock state after the change
            if (user.tradesCount >= user.maxTrades) {
                user.isLocked = true;
                user.wasLockedToday = true;
                user.emergencyUnlocked = false;
            } else if (wasLocked) {
                // Limit raised high enough to lift the lock
                user.isLocked = false;
                user.emergencyUnlocked = true;
            }
            debugLog(`User ${userId}: maxTrades changed to ${maxTrades}, token used. Tokens left: ${user.emergencyTokens}`);
        }

        // F4: countWinningTrades toggle — free to change, no token cost.
        if (countWinningTrades !== undefined && countWinningTrades !== user.countWinningTrades) {
            user.countWinningTrades = countWinningTrades;
            debugLog(`User ${userId}: countWinningTrades set to ${countWinningTrades}`);
        }

        // Persist settings to Supabase so they survive server restarts.
        // first_setup_complete is included so the initial-setup loophole
        // stays closed across restarts.
        supabase.from('purchases').update({
            max_trades: user.maxTrades,
            count_winning_trades: user.countWinningTrades,
            first_setup_complete: user.firstSetupComplete,
        }).eq('user_id', userId).then(() => {}).catch(() => {});

        res.json({
            success: true,
            maxTrades: user.maxTrades,
            isLocked: user.isLocked,
            emergencyTokens: user.emergencyTokens,
            emergencyUnlocked: user.emergencyUnlocked,
            countWinningTrades: user.countWinningTrades,
        });
    } catch (err) {
        console.error(`Settings error for ${req.params.userId}:`, err.message);
        res.status(500).json({ error: 'Failed to update settings.' });
    }
});

// PUBLIC ROUTE: emergency unlock — rate-limited to 5/hour per IP. UserId is the Keychain UUID.
app.post('/unlock/:userId', unlockLimiter, async (req, res) => {
    try {
        const { userId } = req.params;
        if (!UUID_V4_RE.test(userId)) {
            return res.status(400).json({ error: 'Invalid userId format.' });
        }
        if (!userStates[userId]) {
            return res.status(404).json({ error: 'User not found. Open the app first.' });
        }
        const user = userStates[userId];
        // A startup restore may still be loading the real token count.
        if (user._restoring) await user._restoring.catch(() => {});
        checkWeeklyTokenReset(user, userId);
        // Guard: do not burn a token when the user is not locked. The UI
        // already filters this out, but a race condition between status poll
        // and a fresh trade close could let the call through and silently
        // cost the user a token for nothing.
        if (!user.isLocked) {
            return res.status(400).json({
                error: 'not_locked',
                message: 'You are not currently locked. No token has been used.',
                isLocked: false,
                tradesCount: user.tradesCount,
                emergencyTokens: user.emergencyTokens,
            });
        }
        if (user.emergencyTokens <= 0) {
            return res.status(400).json({ error: 'No tokens available' });
        }
        const lossMode = isLossMode(user);
        if (lossMode) {
            // One extra trade: the lock comes back only after the next close.
            user.lossUnlockPending = true;
            saveDailyPnl(userId, user).catch(() => {});
        } else {
            user.tradesCount = Math.max(0, user.tradesCount - 1);
            user.unlockCredits = (user.unlockCredits || 0) + 1;
            // Persist both, so a restart does not bring the lock back.
            saveDailyTrades(userId, user.tradesCount, user.lastReset).catch(() => {});
            saveUnlockCredits(userId, user.unlockCredits, user.lastReset).catch(() => {});
        }
        user.isLocked = false;
        user.emergencyTokens -= 1;
        user.tokensUsedToday = (user.tokensUsedToday || 0) + 1;
        // Persist new token count to Supabase so server restarts don't reset it
        await saveTokensByUserId(userId, user.emergencyTokens);
        debugLog(`User ${userId}: emergency unlock. tradesCount: ${user.tradesCount}, tokens left: ${user.emergencyTokens}`);
        res.json({
            success: true, isLocked: false, tradesCount: user.tradesCount, emergencyTokens: user.emergencyTokens,
            ...(lossMode ? { lossUnlockPending: true, dailyNetPnl: user.dailyNetPnl } : {}),
        });
    } catch (err) {
        console.error(`Unlock error for ${req.params.userId}:`, err.message);
        res.status(500).json({ error: 'Failed to process unlock. Please try again.' });
    }
});

// PUBLIC ROUTE: device token registration — called on app launch. UserId is the Keychain UUID.
const registerDeviceSchema = z.object({
    // APNs device tokens arrive hex encoded (64 chars today, Apple allows longer).
    deviceToken: z.string().min(32).max(200).regex(/^[0-9a-fA-F]+$/),
    // From iOS 2.19 the app registers for a token also without notification
    // permission (background lock push), so it reports the permission state.
    // Absent on older builds: there a token still implies permission.
    notificationsAllowed: z.boolean().optional(),
});

app.post('/register-device/:userId', registerDeviceLimiter, async (req, res) => {
    const { userId } = req.params;
    if (!UUID_V4_RE.test(userId)) {
        return res.status(400).json({ error: 'Invalid userId format.' });
    }
    const parsed = registerDeviceSchema.safeParse(req.body ?? {});
    if (!parsed.success) return res.status(400).json({ error: 'Valid deviceToken required' });
    const { deviceToken, notificationsAllowed } = parsed.data;
    initUser(userId);
    userStates[userId].deviceToken = deviceToken;
    if (notificationsAllowed !== undefined) userStates[userId].notificationsAllowed = notificationsAllowed;
    console.log(`User ${userId}: device token registered`);

    // Persist the token to Supabase. Without this, the trial-expiry push
    // scheduler can't reach users after a Railway restart wipes userStates.
    // We do this as a best-effort write — a Supabase glitch should not
    // break the iOS app's device registration flow.
    try {
        await supabase.from('purchases').upsert({
            user_id: userId,
            device_token: deviceToken,
        }, { onConflict: 'user_id' });
    } catch (err) {
        console.error(`[register-device] Failed to persist token for ${userId}:`, err.message);
    }
    // Separate write (migration 025), so a missing column can never stop the
    // token itself from being stored.
    if (notificationsAllowed !== undefined) {
        const { error: notifErr } = await supabase.from('purchases')
            .update({ notifications_allowed: notificationsAllowed })
            .eq('user_id', userId);
        if (notifErr) console.error(`[register-device] notifications_allowed write failed for ${userId.slice(0, 8)}:`, notifErr.message);
    }
    res.json({ success: true });
});

// Token purchases removed — emergency tokens are free (2 per week, included with subscription)
app.post('/add-tokens-iap/:userId', (req, res) => {
    res.status(410).json({ error: 'Token purchases are no longer available.' });
});

// Admin: inspect live user state (trade counting debug)
app.get('/admin/user-state/:userId', async (req, res) => {
    const adminKey = req.headers['x-admin-key'];
    if (!isValidAdminKey(adminKey)) return res.status(401).json({ error: 'Unauthorized' });

    const { userId } = req.params;
    const user = userStates[userId];
    if (!user) return res.json({ exists: false, knownUsers: Object.keys(userStates).map(k => k.slice(0, 8)) });

    // Also fetch live MetaAPI account info
    let accountInfo = null;
    if (user.metaApiAccountId) {
        accountInfo = await getMetaApiAccountInfo(user.metaApiAccountId).catch(() => null);
    }

    res.json({
        exists: true,
        mt5Connected: user.mt5Connected,
        metaApiAccountId: user.metaApiAccountId,
        mt5Region: user.mt5Region,
        mt5Server: user.mt5Server,
        mt5Login: user.mt5Login,
        mt5SyncStatus: user.mt5SyncStatus,
        mt5SyncStatusAt: user.mt5SyncStatusAt,
        lastRedeployAttempt: user.lastRedeployAttempt ? new Date(user.lastRedeployAttempt).toISOString() : null,
        tradesCount: user.tradesCount,
        maxTrades: user.maxTrades,
        isLocked: user.isLocked,
        lastDealCheck: user.lastDealCheck,
        limitMode: user.limitMode,
        effectiveLimitMode: isLossMode(user) ? 'loss' : 'trades',
        maxDailyLoss: user.maxDailyLoss,
        dailyNetPnl: user.dailyNetPnl,
        dailyLosingPnl: user.dailyLosingPnl,
        lossLosingOnly: !!user.lossLosingOnly,
        accountCurrency: user.accountCurrency,
        pendingLimitMode: user.pendingLimitMode,
        pendingLimitValue: user.pendingLimitValue,
        lossUnlockPending: user.lossUnlockPending,
        processedDealIds: [...(user.processedDealIds || [])],
        processedPositionIds: [...(user.processedPositionIds || [])],
        metaApiAccountInfo: accountInfo ? {
            state: accountInfo.state,
            connectionStatus: accountInfo.connectionStatus,
            region: accountInfo.region,
        } : null,
    });
});

// Admin: manually trigger trade check for a user
app.post('/admin/check-trades/:userId', async (req, res) => {
    const adminKey = req.headers['x-admin-key'];
    if (!isValidAdminKey(adminKey)) return res.status(401).json({ error: 'Unauthorized' });

    const { userId } = req.params;
    if (!userStates[userId]) return res.status(404).json({ error: 'User not in memory' });

    await checkUserTrades(userId);
    const user = userStates[userId];
    res.json({ tradesCount: user.tradesCount, isLocked: user.isLocked, lastDealCheck: user.lastDealCheck });
});

// Admin: generate (or register) license code (called by website after purchase)
// Note: license codes are stored in Supabase purchases table — this endpoint is kept
// for backward compatibility but the website handles Supabase insertion directly.
app.post('/admin/generate-code', async (req, res) => {
    const adminKey = req.headers['x-admin-key'];
    if (!isValidAdminKey(adminKey)) {
        return res.status(401).json({ error: 'Unauthorized' });
    }
    // Accept a custom code from the website, or generate one
    let code = req.body && req.body.code;
    if (!code) {
        const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
        // crypto.randomInt instead of Math.random: license codes are credentials.
        const rand = (n) => Array.from({ length: n }, () => chars[crypto.randomInt(chars.length)]).join('');
        code = `EL-${rand(4)}-${rand(4)}`;
    }

    // Also insert into Supabase in case the website didn't handle it
    const { error } = await supabase.from('purchases').upsert(
        { license_code: code, emergency_tokens_remaining: DEFAULT_TOKENS },
        { onConflict: 'license_code', ignoreDuplicates: true }
    );
    if (error) console.log('Supabase upsert warning:', error.message);

    console.log(`License code registered: ${code}`);
    res.json({ success: true, code });
});

// Admin: add emergency tokens to a license — kept for backward compat but token purchases
// are no longer available (F2: removed licenseCodes dead code that caused ReferenceError crashes).
app.post('/admin/add-tokens/:licenseCode', (req, res) => {
    const adminKey = req.headers['x-admin-key'];
    if (!isValidAdminKey(adminKey)) {
        return res.status(401).json({ error: 'Unauthorized' });
    }
    // Token purchases are removed. Emergency tokens are free (2/week with subscription).
    res.status(410).json({ error: 'Token purchases are no longer available.' });
});

// Admin: list active in-memory user states (UUIDs + key fields, no passwords)
app.get('/admin/user-states', (req, res) => {
    const adminKey = req.headers['x-admin-key'];
    if (!isValidAdminKey(adminKey)) return res.status(401).json({ error: 'Unauthorized' });

    const states = Object.entries(userStates).map(([id, u]) => ({
        userId: id,
        mt5Connected: u.mt5Connected,
        mt5Server: u.mt5Server,
        mt5Login: u.mt5Login,
        tradesCount: u.tradesCount,
        maxTrades: u.maxTrades,
        isLocked: u.isLocked,
        emergencyTokens: u.emergencyTokens,
        lastReset: u.lastReset,
        limitMode: u.limitMode,
        maxDailyLoss: u.maxDailyLoss,
        dailyNetPnl: u.dailyNetPnl,
        dailyLosingPnl: u.dailyLosingPnl,
        lossLosingOnly: !!u.lossLosingOnly,
        accountCurrency: u.accountCurrency,
    }));
    res.json({ count: states.length, users: states });
});

// Admin: patch tokens and/or maxTrades for a UUID directly in Supabase + memory
app.post('/admin/fix-user/:userId', async (req, res) => {
    const adminKey = req.headers['x-admin-key'];
    if (!isValidAdminKey(adminKey)) return res.status(401).json({ error: 'Unauthorized' });

    const { userId } = req.params;
    const { tokens, maxTrades } = req.body;

    const updates = {};
    if (tokens !== undefined) updates.emergency_tokens_remaining = tokens;
    if (maxTrades !== undefined) updates.max_trades = maxTrades;

    if (Object.keys(updates).length === 0) {
        return res.status(400).json({ error: 'Provide at least one of: tokens, maxTrades' });
    }

    const { error } = await supabase.from('purchases').update(updates).eq('user_id', userId);
    if (error) return res.status(500).json({ error: error.message });

    // Also patch in-memory state if user is active
    if (userStates[userId]) {
        if (tokens !== undefined) userStates[userId].emergencyTokens = tokens;
        if (maxTrades !== undefined) userStates[userId].maxTrades = maxTrades;
    }

    res.json({ success: true, userId, applied: updates });
});

// Admin: send a push notification to one or more users, from the Command
// Center Push tab. The website resolves *which* userIds to target (individual
// pick, or a Users-tab filter applied client-side) — this endpoint only knows
// how to look up device tokens and send. Device tokens never leave the
// backend: the response reports per-user status only.
// Cap kept well under the global express.json 10kb body limit (see "F9"
// above): ~150 UUID userIds plus title/body comfortably fits under 10kb.
// Revisit both together if the body limit ever changes.
// Fixed set of in-app destinations a tap can jump to — matches the sheets
// ContentView already knows how to present (showSettings/showStats/
// showMT5Connect). 'none' means "just open the app", the default.
const PUSH_DEEP_LINKS = ['none', 'settings', 'stats', 'mt5_connect'];

const sendPushSchema = z.object({
    userIds: z.array(z.string().trim().min(1)).min(1).max(150),
    title: z.string().trim().min(1).max(100),
    body: z.string().trim().min(1).max(200),
    // Descriptive label only (e.g. 'individual', 'trial_active', 'all_push_enabled'),
    // stored for the history view — not used to re-resolve the audience.
    segment: z.string().trim().max(100).optional(),
    sentBy: z.string().trim().max(200).optional(),
    deepLink: z.enum(PUSH_DEEP_LINKS).optional().default('none'),
});

app.post('/admin/send-push', async (req, res) => {
    const adminKey = req.headers['x-admin-key'];
    if (!isValidAdminKey(adminKey)) return res.status(401).json({ error: 'Unauthorized' });

    const parsed = sendPushSchema.safeParse(req.body);
    if (!parsed.success) {
        return res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    }
    const { title, body, segment, sentBy, deepLink } = parsed.data;
    // Dedupe while preserving order (a filter + manual add could overlap).
    const userIds = [...new Set(parsed.data.userIds)];

    if (!apnProvider) {
        return res.status(503).json({ error: 'Push notifications are not configured on the server.' });
    }

    // Generated up front (rather than letting Postgres default it on insert)
    // because every notification's payload needs to carry this id *before*
    // any device receives it — that's how a later tap in /push-opened gets
    // attributed back to this specific send. The row is inserted now as a
    // placeholder and updated with final counts once sending finishes.
    const pushSendId = crypto.randomUUID();
    const { error: insertErr } = await supabase.from('push_sends').insert({
        id: pushSendId,
        title,
        body,
        segment: segment || null,
        deep_link: deepLink,
        recipient_count: userIds.length,
        success_count: 0,
        failed_count: 0,
        skipped_count: 0,
        recipients: [],
        sent_by: sentBy || null,
    });
    if (insertErr) {
        console.error('[send-push] Failed to create send record:', insertErr.message);
        return res.status(500).json({ error: 'Failed to start the send.' });
    }

    try {
        // Fetch device tokens for the whole table once rather than per-user —
        // the table is small and user_id casing differs across sources (profiles
        // uppercase, purchases lowercase, see other routes), so an exact .in()
        // match against purchases.user_id can silently miss rows. Building a
        // lowercased lookup map here matches the pattern used elsewhere in this
        // file (e.g. the trial-push scheduler) instead of trusting exact casing.
        const { data: rows, error: fetchErr } = await supabase.from('purchases').select('user_id, device_token');
        if (fetchErr) {
            console.error('[send-push] Failed to fetch device tokens:', fetchErr.message);
            return res.status(500).json({ error: 'Failed to look up recipients.' });
        }
        const tokenByUserId = new Map();
        for (const row of rows || []) {
            if (row.user_id) tokenByUserId.set(String(row.user_id).toLowerCase(), row.device_token || null);
        }
        // iOS 2.19+ has a token also without notification permission; such a
        // push would show as sent but never appear. Best-effort (migration 025).
        const notificationsOff = new Set();
        const { data: notifRows, error: notifErr } = await supabase.from('purchases').select('user_id, notifications_allowed');
        if (notifErr) console.error('[send-push] notifications_allowed lookup failed:', notifErr.message);
        for (const row of notifRows || []) {
            if (row.user_id && row.notifications_allowed === false) notificationsOff.add(String(row.user_id).toLowerCase());
        }

        // Sequential on purpose: current user counts are small (tens, not
        // thousands). If the user base grows a lot, batch these with
        // Promise.all in chunks instead of sending one-by-one.
        const recipients = [];
        let successCount = 0, failedCount = 0, skippedCount = 0;
        for (const userId of userIds) {
            const token = tokenByUserId.get(userId.toLowerCase());
            if (!token) {
                skippedCount++;
                recipients.push({ user_id: userId, status: 'skipped', error: 'No device token' });
                continue;
            }
            if (notificationsOff.has(userId.toLowerCase())) {
                skippedCount++;
                recipients.push({ user_id: userId, status: 'skipped', error: 'Notifications off' });
                continue;
            }
            const result = await sendPushNotification(token, title, body, { pushSendId, deepLink });
            if (result.ok) {
                successCount++;
                recipients.push({ user_id: userId, status: 'sent' });
            } else {
                failedCount++;
                recipients.push({ user_id: userId, status: 'failed', error: result.error });
            }
        }

        const { error: updateErr } = await supabase.from('push_sends').update({
            success_count: successCount,
            failed_count: failedCount,
            skipped_count: skippedCount,
            recipients,
        }).eq('id', pushSendId);
        if (updateErr) console.error('[send-push] Failed to finalize send record:', updateErr.message);

        console.log(`[send-push] "${title}" -> ${userIds.length} recipients: ${successCount} sent, ${failedCount} failed, ${skippedCount} skipped`);
        res.json({
            success: true,
            recipientCount: userIds.length,
            successCount,
            failedCount,
            skippedCount,
        });
    } catch (err) {
        console.error('[send-push] Unexpected error:', err.message);
        res.status(500).json({ error: 'Failed to send push notifications.' });
    }
});

// PUBLIC ROUTE: called by the iOS app when a user taps a push notification
// (userNotificationCenter(_:didReceive:) in AppDelegate). No admin key here —
// this comes from the user's own phone, not Command Center — so it's
// rate-limited like the other public write endpoints instead. Records at most
// one open per (pushSendId, userId) via the unique index; repeated taps on
// the same notification are silently ignored rather than erroring.
const pushOpenedLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 30,
    standardHeaders: true,
    legacyHeaders: false,
});
const pushOpenedSchema = z.object({
    pushSendId: z.string().uuid(),
    userId: z.string().trim().min(1).max(100),
});
app.post('/push-opened', pushOpenedLimiter, async (req, res) => {
    const parsed = pushOpenedSchema.safeParse(req.body);
    if (!parsed.success) {
        return res.status(400).json({ error: 'Invalid request' });
    }
    const { pushSendId } = parsed.data;
    // Lowercased so opens match one row per user regardless of casing (profiles
    // store uppercase ids, purchases lowercase). The plain unique index on
    // (push_send_id, user_id) is the ON CONFLICT arbiter; the older
    // lower(user_id) expression index could never match it, which made every
    // open fail with 42P10 until 2026-10-30.
    const userId = parsed.data.userId.toLowerCase();
    const { error } = await supabase.from('push_opens').upsert(
        { push_send_id: pushSendId, user_id: userId },
        { onConflict: 'push_send_id,user_id', ignoreDuplicates: true }
    );
    if (error) {
        console.error('[push-opened] Failed to record open:', error.message);
        return res.status(500).json({ error: 'Failed to record open.' });
    }
    res.json({ success: true });
});

// Reset operational state after a fresh install / re-onboarding.
// Called by the iOS app the first time the user completes onboarding after a
// (re)install. The Keychain userId survives app deletion (by design, for
// license recovery), which means a re-installer would otherwise inherit stale
// MT5 connections, tradesCount and maxTrades from their previous session.
//
// This endpoint resets only OPERATIONAL state. License and subscription rows
// in Supabase are intentionally left untouched so existing entitlements
// (mt5license + monthly) keep working without a restore flow.
const historyLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 120,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests. Please try again later.' },
});

const historyQuerySchema = z.object({
    days: z.coerce.number().int().min(1).max(90).optional(),
});

// PUBLIC ROUTE: daily history for the Stats screen. Same credential model as
// /status (the non-guessable Keychain UUID), read-only, only this user's rows.
app.get('/history/:userId', historyLimiter, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        const { userId } = req.params;
        if (!UUID_V4_RE.test(userId)) {
            return res.status(400).json({ error: 'Invalid userId format.' });
        }
        const parsed = historyQuerySchema.safeParse(req.query);
        if (!parsed.success) {
            return res.status(400).json({ error: 'Invalid input.' });
        }
        const days = parsed.data.days ?? 30;
        const since = new Date(getAmsterdamDateStr() + 'T12:00:00Z');
        since.setUTCDate(since.getUTCDate() - days);
        const { data, error } = await supabase
            .from('daily_summaries')
            .select('day, limit_mode, trades_count, max_trades, net_pnl, max_daily_loss, was_locked, tokens_used')
            .eq('user_id', userId.toLowerCase())
            .gte('day', since.toISOString().slice(0, 10))
            .order('day', { ascending: false });
        if (error) {
            console.error(`[history] read failed for ${userId.slice(0, 8)}:`, error.message);
            return res.status(500).json({ error: 'Failed to load history.' });
        }
        res.json({
            days: (data ?? []).map(r => ({
                day: r.day,
                limitMode: r.limit_mode,
                tradesCount: r.trades_count,
                maxTrades: r.max_trades,
                netPnl: r.net_pnl,
                maxDailyLoss: r.max_daily_loss,
                wasLocked: r.was_locked,
                tokensUsed: r.tokens_used,
            })),
        });
    } catch (err) {
        console.error(`History error for ${req.params.userId}:`, err.message);
        res.status(500).json({ error: 'Failed to load history.' });
    }
});

app.post('/reset-after-onboarding/:userId', async (req, res) => {
    const { userId } = req.params;
    if (!userId || !UUID_V4_RE.test(userId)) return res.status(400).json({ error: 'Invalid userId format.' });

    // F1: Require the caller to echo the userId in the request body.
    // This proves possession of the userId at both the URL and body level,
    // preventing passive observers who only see the path from triggering a reset.
    const { confirm } = req.body ?? {};
    if (!confirm || confirm !== userId) {
        return res.status(403).json({ error: 'Forbidden: confirm field must match userId.' });
    }

    const rawMax = req.body?.maxTrades;
    const maxTrades = Number.isInteger(rawMax) ? rawMax : parseInt(rawMax, 10);
    if (!Number.isFinite(maxTrades) || maxTrades < 1 || maxTrades > 50) {
        return res.status(400).json({ error: 'maxTrades must be an integer between 1 and 50' });
    }

    try {
        // Reinstall guard. The Keychain userId survives an app reinstall (and
        // Settings > Reset App), so this endpoint also runs for people who have
        // used EmotionLock before. Emergency tokens, today's trade count and an
        // active lock must survive it: otherwise deleting and reinstalling the
        // app would hand out 2 fresh tokens and lift today's lock, which the
        // Gebruiksstructuur forbids (tokens only reset Sunday 22:00, locks only
        // at midnight Europe/Amsterdam). A first install has no prior state and
        // gets the defaults.
        // Behind REINSTALL_GUARD_* (see top of file); with the flag off the
        // endpoint keeps its previous behaviour for every user.
        const guardOn = isReinstallGuardOn(userId);
        const existing = userStates[userId];
        const today = getAmsterdamDateStr();
        const prior = guardOn
            ? (await supabase
                .from('purchases')
                .select('meta_api_account_id, emergency_tokens_remaining, last_token_reset, daily_trades_count, daily_trades_date, max_trades')
                .eq('user_id', userId)
                .maybeSingle()).data
            : null;
        const sameDay = !!existing && existing.lastReset === today;
        const keptTokens = existing ? existing.emergencyTokens : prior?.emergency_tokens_remaining;
        const keptTokenReset = existing?.lastTokenReset ?? prior?.last_token_reset ?? null;
        const keptTradesToday = sameDay
            ? existing.tradesCount
            : (prior?.daily_trades_date === today ? (prior.daily_trades_count ?? 0) : 0);
        const previousMax = existing?.maxTrades ?? prior?.max_trades ?? null;
        const keptLock = sameDay
            ? existing.isLocked
            : (previousMax != null && keptTradesToday > 0 && keptTradesToday >= previousMax);
        const keptTokensUsed = sameDay ? (existing.tokensUsedToday || 0) : 0;

        // 1) Tear down any existing MetaAPI account so we don't pay for an
        //    orphan. Use full delete (not just undeploy) since the user is
        //    starting fresh and may pick a different broker. After a server
        //    restart the in-memory state is gone, so fall back to the id that
        //    is persisted in Supabase; otherwise that account kept billing.
        let oldMetaApiId = existing?.metaApiAccountId ?? (guardOn ? prior?.meta_api_account_id : null) ?? null;
        if (!oldMetaApiId) {
            // Guard off and nothing in memory (e.g. after a server restart):
            // still look up the persisted id, otherwise clearing the row below
            // leaves that account running unlinked.
            try {
                const { data: linkRow } = await supabase
                    .from('purchases')
                    .select('meta_api_account_id')
                    .eq('user_id', userId)
                    .maybeSingle();
                oldMetaApiId = linkRow?.meta_api_account_id ?? null;
            } catch (e) {
                console.log(`MT5 cleanup lookup on reset for ${userId}:`, e.message);
            }
        }
        if (existing) {
            // Stop the poller from touching the old account before we tear it
            // down. It used to see UNDEPLOYED mid-reset and deploy it again.
            existing.mt5Connected = false;
            existing.metaApiAccountId = null;
        }
        if (oldMetaApiId) {
            try {
                await undeployAndDeleteMetaApiAccount(oldMetaApiId);
                console.log(`[reset] Deleted MetaKit account ${oldMetaApiId} for ${userId.slice(0, 8)}`);
            } catch (e) {
                // The hourly orphan sweep undeploys it if it is still running.
                console.log(`MT5 cleanup on reset for ${userId}:`, e.message);
            }
        }

        // 2) Reset in-memory state. Re-init via initUser so we get the same
        //    shape any other endpoint expects, then restore what must survive
        //    and overwrite the user-supplied fields.
        delete userStates[userId];
        initUser(userId);
        const user = userStates[userId];
        user.maxTrades = maxTrades;
        if (guardOn) {
            user.emergencyTokens = Number.isInteger(keptTokens)
                ? Math.max(0, Math.min(DEFAULT_TOKENS, keptTokens))
                : DEFAULT_TOKENS;
            user.lastTokenReset = keptTokenReset || new Date().toISOString();
            user.tradesCount = keptTradesToday;
            user.isLocked = !!keptLock;
            user.wasLockedToday = !!keptLock;
            user.tokensUsedToday = keptTokensUsed;
            // A Sunday 22:00 token reset that came due in the meantime still applies.
            checkWeeklyTokenReset(user, userId);
        } else {
            user.emergencyTokens = DEFAULT_TOKENS;
            user.lastTokenReset = new Date().toISOString();
        }
        // Onboarding choice of limit mode. A loss choice from a build or user
        // without loss mode is ignored (trade mode) so onboarding never fails.
        const wantsLoss = req.body?.limitMode === 'loss';
        if (wantsLoss && isLossModeAvailable(req, userId) && lossLimit.isValidMaxDailyLoss(req.body?.maxDailyLoss)) {
            user.limitMode = 'loss';
            user.maxDailyLoss = req.body.maxDailyLoss;
        } else if (wantsLoss) {
            console.log(`[onboarding] ${userId.slice(0, 8)}: loss mode requested but not available or invalid, using trade mode`);
        }
        // Clears any loss settings left over from a previous install.
        saveLimitSettings(userId, user).catch(() => {});
        saveDailyPnl(userId, user).catch(() => {});
        saveAccountCurrency(userId, null).catch(() => {});

        // 3) Persist the operational columns in Supabase. License/subscription
        //    columns (has_license, etc.) are intentionally NOT touched.
        const { error } = await supabase.from('purchases').update({
            meta_api_account_id: null,
            mt5_server: null,
            mt5_login: null,
            max_trades: maxTrades,
            emergency_tokens_remaining: user.emergencyTokens,
        }).eq('user_id', userId);

        if (error) {
            console.error(`Reset Supabase update failed for ${userId}:`, error.message);
            // Don't fail the whole request — in-memory state is already correct
            // and the next /status poll will re-persist what it can.
        }

        console.log(`Reset after onboarding for ${userId}: maxTrades=${maxTrades}`);
        res.json({
            success: true,
            userId,
            maxTrades,
            emergencyTokens: user.emergencyTokens,
            tradesCount: user.tradesCount,
            isLocked: user.isLocked,
            mt5Connected: false,
            ...(isLossModeAvailable(req, userId) ? lossLimitStatusFields(user) : {}),
        });
    } catch (err) {
        console.error(`Reset after onboarding error for ${userId}:`, err.message);
        res.status(500).json({ error: 'Reset failed. Please try again.' });
    }
});

// Schema for the mandatory "How did you hear from us" onboarding answer.
// Free text, trimmed, capped so a malicious client can't push large blobs.
const attributionSchema = z.object({
    // Echo of the userId, same proof-of-possession pattern as
    // /reset-after-onboarding. Stops passive path observers from writing.
    confirm: z.string().min(1).max(100),
    source:  z.string().trim().min(1).max(500),
});

// Record the user's answer to the onboarding "How did you hear from us" field.
// Stored in its own `attributions` table (NOT purchases) on purpose: admin/stats
// counts every purchases row as a paid €49.99 license, so attribution rows must
// never live there. Captured at account creation, before any payment or MT5
// connect, so we attribute every install regardless of whether it converts.
//
// Public endpoint, authenticated by the Keychain userId itself (same pattern as
// /status and /reset-after-onboarding). Idempotent: the app may retry, and a
// user editing their answer simply overwrites the existing row.
app.post('/attribution/:userId', async (req, res) => {
    const { userId } = req.params;
    if (!userId || !UUID_V4_RE.test(userId)) {
        return res.status(400).json({ error: 'Invalid userId format' });
    }

    const parsed = attributionSchema.safeParse(req.body);
    if (!parsed.success) {
        return res.status(400).json({
            error: 'Invalid input.',
            details: parsed.error.issues.map(i => i.message),
        });
    }
    const { confirm, source } = parsed.data;
    if (confirm !== userId) {
        return res.status(403).json({ error: 'Forbidden: confirm field must match userId.' });
    }

    try {
        const { error } = await supabase
            .from('attributions')
            .upsert(
                { user_id: userId, source, updated_at: new Date().toISOString() },
                { onConflict: 'user_id' }
            );
        if (error) {
            console.error(`[attribution] Supabase upsert failed for ${userId}:`, error.message);
            return res.status(500).json({ error: 'Failed to save. Please try again.' });
        }
        console.log(`[attribution] Recorded source for ${userId}`);
        referrals.onAttribution(userId, source).catch(e => console.error('[referral] attribution hook failed:', e.message));
        res.json({ success: true });
    } catch (err) {
        console.error(`[attribution] Error for ${userId}:`, err.message);
        res.status(500).json({ error: 'Failed to save. Please try again.' });
    }
});

// Allowed first-run funnel steps, in flow order. Kept in sync with the iOS
// OnboardingStep enum (AppConstants.swift). An unknown step is rejected so a
// buggy or malicious client can't invent arbitrary funnel stages.
const ONBOARDING_STEPS = [
    'welcome',
    'how_it_works',
    'security',
    'set_limit',
    'ready',
    'onboarding_completed',
    'account_created',
    // Post-account steps, in the order the user walks them.
    'permissions_shown',
    'blocked_apps_shown',
    // Redesigned flow: summary screen after the blocked-apps step, before
    // the main app (where MT5 is connected).
    'setup_done',
    'mt5_connect_shown',
    'mt5_connected',
    // Outcomes rather than screens. Deliberately NOT part of the ordered
    // funnel in the Command Center: that funnel counts a user at every earlier
    // step, so a refusal would be reported as a grant.
    'screentime_granted',
    // Fired when the user tapped Continue on the permissions screen while
    // Screen Time was still not granted — an explicit skip. Also excluded
    // from ONBOARDING_ORDER for the same reason as screentime_granted.
    'screentime_skipped',
    'notifications_granted',
    // Fired whenever the user has at least one app selected in
    // Settings > Blocked apps, including long after onboarding. Drives the
    // blocked_apps_set column in email_user_state, so the A6 reminder only
    // reaches users who never picked any apps.
    'blocked_apps_set',
    // The user ticked "MetaTrader 5 is on my list" and finished the app
    // picker step (iOS build 20+). Apple never exposes picked app names, so
    // this is the user's own confirmation. Shown per user in the Command
    // Center Users tab, not part of the ordered funnel.
    'mt5_confirmed',
    // Paywall and purchase funnel. Not part of the onboarding order in the
    // Command Center: they happen after the trial ends. The upsert keeps the
    // first occurrence per user (did this user ever reach it), while every
    // occurrence, with its detail, is also appended to activity_events so
    // repeat attempts and StoreKit error reasons stay visible.
    'paywall_shown',
    'products_load_failed',
    'purchase_started',
    'purchase_succeeded',
    'purchase_cancelled',
    'purchase_pending',
    'purchase_failed',
    // Per-paywall funnel (activation month, 2026-10-29). The generic steps
    // above collapse license and subscription into one row per user, so the
    // funnel could never show who bought the license but not the sub. These
    // keep one row per user per paywall. detail.source says where the
    // paywall came from: trial_ended | activation_ended | settings | banner | returning.
    'license_paywall_shown',
    'license_purchase_started',
    'license_purchase_cancelled',
    'license_purchased',
    'subscription_paywall_shown',
    'subscription_purchase_started',
    'subscription_purchase_cancelled',
    'subscription_purchased',
    // Activation month touchpoints that lead to paywall 2.
    'activation_banner_shown',
    'activation_banner_tapped',
    'settings_subscribe_tapped',
];

const PURCHASE_FUNNEL_STEPS = new Set([
    'paywall_shown',
    'products_load_failed',
    'purchase_started',
    'purchase_succeeded',
    'purchase_cancelled',
    'purchase_pending',
    'purchase_failed',
    'license_paywall_shown',
    'license_purchase_started',
    'license_purchase_cancelled',
    'license_purchased',
    'subscription_paywall_shown',
    'subscription_purchase_started',
    'subscription_purchase_cancelled',
    'subscription_purchased',
    'activation_banner_shown',
    'activation_banner_tapped',
    'settings_subscribe_tapped',
]);

const onboardingEventSchema = z.object({
    // Same proof-of-possession echo as /attribution and /reset-after-onboarding.
    confirm: z.string().min(1).max(100),
    step:    z.enum(ONBOARDING_STEPS),
    // Optional context for paywall/purchase steps. Short strings only, no PII.
    detail: z.object({
        stage:   z.enum(['license', 'subscription']).optional(),
        product: z.string().max(100).optional(),
        error:   z.string().max(300).optional(),
        source:  z.enum(['trial_ended', 'activation_ended', 'settings', 'banner', 'returning']).optional(),
    }).strict().optional(),
});

// Record that an install reached a given first-run step. Feeds the Command
// Center onboarding funnel (per-screen drop-off).
//
// Public endpoint, authenticated by the Keychain userId itself (same pattern as
// /attribution). Anonymous: no PII, just the UUID + step. Idempotent: the app
// may fire the same step more than once (e.g. the user swipes back and forth),
// so we upsert on (user_id, step) and ignore duplicates, keeping exactly one
// row per user per step and preserving the earliest timestamp.
app.post('/onboarding-event/:userId', onboardingEventLimiter, async (req, res) => {
    const { userId } = req.params;
    if (!userId || !UUID_V4_RE.test(userId)) {
        return res.status(400).json({ error: 'Invalid userId format' });
    }

    const parsed = onboardingEventSchema.safeParse(req.body);
    if (!parsed.success) {
        return res.status(400).json({
            error: 'Invalid input.',
            details: parsed.error.issues.map(i => i.message),
        });
    }
    const { confirm, step, detail } = parsed.data;
    if (confirm !== userId) {
        return res.status(403).json({ error: 'Forbidden: confirm field must match userId.' });
    }

    if (PURCHASE_FUNNEL_STEPS.has(step)) {
        // Fire-and-forget, never blocks the response.
        logActivity(userId.toLowerCase(), step, detail ?? {});
    }

    try {
        // Normalise to lowercase so the funnel query never has to worry about the
        // Keychain UUID casing (stored uppercase in profiles, lowercase here).
        const { error } = await supabase
            .from('onboarding_events')
            .upsert(
                { user_id: userId.toLowerCase(), step },
                { onConflict: 'user_id,step', ignoreDuplicates: true }
            );
        if (error) {
            console.error(`[onboarding-event] Supabase upsert failed for ${userId} step=${step}:`, error.message);
            return res.status(500).json({ error: 'Failed to save.' });
        }
        res.json({ success: true });
    } catch (err) {
        console.error(`[onboarding-event] Error for ${userId}:`, err.message);
        res.status(500).json({ error: 'Failed to save.' });
    }
});

// Schema for the Apple IAP purchase notification body. The iOS app calls
// this endpoint from StoreKitManager after every entitlement refresh, so the
// payload describes the *current* state Apple reports for this user, not a
// per-transaction delta. The endpoint is idempotent: repeated calls with the
// same state are no-ops at the data level.
const purchaseSchema = z.object({
    productId:             z.string().min(1).max(100),
    transactionId:         z.string().min(1).max(100),
    type:                  z.enum(['license', 'subscription']),
    subscriptionStatus:    z.enum(['active', 'trialing', 'expired']).optional(),
    // expirationDate is an epoch-ms timestamp (StoreKit's Date.timeIntervalSince1970 * 1000).
    expirationDate:        z.number().int().optional(),
    // Optional pass-through of the maxTrades chosen during onboarding. Only
    // applied on the very first INSERT for this user, so we never overwrite a
    // value the user later changed via /settings or the Settings screen.
    maxTrades:             z.number().int().min(1).max(50).optional(),
    // Optional onboarding-time loss-limit choice, same first-INSERT-only rule.
    limitMode:             z.enum(lossLimit.LIMIT_MODES).optional(),
    maxDailyLoss:          z.number().refine(lossLimit.isValidMaxDailyLoss).optional(),
    // ASSN V2 mapping fields. originalTransactionId is the stable id across
    // renewals (Apple keeps it constant for the lifetime of the subscription),
    // appAccountToken is the UUID we set at purchase time so the webhook can
    // map any future notification back to this user without lookups.
    originalTransactionId: z.string().min(1).max(100).optional(),
    appAccountToken:       z.string().min(1).max(100).optional(),
    // License only: Apple's originalPurchaseDate (epoch ms). Anchors the
    // activation month to the real purchase moment, so a restore on a new
    // install or a new Keychain userId never grants a fresh 30 days.
    licensePurchaseDate:   z.number().int().positive().optional(),
    // StoreKit 2 VerificationResult.jwsRepresentation: Apple's signed copy of
    // the transaction. Verified against Apple Root CA G3; when present and
    // valid, its values replace the ones the app sent in plain JSON.
    signedTransaction:     z.string().min(20).max(20000).optional(),
});

// Purchase verification (audit 29 nov, H1). Before this the backend took the
// app's word for a purchase. Rollout: builds before 2.19 send no
// signedTransaction, so by default an unverified purchase is still accepted
// and logged. Set PURCHASE_JWS_REQUIRED=1 on Railway once (nearly) everyone
// runs a build that sends it; then unverified or invalid purchases get a 403.
const PURCHASE_JWS_REQUIRED = process.env.PURCHASE_JWS_REQUIRED === '1';
const PRODUCT_BY_TYPE = { license: 'app.emotionlock.mt5license', subscription: 'app.emotionlock.monthly' };
// Apple's billing retry can keep a subscriber entitled for up to 60 days past
// expiresDate. Beyond that an old signed transaction proves nothing.
const MAX_ENTITLED_PAST_EXPIRY_MS = 60 * 24 * 3600 * 1000;

// Returns { ok: true, tx } for a valid Apple transaction that matches the
// request, { ok: false, reason } otherwise. Pure apart from the JWS check.
function verifyPurchaseTransaction(userId, body) {
    if (!body.signedTransaction) return { ok: false, reason: 'no signedTransaction (older app build)' };
    let tx;
    try {
        tx = verifyAppleJws(body.signedTransaction);
    } catch (e) {
        return { ok: false, reason: `invalid signature: ${e.message}` };
    }
    if (tx.bundleId !== APP_BUNDLE_ID) return { ok: false, reason: `bundleId ${tx.bundleId}` };
    if (tx.productId !== PRODUCT_BY_TYPE[body.type]) return { ok: false, reason: `product ${tx.productId} for type ${body.type}` };
    if (String(tx.transactionId) !== String(body.transactionId)) return { ok: false, reason: 'transactionId mismatch' };
    if (tx.revocationDate) return { ok: false, reason: 'transaction revoked' };
    // appAccountToken is set on every purchase since it was introduced. If
    // present it must be this user's id, so a transaction cannot be replayed
    // onto someone else's account. Older purchases have none (restores).
    if (tx.appAccountToken && String(tx.appAccountToken).toLowerCase() !== userId.toLowerCase()) {
        return { ok: false, reason: 'appAccountToken belongs to another user' };
    }
    return { ok: true, tx };
}

// Record an Apple IAP purchase or subscription state change in Supabase so the
// Command Center and admin tools can see paying users. Without this the backend
// would never know a StoreKit purchase happened because Apple does not call
// the backend by default. (App Store Server Notifications V2 is the longer
// term complement to this client-side ping, not a replacement.)
//
// Public endpoint, authenticated by the Keychain userId itself, same pattern
// as /profile and /status. Idempotent: the iOS app fires this on every
// refreshEntitlements call (cold start, restore, transaction update), so
// repeated invocations with the same payload must not cause side effects.
app.post('/purchase/:userId', async (req, res) => {
    const { userId } = req.params;
    if (!userId || !UUID_V4_RE.test(userId)) {
        return res.status(400).json({ error: 'Invalid userId format' });
    }

    const parsed = purchaseSchema.safeParse(req.body);
    if (!parsed.success) {
        return res.status(400).json({
            error: 'Invalid input.',
            details: parsed.error.issues.map(i => i.message),
        });
    }
    let {
        productId, transactionId, type, subscriptionStatus, expirationDate, maxTrades,
        originalTransactionId, appAccountToken, limitMode, maxDailyLoss, licensePurchaseDate,
    } = parsed.data;

    const verification = verifyPurchaseTransaction(userId, parsed.data);
    if (verification.ok) {
        // Apple's signed values win over the plain JSON copy.
        const tx = verification.tx;
        productId = tx.productId;
        originalTransactionId = tx.originalTransactionId != null ? String(tx.originalTransactionId) : originalTransactionId;
        appAccountToken = tx.appAccountToken ?? appAccountToken;
        if (type === 'license' && tx.originalPurchaseDate) licensePurchaseDate = Number(tx.originalPurchaseDate);
        if (type === 'subscription' && tx.expiresDate) {
            expirationDate = Number(tx.expiresDate);
            if (expirationDate + MAX_ENTITLED_PAST_EXPIRY_MS < Date.now()) subscriptionStatus = 'expired';
        }
    } else {
        console.warn(`[purchase] unverified ${type} for ${userId.slice(0, 8)}: ${verification.reason}${PURCHASE_JWS_REQUIRED ? ' (rejected)' : ''}`);
        if (PURCHASE_JWS_REQUIRED) {
            return res.status(403).json({ error: 'Purchase could not be verified with Apple.' });
        }
    }

    try {
        // Require that this userId has already completed profile setup. The
        // iOS app order is onboarding -> profile setup -> license -> sub, so a
        // real Apple IAP user always has a profiles row before /purchase is
        // ever called. Without this gate, the endpoint accepts any valid UUID
        // v4 from any IP and lets scanners pollute the purchases table with
        // ghost rows that show up in the Command Center as real customers.
        const { data: profile, error: profileErr } = await supabase
            .from('profiles')
            .select('user_id')
            .ilike('user_id', userId)
            .maybeSingle();
        if (profileErr) {
            console.error('[purchase] Profile lookup error:', profileErr.message);
            return res.status(500).json({ error: 'Failed to record purchase. Please try again.' });
        }
        if (!profile) {
            // Quiet 404 instead of a noisy log so we don't fill Railway logs
            // with every scanner probe. BUT: if this userId already has a real
            // purchases row (i.e. it's a known app install — MT5 connected,
            // trial running — not a scanner sending random UUIDs), someone we
            // actually recognise just had a real Apple purchase silently
            // rejected here because their local onboarding flag skipped
            // ProfileSetupView (the resetApp() bug, fixed 2026-08-30, but not
            // retroactive for installs already affected). Apple already
            // charged them and finished the transaction client-side — this
            // is the one place left that can catch it, so alert immediately
            // instead of relying on license_purchased_at, which never gets
            // set for these users precisely because this gate blocks it.
            supabase
                .from('purchases')
                .select('user_id, mt5_login, mt5_server, app_trial_started_at, created_at')
                .eq('user_id', userId)
                .maybeSingle()
                .then(({ data: knownUser }) => {
                    if (!knownUser) return; // genuine scanner noise, stay quiet
                    notifyAdmin({
                        subject: `[EmotionLock] Blocked purchase, no profile for known user ${userId.slice(0, 8)}`,
                        lines: [
                            `A real Apple IAP purchase attempt for product "${productId}" (type: ${type}, tx: ${transactionId}) was REJECTED because user ${userId} has no profiles row (no name/email on file).`,
                            '',
                            `This is a known app install, not scanner noise: MT5 login ${knownUser.mt5_login ?? 'n/a'} on ${knownUser.mt5_server ?? 'n/a'}, trial started ${knownUser.app_trial_started_at ?? 'never'}, account created ${knownUser.created_at}.`,
                            '',
                            `Apple has already charged the customer and finished the transaction on the app side. This purchase will NOT show up in the Command Center or revenue numbers unless handled manually.`,
                            '',
                            `User ID: ${userId}`,
                            `Time (Europe/Amsterdam): ${adminNotifyTimestamp()}`,
                            '',
                            `See backlog item "Profiel-veld + push voor orphan-accounts die alsnog kopen" for the planned fix.`,
                        ],
                    }).catch(() => {});
                })
                .catch(() => {});
            return res.status(404).json({ error: 'Unknown user. Complete profile setup first.' });
        }

        // Read the existing purchases row so we can decide whether to apply
        // the optional maxTrades pass-through (only on the first INSERT) and
        // so we never clobber unrelated fields the user has since changed.
        const { data: existing, error: readErr } = await supabase
            .from('purchases')
            .select('user_id, license_code, subscription_status, app_trial_ends_at, license_period_ends_at')
            .eq('user_id', userId)
            .maybeSingle();
        if (readErr) {
            console.error('[purchase] Supabase read error:', readErr.message);
            return res.status(500).json({ error: 'Failed to record purchase. Please try again.' });
        }

        // Access BEFORE this purchase is recorded. The post-purchase lock reset
        // below only fires on a real transition from no access to access, so
        // repeated entitlement pings (or a sub bought during the activation
        // month) can never be used as a free unlock. Fail closed on the reset
        // (assume access) so a lookup error never wipes a paying user's count.
        let accessBefore = true;
        try {
            accessBefore = await isSubscriptionActive(userId);
        } catch (e) {
            console.error(`[purchase] access-before check failed for ${userId}:`, e.message);
        }

        const patch = { user_id: userId };

        if (type === 'license') {
            // Distinguish Apple IAP licenses from admin-generated EL-... codes
            // by prefixing with IAP-. Apple's transactionId is globally unique
            // per receipt so this stays idempotent across retries.
            patch.license_code = `IAP-${transactionId}`;
            // Stamp the moment of the FIRST license purchase. created_at is the
            // signup/profile-setup time, not the purchase time, so revenue
            // reporting must not date earnings on created_at. Only set on the
            // first purchase so restores and entitlement refreshes never move
            // an existing purchase date forward.
            if (!existing || !existing.license_code) {
                patch.license_purchased_at = new Date().toISOString();
            }
            // Activation month: set ONCE per user. Anchored to Apple's
            // purchase date when the app sends it (clamped to now so a
            // client can never push the window into the future). Never reset
            // by restores, refreshes or a refund followed by a re-purchase.
            if (!existing || !existing.license_period_ends_at) {
                const nowMs = Date.now();
                const purchasedAtMs = licensePurchaseDate ? Math.min(licensePurchaseDate, nowMs) : nowMs;
                const trialEndsMs = existing?.app_trial_ends_at ? new Date(existing.app_trial_ends_at).getTime() : null;
                patch.license_period_ends_at = computeLicensePeriodEnd(purchasedAtMs, trialEndsMs).toISOString();
            }
        } else {
            // Subscription state. Always reflect what Apple just reported,
            // including downgrades to 'expired' so the Command Center can
            // surface cancelled subs accurately.
            if (subscriptionStatus) patch.subscription_status = subscriptionStatus;
            if (expirationDate)     patch.trial_ends_at = new Date(expirationDate).toISOString();
            patch.subscription_updated_at = new Date().toISOString();
        }

        // ASSN V2 mapping fields. We persist these on every /purchase call so
        // a future webhook can map an Apple notification (which carries one
        // of these ids, not our userId) back to the right purchases row.
        if (originalTransactionId) patch.original_transaction_id = originalTransactionId;
        if (appAccountToken)       patch.app_account_token       = appAccountToken;

        // First INSERT only: apply onboarding-time maxTrades if the caller sent
        // one. Skipping this when a row exists preserves any later /settings
        // changes the user has made through the Settings screen.
        if (!existing && typeof maxTrades === 'number') {
            patch.max_trades = maxTrades;
        }

        const { error: writeErr } = await supabase
            .from('purchases')
            .upsert(patch, { onConflict: 'user_id' });
        if (writeErr) {
            console.error('[purchase] Supabase upsert error:', writeErr.message);
            return res.status(500).json({ error: 'Failed to record purchase. Please try again.' });
        }
        // Separate write so a missing loss-mode column can never fail a purchase.
        if (!existing && limitMode === 'loss' && maxDailyLoss !== undefined && isLossModeAvailable(req, userId)) {
            supabase.from('purchases')
                .update({ limit_mode: 'loss', max_daily_loss: maxDailyLoss })
                .eq('user_id', userId)
                .then(() => {}).catch(() => {});
        }
        // Drop the cached subscription state so the next /status poll picks
        // up the new status immediately (otherwise the user would see the
        // old "expired" state for up to SUBSCRIPTION_CACHE_TTL_MS after
        // re-subscribing).
        invalidateSubscriptionCache(userId);

        // Lock reset on post-trial activation.
        //
        // When a user's free trial expired with maxTrades reached and they
        // were locked, paying should give them a fresh start: tradesCount = 0,
        // isLocked = false, today's deal log cleared. This matches the
        // generous "trial ends, you pay, you get a clean day" semantics we
        // committed to. It does NOT apply when:
        //   - The user is already paying and just renewed (no expired trial).
        //   - The user is mid-trial (still has free access — no reason to reset).
        //   - This is a subscription event reflecting state Apple just reported
        //     as 'expired' (we're recording the bad news, not the recovery).
        //
        // Trigger condition: app trial has ended AND the new state grants access
        // (license + active subscription). We detect "license + sub" by checking
        // either the patch we just wrote (subscription_status === 'active' or
        // 'trialing') or by re-reading state. We re-read for safety because the
        // patch may only contain one of license/subscription on this call.
        try {
            const freshState = await getSubscriptionState(userId);
            const trialExpired = freshState.appTrialEndsAt && freshState.appTrialEndsAt <= Date.now();
            const subActive = freshState.status === 'active' || freshState.status === 'trialing';
            const hasLicense = freshState.hasLicense;
            const grantsAccess = hasLicense && (subActive || isActivationPeriodActive(freshState));
            if (!accessBefore && trialExpired && grantsAccess && userStates[userId]) {
                const u = userStates[userId];
                if (u.isLocked || u.tradesCount > 0 || (isLossMode(u) && (u.dailyNetPnl < 0 || u.dailyLosingPnl < 0))) {
                    // Loss mode: same fresh start. pnlDealIds stays, so today's
                    // earlier deals are not counted again.
                    u.dailyNetPnl = 0;
                    u.dailyLosingPnl = 0;
                    u.pnlPositionCents = {};
                    u.lossUnlockPending = false;
                    saveDailyPnl(userId, u).catch(() => {});
                    console.log(`[purchase] Post-trial activation reset for ${userId.slice(0,8)}: clearing lock + trade count`);
                    u.tradesCount = 0;
                    u.isLocked = false;
                    u.emergencyUnlocked = false;
                    u.processedDealIds = new Set();
                    u.processedPositionIds = new Set();
                    u.openPositions = {};
                    u.todayDeals = [];
                    // Persist the cleared counters so a server restart doesn't
                    // resurrect the old count from Supabase.
                    saveDailyTrades(userId, 0, u.lastReset).catch(() => {});
                }
            }
        } catch (resetErr) {
            // Failure here is not fatal — the user still got their access.
            // Worst case they see yesterday's lock state for the cache TTL.
            console.error(`[purchase] Post-trial reset check failed for ${userId}:`, resetErr.message);
        }

        console.log(`[purchase] Recorded ${type} for user ${userId.slice(0,8)}: product=${productId} tx=${transactionId}`);
        res.json({ success: true });

        // Bought after the trial account was freed: ask the user to connect again (D-059).
        nudgeReconnectIfAccountGone(userId, `purchase_${type}`).catch(() => {});

        // Fire-and-forget admin notification on the FIRST license purchase
        // for this user. We detect first-purchase by checking that the
        // existing row had a null license_code before this UPSERT, which
        // makes the email immune to restores, entitlement refreshes, and
        // subsequent /purchase calls for subscription state changes.
        const isFirstLicensePurchase = type === 'license' && (!existing || !existing.license_code);
        if (isFirstLicensePurchase) {
            referrals.onLicensePurchased(userId).catch(e => console.error('[referral] purchase hook failed:', e.message));
            // Pull profile details so the email is informative without us
            // having to round-trip back from chat to the admin UI. Best
            // effort: if the profile lookup fails we still send the email
            // with the user_id only.
            supabase
                .from('profiles')
                .select('first_name, last_name, email')
                .ilike('user_id', userId)
                .maybeSingle()
                .then(async ({ data: prof }) => {
                    const fullName = prof ? `${prof.first_name ?? ''} ${prof.last_name ?? ''}`.trim() : 'a new customer';
                    const customerEmail = prof?.email ?? 'unknown';
                    const ctx = await adminUserContext(userId);
                    notifyAdmin({
                        subject: `New EmotionLock purchase: ${fullName || 'new customer'}`,
                        lines: [
                            `${fullName || 'A new customer'} just purchased the MT5 Activation license.`,
                            '',
                            `Country:        ${ctx.country}`,
                            `Heard via:      ${ctx.heardVia}`,
                            '',
                            `Email:          ${customerEmail}`,
                            `User ID:        ${userId}`,
                            `Product:        ${productId}`,
                            `Transaction ID: ${transactionId}`,
                            `Time:           ${adminNotifyTimestamp()} (Europe/Amsterdam)`,
                            '',
                            'View in Command Center: https://emotionlock.app/command',
                        ],
                    }).catch(() => {});
                })
                .catch(() => {});
        }
    } catch (err) {
        console.error('[purchase] Unexpected error:', err);
        res.status(500).json({ error: 'Unexpected error. Please try again.' });
    }
});

// =====================
// App Store Server Notifications V2 webhook
// =====================
// Apple POSTs subscription lifecycle events here. Configure the URL in
// App Store Connect under "App Information → App Store Server Notifications".
// Set the production URL to:
//   https://emotionlock-backend-production.up.railway.app/apple/notifications
// Sandbox notifications arrive at the same URL (Apple sets environment field).
//
// Endpoint MUST:
//   - return 200 within a few seconds (Apple retries on non-2xx with backoff)
//   - verify the JWS signature against Apple Root CA G3
//   - be safe to call repeatedly (Apple may redeliver the same notification)
const APP_BUNDLE_ID = process.env.APNS_BUNDLE_ID || 'com.emotionlock.EmotionLock';

app.post('/apple/notifications', async (req, res) => {
    const signedPayload = req.body?.signedPayload;
    if (!signedPayload || typeof signedPayload !== 'string') {
        // Apple never sends an empty body; treat as a probe/scanner.
        return res.status(400).json({ error: 'Missing signedPayload' });
    }

    let notification;
    try {
        notification = verifyAppleNotification(signedPayload, APP_BUNDLE_ID);
    } catch (err) {
        // 401 instead of 500 so a forged or malformed body does not look
        // like a server error to Apple (which would trigger their retry).
        console.error('[apple-notify] JWS verification failed:', err.message);
        return res.status(401).json({ error: 'Invalid notification signature' });
    }

    // Send the 200 response IMMEDIATELY so Apple does not retry while we
    // do the Supabase work. Any failure after this is logged for investigation.
    res.json({ received: true });

    try {
        await handleAppleNotification(notification);
    } catch (err) {
        console.error('[apple-notify] Handler error after 200 response:', err.message);
    }
});

// Maps the verified notification onto our purchases row + cleanup actions.
// Returns the new subscription_status when applicable.
async function handleAppleNotification(notification) {
    const { notificationType, subtype, transactionInfo, renewalInfo, environment } = notification;
    if (!transactionInfo) {
        console.log(`[apple-notify] ${notificationType}/${subtype} arrived without transactionInfo, skipping.`);
        return;
    }

    const originalTransactionId = transactionInfo.originalTransactionId ?? null;
    const appAccountToken       = transactionInfo.appAccountToken ?? null;
    const productId             = transactionInfo.productId ?? null;
    const expiresDate           = transactionInfo.expiresDate ?? null;
    const offerType             = transactionInfo.offerType ?? null;

    console.log(
        `[apple-notify] ${notificationType}${subtype ? '/' + subtype : ''} ` +
        `env=${environment} product=${productId} txOriginal=${originalTransactionId} ` +
        `appAccountToken=${appAccountToken ? appAccountToken.slice(0,8) : 'none'}`
    );

    // Subscriptions only — license (one-time non-consumable) doesn't generate
    // renewal events. We do still record refunds on the license below.
    const isSubscription = productId === 'app.emotionlock.monthly';
    const isLicense      = productId === 'app.emotionlock.mt5license';

    // 1) Map notification → userId. Prefer appAccountToken (set on purchases
    //    after the iOS update). Fall back to originalTransactionId for users
    //    who subscribed before that update landed.
    const userId = await resolveUserIdFromAppleIds(appAccountToken, originalTransactionId);
    if (!userId) {
        console.log(`[apple-notify] No matching user for tx ${originalTransactionId} / token ${appAccountToken}. Will store transaction for future reconciliation if it appears later.`);
        return;
    }

    // 2) Decide the new subscription_status based on the notification type.
    //    Keep this conservative: any state we are unsure about → leave the
    //    row alone instead of guessing.
    let newStatus = null;
    // billing_state: a separate "payment problem" signal for the email automation
    // engine (R2). undefined = leave the column untouched; null = clear it (recovered).
    // This never drives access; subscription_status stays authoritative for that.
    let billingState = undefined;
    if (isSubscription) {
        switch (notificationType) {
            case 'SUBSCRIBED':
                // INITIAL_BUY with an intro offer = trial; otherwise active.
                newStatus = (subtype === 'INITIAL_BUY' && offerType === 1) ? 'trialing' : 'active';
                billingState = null; // fresh/healthy subscription
                break;
            case 'DID_RENEW':
                newStatus = 'active';
                billingState = null; // payment recovered
                break;
            case 'DID_FAIL_TO_RENEW':
                // BILLING_RETRY: Apple still retries silently for up to 60 days.
                // GRACE_PERIOD: user is in grace, billing failed but access continues.
                // No subtype (auto-renew off + expired): straight to expired.
                if (subtype === 'GRACE_PERIOD' || subtype === 'BILLING_RETRY') {
                    newStatus = 'active'; // keep access during retry / grace
                    // Payment failed but access continues. Flag it for the email
                    // engine so R2 (payment-issue) can reach out. Access is untouched.
                    billingState = (subtype === 'GRACE_PERIOD') ? 'in_grace_period' : 'billing_retry';
                } else {
                    newStatus = 'expired';
                    billingState = null;
                }
                break;
            case 'EXPIRED':
            case 'GRACE_PERIOD_EXPIRED':
                newStatus = 'expired';
                billingState = null;
                break;
            case 'REFUND':
            case 'REVOKE':
                newStatus = 'expired';
                billingState = null;
                break;
            case 'DID_CHANGE_RENEWAL_STATUS':
                // User toggled auto-renew on/off. Doesn't change current
                // entitlement — the sub runs until expiresDate either way.
                // Leave status alone, only update timestamps.
                break;
            case 'DID_CHANGE_RENEWAL_PREF':
            case 'PRICE_INCREASE':
            case 'OFFER_REDEEMED':
            case 'RENEWAL_EXTENDED':
                // Informational. No subscription_status change.
                break;
            default:
                console.log(`[apple-notify] Unhandled subscription type: ${notificationType}`);
        }
    }

    // 3) Build the upsert patch.
    const patch = {
        user_id: userId,
        subscription_updated_at: new Date().toISOString(),
    };
    if (originalTransactionId) patch.original_transaction_id = originalTransactionId;
    if (appAccountToken)       patch.app_account_token       = appAccountToken;
    if (expiresDate)           patch.trial_ends_at            = new Date(expiresDate).toISOString();
    if (newStatus)             patch.subscription_status      = newStatus;
    if (billingState !== undefined) patch.billing_state         = billingState;

    // Refund on the LICENSE (one-time): wipe the license code so the app
    // paywalls the user. Don't touch subscription_status — that's a separate
    // entitlement.
    if (isLicense && (notificationType === 'REFUND' || notificationType === 'REVOKE')) {
        patch.license_code = null;
    }

    const { error: writeErr } = await supabase
        .from('purchases')
        .update(patch)
        .eq('user_id', userId);
    if (writeErr) {
        console.error(`[apple-notify] Supabase update failed for ${userId}:`, writeErr.message);
        return;
    }
    invalidateSubscriptionCache(userId);

    if (isLicense && (notificationType === 'REFUND' || notificationType === 'REVOKE')) {
        referrals.onLicenseRefunded(userId).catch(e => console.error('[referral] refund hook failed:', e.message));
    }

    // 4) For hard-revocation events, undeploy the MetaAPI account NOW (don't
    //    wait for the 48h grace sweep). A refund is the user demanding their
    //    money back, so we have no reason to keep the account costing us.
    if ((notificationType === 'REFUND' || notificationType === 'REVOKE') && userStates[userId]?.metaApiAccountId) {
        try {
            await undeployMetaApiAccount(userStates[userId].metaApiAccountId);
            await supabase
                .from('purchases')
                .update({ meta_api_undeployed_at: new Date().toISOString() })
                .eq('user_id', userId);
            userStates[userId].mt5Connected = false;
            console.log(`[apple-notify] Immediate undeploy after ${notificationType} for ${userId.slice(0,8)}`);
        } catch (e) {
            console.error(`[apple-notify] Immediate undeploy failed for ${userId}:`, e.message);
        }
    }

    // 5) If a previously-undeployed account just resubscribed, redeploy so
    //    the user doesn't have to walk through MT5 reconnect again.
    if (newStatus === 'active' || newStatus === 'trialing') {
        const { data: row } = await supabase
            .from('purchases')
            .select('meta_api_account_id, meta_api_undeployed_at')
            .eq('user_id', userId)
            .maybeSingle();
        if (row?.meta_api_account_id && row?.meta_api_undeployed_at) {
            try {
                await deployMetaApiAccount(row.meta_api_account_id);
                await supabase
                    .from('purchases')
                    .update({ meta_api_undeployed_at: null })
                    .eq('user_id', userId);
                if (userStates[userId]) userStates[userId].mt5Connected = true;
                console.log(`[apple-notify] Redeployed MetaKit ${row.meta_api_account_id} after resubscribe`);
            } catch (e) {
                console.error(`[apple-notify] Redeploy failed for ${userId}:`, e.message);
            }
        }
        // MetaKit account deleted while the subscription was lapsed: ask the
        // user to connect again (D-059).
        nudgeReconnectIfAccountGone(userId, `apple_${notificationType}`).catch(() => {});
    }

    console.log(`[apple-notify] Applied ${notificationType}${subtype ? '/' + subtype : ''} → ${newStatus ?? 'no-status-change'} for ${userId.slice(0,8)}`);
}

// Look up the EmotionLock userId for a notification. Prefers appAccountToken
// (set at purchase via PurchaseOption.appAccountToken — see iOS StoreKitManager)
// and falls back to originalTransactionId for purchases made before that
// option was wired up.
async function resolveUserIdFromAppleIds(appAccountToken, originalTransactionId) {
    if (appAccountToken) {
        const { data } = await supabase
            .from('purchases')
            .select('user_id')
            .ilike('app_account_token', appAccountToken)
            .maybeSingle();
        if (data?.user_id) return data.user_id;
        // appAccountToken IS our userId by construction, so even if no row
        // exists yet, the value itself is the canonical id. The next iOS
        // /purchase call will populate the row.
        if (UUID_V4_RE.test(appAccountToken)) return appAccountToken;
    }
    if (originalTransactionId) {
        const { data } = await supabase
            .from('purchases')
            .select('user_id')
            .eq('original_transaction_id', originalTransactionId)
            .maybeSingle();
        if (data?.user_id) return data.user_id;
        // Last-resort fallback: license_code uses the prefix IAP-<transactionId>
        // for the original purchase. Try that mapping so refunds on the
        // license still find a row.
        const { data: byCode } = await supabase
            .from('purchases')
            .select('user_id')
            .eq('license_code', `IAP-${originalTransactionId}`)
            .maybeSingle();
        if (byCode?.user_id) return byCode.user_id;
    }
    return null;
}

// Save user profile (collected after MT5 license purchase in the app)
// Public endpoint, auth is the userId itself (UUID from Keychain, same pattern as all other user endpoints)
// Shape and size limits only. The field-specific rules (required names, email
// format, plus-addressing) stay below so their error messages are unchanged.
const profileSchema = z.object({
    firstName:      z.string().max(100).optional(),
    lastName:       z.string().max(100).optional(),
    email:          z.string().max(254).optional(),
    referralSource: z.string().max(200).optional(),
    country:        z.string().max(10).optional(),
    locale:         z.string().max(50).optional(),
}).passthrough();

app.post('/profile/:userId', profileLimiter, async (req, res) => {
    const { userId } = req.params;
    if (!UUID_V4_RE.test(userId)) {
        return res.status(400).json({ error: 'Invalid userId format.' });
    }
    if (!profileSchema.safeParse(req.body ?? {}).success) {
        return res.status(400).json({ error: 'Invalid input.' });
    }

    const { firstName, lastName, email, referralSource } = req.body ?? {};

    if (!firstName || typeof firstName !== 'string' || firstName.trim().length < 1) {
        return res.status(400).json({ error: 'firstName is required' });
    }
    if (!lastName || typeof lastName !== 'string' || lastName.trim().length < 1) {
        return res.status(400).json({ error: 'lastName is required' });
    }
    if (!email || typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
        return res.status(400).json({ error: 'A valid email address is required' });
    }

    // Block "plus addressing" (foo+1@gmail.com, foo+anything@gmail.com all
    // land in foo@gmail.com). Without this check a single Gmail user can
    // generate unlimited "unique" emails to claim multiple free trials.
    //
    // Allowlist: the admin's own address (janssenbart92@gmail.com) is
    // exempt because Bart relies on plus-addressing to test the trial flow
    // end-to-end with fresh "users" that all land in his real inbox.
    // The local part is checked case-insensitively against the bare name
    // (before the '+'). Any other plus address is rejected.
    if (email.includes('+')) {
        const localPart = String(email).trim().toLowerCase().split('@')[0] || '';
        const beforePlus = localPart.split('+')[0];
        const isAdminTest = beforePlus === 'janssenbart92';
        if (!isAdminTest) {
            return res.status(400).json({
                error: 'invalid_email',
                message: 'Please use your real email address, without a plus sign.',
            });
        }
    }

    try {
        // Check whether a profile already exists so we only send the
        // admin notification on the FIRST save, not on every edit.
        const { data: existingProfile } = await supabase
            .from('profiles')
            .select('user_id')
            .ilike('user_id', userId)
            .maybeSingle();
        const isNewProfile = !existingProfile;

        const cleanFirstName = firstName.trim();
        const cleanLastName  = lastName.trim();
        const cleanEmail     = email.trim().toLowerCase();

        // Email-based trial inheritance.
        //
        // Scenario: user installs the app, signs up with email X, starts their
        // 4-day trial, deletes the app, reinstalls with a different Apple ID,
        // re-signs up with the same email X. Keychain hands them a fresh
        // userId, so they would otherwise get a fresh 4-day trial. We block
        // that by looking up the email on a different userId and, if found,
        // copying the original app_trial_started_at / app_trial_ends_at over
        // to the new userId's purchases row.
        //
        // The unique index on profiles.email (migration 002) is the final
        // belt-and-braces guard, but we handle the inheritance here so
        // returning users with the same email never see a duplicate-email
        // error — they just keep their original trial window.
        let inheritedTrialStartedAt = null;
        let inheritedTrialEndsAt = null;
        if (isNewProfile) {
            const { data: emailMatch } = await supabase
                .from('profiles')
                .select('user_id')
                .eq('email', cleanEmail)
                .neq('user_id', userId)
                .maybeSingle();
            if (emailMatch?.user_id) {
                // SECURITY: Before we touch the previous owner's email + trial,
                // verify they are dormant. A user who already paid (has a
                // license OR an active subscription OR is mid-trial) must NOT
                // have their email blanked by someone else signing up with
                // their address. Otherwise an attacker can hijack the email
                // of any paying user and inherit their trial dates.
                const { data: oldPurchase } = await supabase
                    .from('purchases')
                    .select('app_trial_started_at, app_trial_ends_at, license_code, subscription_status, original_transaction_id')
                    .eq('user_id', emailMatch.user_id)
                    .maybeSingle();

                const oldHasLicense = !!oldPurchase?.license_code;
                const oldSubActive = oldPurchase?.subscription_status === 'active'
                                   || oldPurchase?.subscription_status === 'trialing';
                const oldHasOriginalTransaction = !!oldPurchase?.original_transaction_id;
                const oldAppTrialEnds = oldPurchase?.app_trial_ends_at ? new Date(oldPurchase.app_trial_ends_at).getTime() : null;
                const oldAppTrialActive = oldAppTrialEnds !== null && oldAppTrialEnds > Date.now();

                const oldIsDormant = !oldHasLicense
                    && !oldSubActive
                    && !oldHasOriginalTransaction
                    && !oldAppTrialActive;

                if (!oldIsDormant) {
                    console.warn(`[profile] Refusing email reuse: ${cleanEmail} belongs to non-dormant userId ${emailMatch.user_id.slice(0,8)}`);
                    return res.status(409).json({
                        error: 'email_in_use',
                        message: 'This email is already linked to an active EmotionLock account. Contact support if this is your account.',
                    });
                }

                if (oldPurchase?.app_trial_started_at) {
                    inheritedTrialStartedAt = oldPurchase.app_trial_started_at;
                    inheritedTrialEndsAt = oldPurchase.app_trial_ends_at;
                    console.log(`[profile] Email match found for ${cleanEmail} (dormant), inheriting trial window from previous userId`);
                }
                // Old user is dormant: free up the email so the unique index
                // does not reject our new profile row. We blank rather than
                // delete the profile because purchases references it via
                // user_id, and we still want admin to be able to audit.
                await supabase
                    .from('profiles')
                    .update({ email: null })
                    .eq('user_id', emailMatch.user_id);
            }
        }

        const { error } = await supabase.from('profiles').upsert(
            {
                user_id:    userId,
                first_name: cleanFirstName,
                last_name:  cleanLastName,
                email:      cleanEmail,
                updated_at: new Date().toISOString(),
            },
            { onConflict: 'user_id' }
        );

        if (error) {
            console.error('[profile] Supabase upsert error:', error.message);
            // 23505 = unique_violation. Surface a clean error so the iOS app
            // can show the user a helpful message rather than "Unexpected error".
            if (error.code === '23505') {
                return res.status(409).json({
                    error: 'email_in_use',
                    message: 'This email is already linked to another EmotionLock account.',
                });
            }
            return res.status(500).json({ error: 'Failed to save profile. Please try again.' });
        }

        // Sync into email_contacts so the e-mail automation engine has this user.
        // Canonical key = lowercased Keychain UUID (matches the email_user_state view).
        // Fire-and-forget: a failure here must never break profile creation.
        let signupCountry = ''; // ISO-2, reused in the admin notification below
        try {
            const contactRow = {
                email:      cleanEmail,
                user_id:    String(userId).toLowerCase(),
                first_name: cleanFirstName,
                last_name:  cleanLastName,
                source:     'signup',
                status:     'subscribed',
            };
            // Country/locale for NL vs EN mail selection. Prefer the explicit values
            // the app sends (available after a future app release); otherwise fall back
            // to the request's Accept-Language header, which iOS sets automatically from
            // the device language. This means Dutch users already get Dutch mails WITHOUT
            // needing an app update.
            const acceptLang = (req.headers['accept-language'] || '').split(',')[0].trim(); // e.g. "nl-NL"
            const alLang = acceptLang.split('-')[0].toLowerCase();
            const alRegion = (acceptLang.split('-')[1] || '').toUpperCase().slice(0, 2);
            const fallbackCountry = alRegion || (alLang === 'nl' ? 'NL' : '');
            const bodyCountry = ((req.body?.country ?? '').toString().trim().toUpperCase().slice(0, 2)) || fallbackCountry;
            if (bodyCountry) contactRow.country = bodyCountry; // 'NL'/'BE' -> Dutch mails
            signupCountry = bodyCountry;
            const bodyLocale = ((req.body?.locale ?? '').toString().trim()) || acceptLang;
            if (bodyLocale) contactRow.locale = bodyLocale;
            const { error: contactErr } = await supabase
                .from('email_contacts')
                .upsert(contactRow, { onConflict: 'email' });
            if (contactErr) console.error('[profile] email_contacts sync failed:', contactErr.message);
        } catch (e) {
            console.error('[profile] email_contacts sync threw:', e.message);
        }

        // Propagate the inherited trial window to this userId's purchases row.
        // Upsert because the row may not exist yet (purchases is normally
        // created on first /connect-mt5 or first /purchase).
        if (inheritedTrialStartedAt) {
            await supabase.from('purchases').upsert({
                user_id: userId,
                app_trial_started_at: inheritedTrialStartedAt,
                app_trial_ends_at: inheritedTrialEndsAt,
            }, { onConflict: 'user_id' });
            invalidateSubscriptionCache(userId);
        }

        // Record the "How did you hear about us?" answer for affiliate
        // attribution. Stored in its own `attributions` table (never in
        // purchases, which the admin stats count as paid licenses). Trimmed and
        // capped; skipped silently if empty so an older app build that omits the
        // field still saves the profile. Non-fatal: a failure here never blocks
        // account creation.
        if (typeof referralSource === 'string' && referralSource.trim().length > 0) {
            const cleanSource = referralSource.trim().slice(0, 500);
            const { error: attrErr } = await supabase
                .from('attributions')
                .upsert(
                    { user_id: userId, source: cleanSource, updated_at: new Date().toISOString() },
                    { onConflict: 'user_id' }
                );
            if (attrErr) {
                console.error(`[profile] Attribution upsert failed for ${userId}:`, attrErr.message);
            }
            referrals.onAttribution(userId, cleanSource).catch(e => console.error('[referral] attribution hook failed:', e.message));
        }

        console.log(`[profile] Saved profile for user ${userId}`);
        res.json({ success: true });

        // Fire-and-forget admin notification for new signups only. Awaiting
        // would delay the iOS app for no good reason since the user does not
        // care about the email roundtrip.
        if (isNewProfile) {
            notifyAdmin({
                subject: `New EmotionLock account: ${cleanFirstName} ${cleanLastName}`,
                lines: [
                    `${cleanFirstName} ${cleanLastName} just created an account.`,
                    '',
                    `Country: ${countryDisplayName(signupCountry)}`,
                    `Heard via: ${(typeof referralSource === 'string' && referralSource.trim()) ? referralSource.trim().slice(0, 500) : 'not answered'}`,
                    '',
                    `Email:   ${cleanEmail}`,
                    `User ID: ${userId}`,
                    `Time:    ${adminNotifyTimestamp()} (Europe/Amsterdam)`,
                    '',
                    'View in Command Center: https://emotionlock.app/command',
                ],
            }).catch(() => {});
            // The welcome email to the new user is sent by the Supabase email
            // automation A0_welcome (send-email edge function), not from here.
        }
    } catch (err) {
        console.error('[profile] Unexpected error:', err);
        res.status(500).json({ error: 'Unexpected error. Please try again.' });
    }
});

// Delete account — required by Apple App Store policy.
// Must work even when in-memory state is empty (e.g. cold Railway restart
// before any /status call). Source of truth is Supabase + MetaAPI.
app.delete('/delete-account/:userId', deleteAccountLimiter, async (req, res) => {
    const { userId } = req.params;

    if (!UUID_V4_RE.test(userId)) {
        return res.status(400).json({ error: 'Invalid userId format.' });
    }

    try {
        // Resolve the MetaAPI account ID from BOTH sources. In-memory if loaded,
        // otherwise Supabase. We must NOT 404 just because the user hasn't
        // opened the app this session — Apple requires deletion to succeed
        // for any account that exists server-side.
        let metaApiAccountId = userStates[userId]?.metaApiAccountId ?? null;
        if (!metaApiAccountId) {
            const { data: row } = await supabase
                .from('purchases')
                .select('meta_api_account_id')
                .eq('user_id', userId)
                .maybeSingle();
            metaApiAccountId = row?.meta_api_account_id ?? null;
        }

        // MetaAPI cleanup: undeploy AND delete the account so we stop paying
        // MetaAPI's hourly cost. Failure here must not block the rest of
        // the deletion — we log and continue.
        if (metaApiAccountId) {
            try {
                await undeployAndDeleteMetaApiAccount(metaApiAccountId);
            } catch (e) {
                console.log(`[delete-account] MetaKit cleanup warning for ${userId}:`, e.message);
            }
        }

        // Drop in-memory state if present. Idempotent — safe to call even
        // when the entry doesn't exist.
        delete userStates[userId];
        invalidateSubscriptionCache(userId);

        // Supabase cleanup. We DELETE the purchases row entirely so a
        // re-installing user gets a clean slate. Apple still has the
        // receipt history server-side via App Store Server Notifications,
        // so we are not losing audit trail for refunds.
        const { error: purchaseErr } = await supabase
            .from('purchases')
            .delete()
            .eq('user_id', userId);
        if (purchaseErr) {
            console.error(`[delete-account] Supabase purchases delete failed for ${userId}:`, purchaseErr.message);
        }

        // Profile data (GDPR).
        const { error: profileErr } = await supabase
            .from('profiles')
            .delete()
            .eq('user_id', userId);
        if (profileErr) {
            console.error(`[delete-account] Supabase profiles delete failed for ${userId}:`, profileErr.message);
        }

        // Email marketing state. We do NOT delete the email_contacts row: the
        // send history in email_sends/email_automation_runs references it, and
        // dropping it would silently rewrite the reporting numbers. Setting the
        // status to 'unsubscribed' is enough to stop every future mail, because
        // email_claim_automation_targets only ever selects subscribed contacts.
        // Without this, a deleted account keeps receiving automation mails.
        const { error: contactErr } = await supabase
            .from('email_contacts')
            .update({ status: 'unsubscribed' })
            .eq('user_id', String(userId).toLowerCase());
        if (contactErr) {
            console.error(`[delete-account] email_contacts unsubscribe failed for ${userId}:`, contactErr.message);
        }

        console.log(`Account deleted for user ${userId}`);
        res.json({ success: true });
    } catch (err) {
        console.error(`Delete account error for ${userId}:`, err.message);
        res.status(500).json({ error: 'Failed to delete account. Please try again.' });
    }
});

const PORT = process.env.PORT || 3000;
// After a restart the trade poller only knew users whose app had called
// /status since. A user who traded with the app closed was not tracked and got
// no lock push until he opened the app. Restore recently active users with a
// connected, deployed MT5 account right away. Keys use upper case, the spelling
// the iOS app sends (initUser adopts the state if a caller spells it otherwise).
const STARTUP_RESTORE_DAYS = 7;
const STARTUP_RESTORE_MAX = 300;

async function restoreActiveUsersOnStartup() {
    try {
        const since = new Date(Date.now() - STARTUP_RESTORE_DAYS * 24 * 3600 * 1000).toISOString();
        const { data: rows, error } = await supabase
            .from('purchases')
            .select('user_id')
            .not('meta_api_account_id', 'is', null)
            .not('mt5_server', 'is', null)
            .is('meta_api_undeployed_at', null)
            .gte('last_seen_at', since)
            .order('last_seen_at', { ascending: false })
            .limit(STARTUP_RESTORE_MAX);
        if (error) {
            console.error('[startup-restore] Supabase query failed:', error.message);
            return;
        }
        let restored = 0;
        for (const row of (rows ?? [])) {
            const userId = String(row.user_id || '').toUpperCase();
            if (!UUID_V4_RE.test(userId)) continue;
            if (userStates[userId] || userStates[userId.toLowerCase()]) continue; // app got there first
            try {
                if (!(await isSubscriptionActive(userId))) continue;
                if (userStates[userId] || userStates[userId.toLowerCase()]) continue;
                initUser(userId);
                const restoredUser = userStates[userId];
                restoredUser._restoring = restoreUserFromSupabase(userId, restoredUser, null);
                try { await restoredUser._restoring; } finally { restoredUser._restoring = null; }
                restored++;
            } catch (e) {
                console.error(`[startup-restore] ${userId.slice(0,8)} failed:`, e.message);
            }
            // Spread the MetaAPI deploy calls that a restore triggers.
            await new Promise(r => setTimeout(r, 500));
        }
        console.log(`[startup-restore] restored ${restored} of ${(rows ?? []).length} recently active user(s)`);
    } catch (e) {
        console.error('[startup-restore] failed:', e.message);
    }
}

app.listen(PORT, () => {
    console.log(`EmotionLock backend running on port ${PORT}`);
    metakit.init({ notifyAdmin, adminNotifyTimestamp });
    restoreActiveUsersOnStartup();
});

// =====================
// Scout Agents (Reddit + X) — removed 2026-08-21.
// These polled Reddit every 30 min and X every 15 min, and did an unindexed
// `select ... where url = ?` against the ever-growing `opportunities` table
// for every matching post before inserting. opportunities.url was never
// indexed, so this was a full table scan per match, run forever, and was
// identified as the dominant driver of the Supabase Disk IO Budget
// exhaustion on 2026-08-20/21. Removed entirely rather than just indexed,
// per Bart's call to drop Reddit/X scouting altogether.
// =====================

// =====================
// Weekly Stats Digest
// "NL" -> "Netherlands (NL)". Falls back to the raw code if ICU doesn't know it.
function countryDisplayName(code) {
    const c = String(code || '').trim().toUpperCase();
    if (!c) return 'unknown';
    try {
        const name = new Intl.DisplayNames(['en'], { type: 'region' }).of(c);
        return name && name !== c ? `${name} (${c})` : c;
    } catch {
        return c;
    }
}

// Country + "heard via" for admin notifications, so every admin mail shows the
// same context as the signup mail. Best effort: never throws, falls back to
// 'unknown' / 'not answered'.
async function adminUserContext(userId) {
    const uid = String(userId || '').toLowerCase();
    let country = '', heardVia = '';
    try {
        const { data: c } = await supabase.from('email_contacts').select('country').eq('user_id', uid).not('country', 'is', null).limit(1).maybeSingle();
        country = c?.country ?? '';
    } catch {}
    try {
        const { data: a } = await supabase.from('attributions').select('source').ilike('user_id', uid).limit(1).maybeSingle();
        heardVia = (a?.source ?? '').trim();
    } catch {}
    return { country: countryDisplayName(country), heardVia: heardVia || 'not answered' };
}

// Sends a transactional notification email to the admin through the
// Supabase `send-email` edge function (Gmail API via Google Workspace), the
// same sending path as all user-facing email. Every send is also logged in
// `email_sends` with template_key 'admin_notify', so failures are visible in
// Supabase. Used for one-off events (new profile, MT5 connect, new license
// purchase). Fire-and-forget on the caller side: never throws and never
// blocks the request.
function escapeHtml(str) {
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

async function notifyAdmin({ subject, lines }) {
    const supabaseUrl = process.env.SUPABASE_URL;
    const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
    if (!supabaseUrl || !serviceKey) {
        console.warn('[notify] SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY missing, admin notification skipped:', subject);
        return;
    }
    try {
        const text = Array.isArray(lines) ? lines.join('\n') : String(lines);
        const html = `<pre style="font-family:Menlo,Consolas,monospace;font-size:13px;line-height:1.5;white-space:pre-wrap">${escapeHtml(text)}</pre>`;
        const res = await fetch(`${supabaseUrl}/functions/v1/send-email`, {
            method: 'POST',
            headers: {
                'apikey': serviceKey,
                'Authorization': `Bearer ${serviceKey}`,
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                to: process.env.ADMIN_EMAIL || 'bart@emotionlock.app',
                subject,
                text,
                html,
                kind: 'transactional',
                templateKey: 'admin_notify',
            }),
        });
        if (!res.ok) {
            const err = await res.text();
            console.error('[notify] Failed to send admin notification:', res.status, err.slice(0, 500));
        }
    } catch (err) {
        console.error('[notify] Error sending admin notification:', err?.message ?? err);
    }
}

// Transactional mail to a user through the same send-email edge function.
// Returns 'sent' or a short reason. Never throws.
async function sendUserMail({ to, subject, text, html, templateKey }) {
    const supabaseUrl = process.env.SUPABASE_URL;
    const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
    if (!supabaseUrl || !serviceKey) return 'mail not configured';
    try {
        const res = await fetch(`${supabaseUrl}/functions/v1/send-email`, {
            method: 'POST',
            headers: {
                'apikey': serviceKey,
                'Authorization': `Bearer ${serviceKey}`,
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ to, subject, text, html, kind: 'transactional', templateKey, replyTo: 'support@emotionlock.app' }),
            signal: AbortSignal.timeout(30000),
        });
        if (res.ok) {
            const data = await res.json().catch(() => ({}));
            return data?.skipped ? `skipped (${data.reason})` : 'sent';
        }
        return `failed (HTTP ${res.status})`;
    } catch (err) {
        return `failed (${err?.message ?? err})`;
    }
}

// Same as notifyAdmin, but skips the mail when one with exactly this subject
// was already sent (looked up in `email_sends`, so it survives restarts).
// Put everything that should trigger a new mail in the subject. When the
// lookup fails the mail is sent anyway: a duplicate beats a missed alert.
async function notifyAdminOnce({ subject, lines }) {
    try {
        const { data, error } = await supabase
            .from('email_sends')
            .select('id')
            .eq('template_key', 'admin_notify')
            .eq('subject', subject)
            .eq('status', 'sent')
            .limit(1);
        if (!error && Array.isArray(data) && data.length > 0) {
            console.log('[notify] already sent earlier, skipped:', subject);
            return;
        }
        if (error) console.warn('[notify] dedupe lookup failed, sending anyway:', error.message);
    } catch (err) {
        console.warn('[notify] dedupe lookup error, sending anyway:', err?.message ?? err);
    }
    return notifyAdmin({ subject, lines });
}

// Startup self-test: confirms send-email accepts this backend's key without
// sending anything. An empty body passes auth and then returns 400; a 401/403
// means admin notifications would be rejected. Result goes to the Railway log.
async function checkAdminNotifyAuth() {
    const supabaseUrl = process.env.SUPABASE_URL;
    const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
    if (!supabaseUrl || !serviceKey) return;
    try {
        const res = await fetch(`${supabaseUrl}/functions/v1/send-email`, {
            method: 'POST',
            headers: { 'apikey': serviceKey, 'Authorization': `Bearer ${serviceKey}`, 'Content-Type': 'application/json' },
            body: '{}',
        });
        if (res.status === 400) console.log('[notify] self-test OK: send-email accepts backend key');
        else console.error(`[notify] self-test FAILED: send-email returned ${res.status}, admin mails will not arrive`);
    } catch (err) {
        console.error('[notify] self-test error:', err?.message ?? err);
    }
}
setTimeout(() => { checkAdminNotifyAuth(); }, 10 * 1000);

// Formats the current moment in the Europe/Amsterdam timezone so the
// notification emails read consistently regardless of where Railway runs.
function adminNotifyTimestamp() {
    return new Date().toLocaleString('nl-NL', {
        timeZone: 'Europe/Amsterdam',
        dateStyle: 'short',
        timeStyle: 'short',
    });
}

// Sends a Monday morning email summary to the admin via notifyAdmin
// (Supabase send-email edge function, Gmail API via Google Workspace).
// The community opportunities section was dropped: the scout agents were
// removed on 2026-08-21, so that table stays empty.
// =====================
async function sendWeeklyStatsDigest() {
    try {
        const { data: users, error } = await supabase.from('user_overview').select('has_license, has_active_subscription, has_mt5');
        if (error) throw new Error(error.message);

        const totalUsers    = users?.length ?? 0;
        const activeLicense = users?.filter(u => u.has_license).length ?? 0;
        const activeSub     = users?.filter(u => u.has_active_subscription).length ?? 0;
        const mt5Connected  = users?.filter(u => u.has_mt5).length ?? 0;

        const dateStr = new Date().toLocaleDateString('en-GB', {
            weekday: 'long', year: 'numeric', month: 'long', day: 'numeric',
            timeZone: 'Europe/Amsterdam'
        });

        await notifyAdmin({
            subject: `EmotionLock Weekly, ${dateStr}`,
            lines: [
                'EmotionLock Weekly Stats Digest',
                dateStr,
                '',
                'USERS',
                `Total accounts:       ${totalUsers}`,
                `License activated:    ${activeLicense}`,
                `Active subscription:  ${activeSub}`,
                `MT5 connected:        ${mt5Connected}`,
                '',
                'Review Command Center: https://emotionlock.app/command',
            ],
        });
        console.log('[Digest] Weekly stats digest sent.');
    } catch (err) {
        console.error('[Digest] Error generating weekly digest:', err?.message ?? err);
    }
}

// Schedule: every Monday at 07:00 Europe/Amsterdam
// setInterval cannot handle timezone-aware scheduling, so we use a simple
// check: run every hour, send only when it is Monday 07:xx Amsterdam time.
setInterval(async () => {
    const now = new Date();
    const amsterdam = new Date(now.toLocaleString('en-US', { timeZone: 'Europe/Amsterdam' }));
    if (amsterdam.getDay() === 1 && amsterdam.getHours() === 7 && amsterdam.getMinutes() < 60) {
        await sendWeeklyStatsDigest();
    }
}, 60 * 60 * 1000); // check every hour
