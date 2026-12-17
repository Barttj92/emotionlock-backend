'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { createReferrals, _test } = require('../referrals');
const { extractCodeCandidates, normalizeCode, normalizeEmail, redeemUrl, availableAt } = _test;

// ---------- pure helpers ----------

test('extractCodeCandidates finds codes in free text', () => {
    assert.deepStrictEqual(extractCodeCandidates('EL-BART'), ['EL-BART']);
    assert.deepStrictEqual(extractCodeCandidates('el bart7'), ['EL-BART7']);
    assert.deepStrictEqual(extractCodeCandidates('via el bart7 on discord'), []);
    assert.deepStrictEqual(extractCodeCandidates('en el youtube'), []);
    assert.deepStrictEqual(extractCodeCandidates('elite trader'), []);
    assert.deepStrictEqual(extractCodeCandidates('A friend, code EL_bart'), ['EL-BART']);
    assert.deepStrictEqual(extractCodeCandidates('A YouTuber'), []);
    assert.deepStrictEqual(extractCodeCandidates('hello'), []);
    assert.deepStrictEqual(extractCodeCandidates(''), []);
    assert.deepStrictEqual(extractCodeCandidates(null), []);
    assert.ok(extractCodeCandidates('EL-ANNA and EL-BART').includes('EL-BART'));
});

test('normalizeCode', () => {
    assert.strictEqual(normalizeCode('bart'), 'EL-BART');
    assert.strictEqual(normalizeCode('EL-bart7'), 'EL-BART7');
    assert.strictEqual(normalizeCode(' el bart '), 'EL-BART');
    assert.strictEqual(normalizeCode('ab'), null);
    assert.strictEqual(normalizeCode('bart!'), null);
    assert.strictEqual(normalizeCode('averyveryverylongname'), null);
});

test('normalizeEmail treats +tags and gmail dots as one inbox', () => {
    assert.strictEqual(normalizeEmail('Jan.Sen+test@Gmail.com'), 'jansen@gmail.com');
    assert.strictEqual(normalizeEmail('a.b+x@outlook.com'), 'a.b@outlook.com');
    assert.strictEqual(normalizeEmail('nope'), null);
});

test('redeemUrl and hold period', () => {
    assert.strictEqual(redeemUrl('ABC123'), 'https://apps.apple.com/redeem?ctx=offercodes&id=6761029186&code=ABC123');
    assert.strictEqual(availableAt('2027-01-01T10:00:00Z').toISOString(), '2027-01-31T10:00:00.000Z');
});

// ---------- in-memory Supabase fake ----------

const DEFAULTS = { referrals: { status: 'signed_up', friend_mail_sent_at: null, friend_code_id: null, created_at: '2027-01-05T11:00:00.000Z' } };

function fakeSupabase(tables) {
    const db = tables;
    let idSeq = 1;
    const match = (row, filters) => filters.every(f => f(row));
    function query(table) {
        const filters = [];
        let op = 'select', payload = null, opts = {}, limitN = Infinity, headCount = false, returning = false;
        const q = {
            select(_cols, o) { if (op === 'select' && o?.head) headCount = true; if (op !== 'select') returning = true; return q; },
            eq(c, v) { filters.push(r => r[c] === v); return q; },
            neq(c, v) { filters.push(r => r[c] !== v); return q; },
            order() { return q; },
            ilike(c, v) { filters.push(r => String(r[c] ?? '').toLowerCase() === String(v).toLowerCase()); return q; },
            is(c, v) { filters.push(r => (r[c] ?? null) === v); return q; },
            not(c, _o, v) { filters.push(r => (r[c] ?? null) !== v); return q; },
            lte(c, v) { filters.push(r => r[c] <= v); return q; },
            gte(c, v) { filters.push(r => r[c] >= v); return q; },
            limit(n) { limitN = n; return q; },
            update(p) { op = 'update'; payload = p; return q; },
            upsert(p, o) { op = 'upsert'; payload = p; opts = o || {}; return q; },
            in(c, vs) { filters.push(r => vs.includes(r[c])); return q; },
            maybeSingle() { return run().then(r => ({ data: r.data?.[0] ?? null, error: null })); },
            then(res, rej) { return run().then(res, rej); },
        };
        function run() {
            const rows = db[table] || (db[table] = []);
            if (op === 'select') {
                const out = rows.filter(r => match(r, filters)).slice(0, limitN).map(r => ({ ...r }));
                return Promise.resolve(headCount ? { count: out.length, data: null, error: null } : { data: out, error: null });
            }
            if (op === 'update') {
                const hit = rows.filter(r => match(r, filters));
                hit.forEach(r => Object.assign(r, payload));
                return Promise.resolve({ data: returning ? hit.map(r => ({ id: r.id })) : null, error: null });
            }
            const key = opts.onConflict;
            const existing = rows.find(r => r[key] === payload[key]);
            if (existing) { if (!opts.ignoreDuplicates) Object.assign(existing, payload); }
            else rows.push({ id: `id${idSeq++}`, ...(DEFAULTS[table] || {}), ...payload });
            return Promise.resolve({ data: null, error: null });
        }
        return q;
    }
    return {
        db,
        from: query,
        rpc(name, args) {
            if (name === 'assign_friend_code') {
                const ref = db.referrals.find(r => r.id === args.p_referral_id);
                if (ref.friend_code_id) { const c = db.referral_offer_codes.find(x => x.id === ref.friend_code_id); return Promise.resolve({ data: [{ id: c.id, code: c.code }], error: null }); }
                const c = db.referral_offer_codes.find(x => x.kind === 'friend_discount' && !x.assigned_user_id);
                if (!c) return Promise.resolve({ data: [], error: null });
                c.assigned_user_id = ref.referred_user_id; ref.friend_code_id = c.id;
                return Promise.resolve({ data: [{ id: c.id, code: c.code }], error: null });
            }
            if (name !== 'assign_referral_offer_code') throw new Error(name);
            const row = db.referral_offer_codes.find(c => c.kind === args.p_kind && !c.assigned_user_id && !args.p_exclude_offers.includes(c.offer_name));
            if (!row) return Promise.resolve({ data: [], error: null });
            row.assigned_user_id = args.p_user_id;
            return Promise.resolve({ data: [{ id: row.id, code: row.code, offer_name: row.offer_name }], error: null });
        },
    };
}

const REF = 'aaaaaaaa-0000-4000-8000-000000000001';
const FRIEND = 'bbbbbbbb-0000-4000-8000-000000000002';

function setup(overrides = {}) {
    const sb = fakeSupabase({
        referrers: [{ id: 'r1', user_id: REF, email: 'bart@example.com', first_name: 'Bart', code: 'EL-BART' }],
        referrals: [],
        referral_rewards: [],
        referral_offer_codes: [{ id: 'c1', kind: 'friend_discount', offer_name: 'friend20', code: 'CODE1' }],
        profiles: [
            { user_id: REF.toUpperCase(), first_name: 'Bart', email: 'bart@example.com' },
            { user_id: FRIEND.toUpperCase(), first_name: 'Anna', email: 'anna@example.com' },
        ],
        purchases: [
            { user_id: REF.toUpperCase(), license_code: 'IAP-1', mt5_login: '111', mt5_server: 'Demo', app_trial_started_at: '2026-01-01T00:00:00Z' },
            { user_id: FRIEND.toUpperCase(), license_code: null, mt5_login: null, mt5_server: null, app_trial_started_at: null },
        ],
        ...overrides,
    });
    const mails = [];
    let clock = new Date('2027-01-05T12:00:00Z');
    const svc = createReferrals({
        supabase: sb,
        sendUserMail: async (m) => { mails.push(m); return 'sent'; },
        notifyAdmin: async () => {},
        notifyAdminOnce: async () => {},
        enabled: () => true,
        now: () => clock,
    });
    return { sb, svc, mails, setClock: (d) => { clock = new Date(d); } };
}

const friendPurchase = (sb) => sb.db.purchases.find(p => p.user_id === FRIEND.toUpperCase());

test('full flow: link, trial mail, purchase, reward after 30 days', async () => {
    const { sb, svc, mails, setClock } = setup();
    assert.strictEqual(await svc.onAttribution(FRIEND.toUpperCase(), 'my friend EL-bart'), 'linked');
    assert.strictEqual(await svc.onAttribution(FRIEND.toUpperCase(), 'EL-BART'), 'linked', 'repeat is harmless');
    assert.strictEqual(sb.db.referrals.length, 1);
    assert.strictEqual(sb.db.referrals[0].referred_user_id, FRIEND);

    Object.assign(friendPurchase(sb), { mt5_login: '222', mt5_server: 'Demo', app_trial_started_at: '2027-01-05T12:00:00Z' });
    assert.strictEqual(await svc.onTrialStarted(FRIEND.toUpperCase()), 'sent');
    assert.strictEqual(mails[0].to, 'anna@example.com');
    assert.match(mails[0].text, /CODE1/);
    assert.match(mails[0].html, /apps\.apple\.com\/redeem/);
    assert.strictEqual(sb.db.referrals[0].status, 'trial_started');
    // Idempotent: a second call sends nothing.
    assert.strictEqual(await svc.onTrialStarted(FRIEND.toUpperCase()), 'already_sent');

    friendPurchase(sb).license_code = 'IAP-9';
    assert.strictEqual(await svc.onLicensePurchased(FRIEND), 'purchased');
    const reward = sb.db.referral_rewards[0];
    assert.strictEqual(reward.status, 'pending');
    assert.strictEqual(reward.amount_cents, 500);
    assert.strictEqual(mails[1].to, 'bart@example.com');

    await svc.runReferralJobs();
    assert.strictEqual(reward.status, 'pending', 'not before 30 days');
    setClock('2027-01-20T12:00:00Z');
    await svc.runReferralJobs();
    assert.strictEqual(reward.status, 'pending', 'still waiting after 15 days');
    setClock('2027-02-04T12:00:01Z');
    await svc.runReferralJobs();
    assert.strictEqual(reward.status, 'available');
    assert.strictEqual(sb.db.referrals[0].status, 'qualified');
    assert.ok(mails.some(m => m.templateKey === 'referral_reward_available'));
});

test('unknown code, own code and existing customers are not linked', async () => {
    const { sb, svc } = setup();
    assert.strictEqual(await svc.onAttribution(FRIEND, 'EL-NOBODY'), 'unknown_code');
    assert.strictEqual(await svc.onAttribution(REF, 'EL-BART'), 'self');
    friendPurchase(sb).license_code = 'IAP-5';
    assert.strictEqual(await svc.onAttribution(FRIEND, 'EL-BART'), 'already_customer');
    assert.strictEqual(sb.db.referrals.length, 0);
});

test('self-referral by +alias email is voided at trial start', async () => {
    const { sb, svc, mails } = setup();
    sb.db.profiles[1].email = 'bart+2@example.com';
    await svc.onAttribution(FRIEND, 'EL-BART');
    Object.assign(friendPurchase(sb), { mt5_login: '222', mt5_server: 'Demo', app_trial_started_at: '2027-01-05T12:00:00Z' });
    assert.strictEqual(await svc.onTrialStarted(FRIEND), 'void');
    assert.strictEqual(sb.db.referrals[0].void_reason, 'self_referral_email');
    assert.strictEqual(mails.length, 0);
});

test('self-referral with the referrer MT5 account is voided', async () => {
    const { sb, svc } = setup();
    await svc.onAttribution(FRIEND, 'EL-BART');
    Object.assign(friendPurchase(sb), { mt5_login: '111', mt5_server: 'demo', app_trial_started_at: '2027-01-05T12:00:00Z' });
    assert.strictEqual(await svc.onTrialStarted(FRIEND), 'void');
    assert.strictEqual(sb.db.referrals[0].void_reason, 'self_referral_mt5');
});

test('MT5 account seen on an earlier install is voided', async () => {
    const { sb, svc } = setup();
    sb.db.purchases.push({ user_id: 'CCCCCCCC-0000-4000-8000-000000000003', license_code: null, mt5_login: '333', mt5_server: 'Demo', app_trial_started_at: '2026-12-01T00:00:00Z' });
    await svc.onAttribution(FRIEND, 'EL-BART');
    Object.assign(friendPurchase(sb), { mt5_login: '333', mt5_server: 'Demo', app_trial_started_at: '2027-01-05T12:00:00Z' });
    assert.strictEqual(await svc.onTrialStarted(FRIEND), 'void');
    assert.strictEqual(sb.db.referrals[0].void_reason, 'mt5_account_seen_before');
});

test('empty code pool: no mail now, retried by the job once codes exist', async () => {
    const { sb, svc, mails } = setup({ referral_offer_codes: [] });
    await svc.onAttribution(FRIEND, 'EL-BART');
    Object.assign(friendPurchase(sb), { mt5_login: '222', mt5_server: 'Demo', app_trial_started_at: '2027-01-05T12:00:00Z' });
    assert.strictEqual(await svc.onTrialStarted(FRIEND), 'no_codes');
    assert.strictEqual(mails.length, 0);
    sb.db.referral_offer_codes.push({ id: 'c9', kind: 'friend_discount', offer_name: 'friend20', code: 'NEW1' });
    await svc.runReferralJobs();
    assert.strictEqual(mails.length, 1);
    assert.match(mails[0].text, /NEW1/);
});

test('refund before the reward unlocks voids it', async () => {
    const { sb, svc } = setup();
    await svc.onAttribution(FRIEND, 'EL-BART');
    friendPurchase(sb).license_code = 'IAP-9';
    await svc.onLicensePurchased(FRIEND);
    assert.strictEqual(await svc.onLicenseRefunded(FRIEND.toUpperCase()), 'void');
    assert.strictEqual(sb.db.referral_rewards[0].status, 'void');
    assert.strictEqual(sb.db.referrals[0].status, 'void');
});

test('license gone at day 30 voids the reward', async () => {
    const { sb, svc, setClock } = setup();
    await svc.onAttribution(FRIEND, 'EL-BART');
    friendPurchase(sb).license_code = 'IAP-9';
    await svc.onLicensePurchased(FRIEND);
    friendPurchase(sb).license_code = null;
    setClock('2027-02-05T00:00:00Z');
    await svc.runReferralJobs();
    assert.strictEqual(sb.db.referral_rewards[0].status, 'void');
});

test('disabled flag makes everything a no-op', async () => {
    const sb = fakeSupabase({ referrers: [], referrals: [] });
    const svc = createReferrals({ supabase: sb, sendUserMail: async () => 'sent', notifyAdmin: async () => {}, notifyAdminOnce: async () => {}, enabled: () => false });
    assert.strictEqual(await svc.onAttribution(FRIEND, 'EL-BART'), 'disabled');
    assert.strictEqual(await svc.onTrialStarted(FRIEND), 'disabled');
    assert.strictEqual(await svc.onLicensePurchased(FRIEND), 'disabled');
    await svc.runReferralJobs();
});

test('parallel trial hooks send one code and one mail', async () => {
    const { sb, svc, mails } = setup({ referral_offer_codes: [
        { id: 'c1', kind: 'friend_discount', offer_name: 'friend20', code: 'CODE1' },
        { id: 'c2', kind: 'friend_discount', offer_name: 'friend20', code: 'CODE2' }] });
    await svc.onAttribution(FRIEND, 'EL-BART');
    Object.assign(friendPurchase(sb), { mt5_login: '222', mt5_server: 'Demo', app_trial_started_at: '2027-01-05T12:00:00Z' });
    await Promise.all([svc.onTrialStarted(FRIEND), svc.onTrialStarted(FRIEND)]);
    assert.strictEqual(mails.length, 1);
    assert.strictEqual(sb.db.referral_offer_codes.filter(c => c.assigned_user_id).length, 1);
});

test('purchase without a trial hook still runs the self-referral checks', async () => {
    const { sb, svc } = setup();
    sb.db.profiles[1].email = 'bart+alt@example.com';
    await svc.onAttribution(FRIEND, 'EL-BART');
    friendPurchase(sb).license_code = 'IAP-9';
    assert.strictEqual(await svc.onLicensePurchased(FRIEND), 'void');
    assert.strictEqual(sb.db.referral_rewards.length, 0);
});

test('a code added after the trial started does not count', async () => {
    const { sb, svc } = setup();
    friendPurchase(sb).app_trial_started_at = '2027-01-04T12:00:00Z';
    assert.strictEqual(await svc.onAttribution(FRIEND, 'EL-BART'), 'too_late');
    assert.strictEqual(sb.db.referrals.length, 0);
});

test('refund between jobs is not overwritten to qualified', async () => {
    const { sb, svc, setClock } = setup();
    await svc.onAttribution(FRIEND, 'EL-BART');
    friendPurchase(sb).license_code = 'IAP-9';
    await svc.onLicensePurchased(FRIEND);
    await svc.onLicenseRefunded(FRIEND);
    setClock('2027-01-20T00:00:00Z');
    await svc.runReferralJobs();
    assert.strictEqual(sb.db.referrals[0].status, 'void');
    assert.strictEqual(sb.db.referral_rewards[0].status, 'void');
});
