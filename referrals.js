'use strict';

// Referral program (D-081).
//
// Flow:
//   1. A user creates a code like EL-BART in their referral page on the website.
//   2. A friend types that code in "How did you hear about us?" in the app.
//      /profile and /attribution call onAttribution(): we link the friend to
//      the referrer (status signed_up).
//   3. The friend's first MT5 connect starts the trial: onTrialStarted() runs
//      the self-referral checks, takes one Apple offer code (20% off the MT5
//      Activation) from referral_offer_codes and mails it to the friend.
//   4. The friend buys the license (with or without the code): onLicensePurchased()
//      creates a EUR 5 reward with status pending, available 30 days later.
//   5. runReferralJobs() (hourly) makes due rewards available when the license
//      still stands, and retries friend mails that waited for new codes.
//   6. A refund or revoke of the license: onLicenseRefunded() voids it.
//
// Rewards are never mentioned in the app (Apple 3.2.2): only on the website
// and in mails. Everything is a no-op unless REFERRALS_ENABLED=1.

const APP_STORE_ID = '6761029186';
const REWARD_CENTS = 500;
const HOLD_DAYS = 30; // D-081: 30 days, Apple refunds can come weeks after purchase
const FRIEND_MAIL_RETRY_DAYS = 7;
const LOW_POOL_THRESHOLD = 20;
const PORTAL_URL = 'https://emotionlock.app/referral';

// ---------- pure helpers (tested) ----------

// Every code that could be in a free-text answer: "EL-BART", "via EL_bart7",
// "el.bart". The separator is required (- _ .) so normal words never match
// ("en el youtube", "elite"). A bare "el bart" counts only when it is the whole
// answer. Returns canonical "EL-XXXX" strings, unique, in order.
function extractCodeCandidates(source) {
    if (typeof source !== 'string' || !source.trim()) return [];
    const up = source.toUpperCase();
    const out = new Set();
    const re = /(?:^|[^A-Z0-9])EL[-_.]([A-Z0-9]{3,12})(?![A-Z0-9])/g;
    let m;
    while ((m = re.exec(up)) !== null) {
        out.add(`EL-${m[1]}`);
        re.lastIndex = m.index + 1;
    }
    const whole = up.trim().match(/^EL\s+([A-Z0-9]{3,12})$/);
    if (whole) out.add(`EL-${whole[1]}`);
    return [...out];
}

// "Bart", "EL-bart", "el bart7" -> "EL-BART7". null when not a valid code.
function normalizeCode(input) {
    if (typeof input !== 'string') return null;
    let s = input.trim().toUpperCase().replace(/\s+/g, '');
    s = s.replace(/^EL[-_.]?/, '');
    if (!/^[A-Z0-9]{3,12}$/.test(s)) return null;
    return `EL-${s}`;
}

// Same inbox check: lowercase, drop +tags, drop dots for Gmail.
function normalizeEmail(email) {
    if (typeof email !== 'string' || !email.includes('@')) return null;
    let [local, domain] = email.trim().toLowerCase().split('@');
    local = local.split('+')[0];
    if (domain === 'gmail.com' || domain === 'googlemail.com') {
        local = local.replace(/\./g, '');
        domain = 'gmail.com';
    }
    return `${local}@${domain}`;
}

function redeemUrl(code) {
    return `https://apps.apple.com/redeem?ctx=offercodes&id=${APP_STORE_ID}&code=${encodeURIComponent(code)}`;
}

function availableAt(purchasedAt) {
    return new Date(new Date(purchasedAt).getTime() + HOLD_DAYS * 24 * 3600 * 1000);
}

function formatDate(d) {
    return new Date(d).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'Europe/Amsterdam' });
}

function escapeHtml(str) {
    return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

// Plain mail layout: paragraphs, one dark button. Same voice as the other
// transactional mails (signed by Bart).
function renderMail({ paragraphs, button }) {
    const text = [...paragraphs, ...(button ? ['', `${button.label}: ${button.url}`] : []), '', 'Bart', 'EmotionLock'].join('\n');
    const p = paragraphs.map(l => l ? `<p style="margin:0 0 12px">${escapeHtml(l)}</p>` : '').join('');
    const b = button
        ? `<p style="margin:20px 0"><a href="${escapeHtml(button.url)}" style="display:inline-block;background:#141210;color:#ffffff;text-decoration:none;padding:12px 22px;border-radius:999px;font-weight:500">${escapeHtml(button.label)}</a></p>`
        : '';
    const html = `<div style="font-family:-apple-system,Segoe UI,Arial,sans-serif;font-size:15px;line-height:1.55;color:#141415">${p}${b}<p style="margin:16px 0 0">Bart<br>EmotionLock</p></div>`;
    return { text, html };
}

function friendDiscountMail({ firstName, referrerName, code }) {
    return {
        subject: `${referrerName || 'A friend'} gave you 20% off EmotionLock`,
        ...renderMail({
            paragraphs: [
                `Hi${firstName ? ` ${firstName}` : ''},`,
                '',
                `${referrerName || 'A friend'} invited you to EmotionLock, so you get 20% off the MT5 Activation.`,
                'Your free trial runs as usual. When you want to keep EmotionLock, use your personal code instead of buying in the app:',
                '',
                `Your code: ${code}`,
                '',
                'Tap the button below on your iPhone. The App Store opens with your code filled in, and EmotionLock unlocks right after. The code works once.',
            ],
            button: { label: 'Claim 20% off', url: redeemUrl(code) },
        }),
    };
}

function referrerPurchasedMail({ referrerName, friendName, unlockDate }) {
    return {
        subject: `${friendName || 'Your friend'} joined EmotionLock`,
        ...renderMail({
            paragraphs: [
                `Hi${referrerName ? ` ${referrerName}` : ''},`,
                '',
                `${friendName || 'A friend you invited'} just activated EmotionLock. Thanks for spreading the word.`,
                `Your €5 reward unlocks on ${unlockDate}, after a 30-day waiting period.`,
            ],
            button: { label: 'View your referrals', url: PORTAL_URL },
        }),
    };
}

function rewardAvailableMail({ referrerName }) {
    return {
        subject: 'Your €5 referral reward is ready',
        ...renderMail({
            paragraphs: [
                `Hi${referrerName ? ` ${referrerName}` : ''},`,
                '',
                'Your €5 reward is now available.',
                'Save it up and cash out from €25, or swap it for a free month of EmotionLock. You choose on your referral page.',
            ],
            button: { label: 'Open your referral page', url: PORTAL_URL },
        }),
    };
}

// ---------- service ----------

function createReferrals({ supabase, sendUserMail, notifyAdmin, notifyAdminOnce, enabled = () => process.env.REFERRALS_ENABLED === '1', now = () => new Date() }) {
    const log = (msg) => console.log(`[referral] ${msg}`);
    const short = (id) => String(id).slice(0, 8);
    const iso = () => now().toISOString();

    // Newest row wins when an id exists in more than one case or row.
    async function getProfile(userId) {
        const { data, error } = await supabase.from('profiles')
            .select('user_id, first_name, email, created_at')
            .ilike('user_id', userId)
            .order('created_at', { ascending: false })
            .limit(1);
        if (error) throw new Error(`profile lookup: ${error.message}`);
        return data?.[0] || null;
    }

    async function getPurchase(userId) {
        const { data, error } = await supabase.from('purchases')
            .select('user_id, license_code, mt5_login, mt5_server, app_trial_started_at, created_at')
            .ilike('user_id', userId)
            .order('created_at', { ascending: false })
            .limit(1);
        if (error) throw new Error(`purchase lookup: ${error.message}`);
        return data?.[0] || null;
    }

    async function voidReferral(referralId, reason) {
        await supabase.from('referrals')
            .update({ status: 'void', void_reason: reason, updated_at: iso() })
            .eq('id', referralId)
            .neq('status', 'void');
        log(`referral ${short(referralId)} void: ${reason}`);
    }

    // Self-referral and repeat-account checks. Returns a void reason or null.
    // Runs at trial start and again at purchase, so a missed trial hook never
    // lets an unchecked referral earn a reward.
    async function ineligibleReason(uid, referrerRow) {
        const [friendProfile, friendPurchase, referrerPurchase] = await Promise.all([
            getProfile(uid), getPurchase(uid), getPurchase(referrerRow.user_id),
        ]);
        const a = normalizeEmail(friendProfile?.email);
        const b = normalizeEmail(referrerRow.email);
        if (a && b && a === b) return 'self_referral_email';
        const same = (p, q) => p?.mt5_login && q?.mt5_login && String(p.mt5_login) === String(q.mt5_login)
            && String(p.mt5_server || '').toLowerCase() === String(q.mt5_server || '').toLowerCase();
        if (same(friendPurchase, referrerPurchase)) return 'self_referral_mt5';
        if (friendPurchase?.mt5_login) {
            const { data: others, error } = await supabase.from('purchases')
                .select('user_id, mt5_server, app_trial_started_at')
                .eq('mt5_login', String(friendPurchase.mt5_login))
                .not('app_trial_started_at', 'is', null)
                .limit(20);
            if (error) throw new Error(`mt5 lookup: ${error.message}`);
            const startedAt = friendPurchase.app_trial_started_at ? new Date(friendPurchase.app_trial_started_at).getTime() : Infinity;
            const earlier = (others || []).some(o => String(o.user_id).toLowerCase() !== uid
                && String(o.mt5_server || '').toLowerCase() === String(friendPurchase.mt5_server || '').toLowerCase()
                && new Date(o.app_trial_started_at).getTime() < startedAt);
            if (earlier) return 'mt5_account_seen_before';
        }
        return null;
    }

    async function getReferrer(referrerId) {
        const { data } = await supabase.from('referrers')
            .select('id, user_id, email, first_name, code').eq('id', referrerId).maybeSingle();
        return data || null;
    }

    // Step 2. Called with the free-text "How did you hear about us?" answer.
    async function onAttribution(userId, source) {
        if (!enabled()) return 'disabled';
        const candidates = extractCodeCandidates(source);
        if (candidates.length === 0) return 'no_code';
        const uid = String(userId).toLowerCase();

        const { data: referrers, error } = await supabase.from('referrers')
            .select('id, user_id, code')
            .in('code', candidates);
        if (error) { log(`lookup failed for ${short(uid)}: ${error.message}`); return 'error'; }
        if (!referrers || referrers.length === 0) return 'unknown_code';
        const referrer = candidates.map(c => referrers.find(r => r.code === c)).find(Boolean);
        if (referrer.user_id === uid) return 'self';

        const purchase = await getPurchase(uid);
        if (purchase?.license_code) return 'already_customer';
        // A code added after the trial started does not count: the link must
        // exist before the friend sees the app work.
        if (purchase?.app_trial_started_at) {
            const { data: existing } = await supabase.from('referrals').select('id').eq('referred_user_id', uid).maybeSingle();
            if (!existing) return 'too_late';
        }

        const { error: insErr } = await supabase.from('referrals')
            .upsert({ referrer_id: referrer.id, referred_user_id: uid, matched_source: String(source).slice(0, 200) },
                { onConflict: 'referred_user_id', ignoreDuplicates: true });
        if (insErr) { log(`insert failed for ${short(uid)}: ${insErr.message}`); return 'error'; }
        log(`${short(uid)} linked to ${referrer.code}`);
        return 'linked';
    }

    // Takes the friend's code (atomic, one per referral) and mails it once.
    async function sendFriendCode(referral, friendProfile, referrerRow) {
        const { data, error } = await supabase.rpc('assign_friend_code', { p_referral_id: referral.id });
        if (error) { log(`code assign failed: ${error.message}`); return 'error'; }
        const codeRow = Array.isArray(data) ? data[0] : data;
        if (!codeRow) {
            notifyAdminOnce({
                subject: `[EmotionLock] Referral codes op (${iso().slice(0, 10)})`,
                lines: ['De voorraad 20%-codes voor vrienden is leeg. Een vriend wacht op zijn code.',
                    'Maak nieuwe one-time-use codes in App Store Connect en voeg ze toe in Command Center > Referrals.',
                    'Wachtende vrienden krijgen hun mail automatisch zodra er codes zijn.'],
            }).catch(() => {});
            return 'no_codes';
        }
        if (!friendProfile?.email) return 'no_email';
        // Claim the mail before sending, so parallel calls send it once.
        const { data: claimed } = await supabase.from('referrals')
            .update({ friend_mail_sent_at: iso(), updated_at: iso() })
            .eq('id', referral.id)
            .is('friend_mail_sent_at', null)
            .select('id');
        if (!claimed || claimed.length === 0) return 'already_sent';
        const mail = friendDiscountMail({ firstName: friendProfile.first_name, referrerName: referrerRow?.first_name, code: codeRow.code });
        const result = await sendUserMail({ to: friendProfile.email, subject: mail.subject, text: mail.text, html: mail.html, templateKey: 'referral_friend_code' });
        if (result !== 'sent') {
            // Release the claim so the hourly job tries again.
            await supabase.from('referrals').update({ friend_mail_sent_at: null }).eq('id', referral.id);
        }
        return result;
    }

    // Step 3. First MT5 connect.
    async function onTrialStarted(userId) {
        if (!enabled()) return 'disabled';
        const uid = String(userId).toLowerCase();
        const { data: referral } = await supabase.from('referrals')
            .select('id, referrer_id, referred_user_id, status, friend_mail_sent_at')
            .eq('referred_user_id', uid)
            .maybeSingle();
        if (!referral || referral.status === 'void') return 'none';
        if (referral.friend_mail_sent_at) return 'already_sent';
        const referrerRow = await getReferrer(referral.referrer_id);
        if (!referrerRow) return 'none';

        const reason = await ineligibleReason(uid, referrerRow);
        if (reason) { await voidReferral(referral.id, reason); return 'void'; }

        const [friendProfile, friendPurchase] = await Promise.all([getProfile(uid), getPurchase(uid)]);
        if (referral.status === 'signed_up') {
            await supabase.from('referrals').update({
                status: 'trial_started',
                trial_started_at: friendPurchase?.app_trial_started_at || iso(),
                updated_at: iso(),
            }).eq('id', referral.id).eq('status', 'signed_up');
        }
        if (friendPurchase?.license_code) return 'already_customer';
        const result = await sendFriendCode(referral, friendProfile, referrerRow);
        log(`friend code for ${short(uid)}: ${result}`);
        return result;
    }

    // Step 4. First license purchase of the friend.
    async function onLicensePurchased(userId) {
        if (!enabled()) return 'disabled';
        const uid = String(userId).toLowerCase();
        const { data: referral } = await supabase.from('referrals')
            .select('id, referrer_id, status')
            .eq('referred_user_id', uid)
            .maybeSingle();
        if (!referral) return 'none';
        if (!['signed_up', 'trial_started'].includes(referral.status)) return referral.status;
        const referrerRow = await getReferrer(referral.referrer_id);
        if (!referrerRow) return 'none';

        const reason = await ineligibleReason(uid, referrerRow);
        if (reason) { await voidReferral(referral.id, reason); return 'void'; }

        const purchasedAt = now();
        const { data: moved } = await supabase.from('referrals').update({
            status: 'purchased', purchased_at: purchasedAt.toISOString(), updated_at: purchasedAt.toISOString(),
        }).eq('id', referral.id).in('status', ['signed_up', 'trial_started']).select('id');
        if (!moved || moved.length === 0) return 'raced';

        const unlock = availableAt(purchasedAt);
        const { error } = await supabase.from('referral_rewards').upsert({
            referrer_id: referral.referrer_id, referral_id: referral.id, kind: 'cash',
            amount_cents: REWARD_CENTS, status: 'pending', available_at: unlock.toISOString(),
        }, { onConflict: 'referral_id', ignoreDuplicates: true });
        if (error) { log(`reward insert failed: ${error.message}`); return 'error'; }

        const friendProfile = await getProfile(uid);
        if (referrerRow.email) {
            const mail = referrerPurchasedMail({ referrerName: referrerRow.first_name, friendName: friendProfile?.first_name, unlockDate: formatDate(unlock) });
            sendUserMail({ to: referrerRow.email, subject: mail.subject, text: mail.text, html: mail.html, templateKey: 'referral_friend_purchased' }).catch(() => {});
        }
        notifyAdmin({
            subject: `[EmotionLock] Referral-aankoop via ${referrerRow.code}`,
            lines: [`User ${uid} kocht de licentie via referral ${referrerRow.code}.`, `€5 beloning beschikbaar op ${formatDate(unlock)}.`],
        }).catch(() => {});
        log(`${short(uid)} purchased, reward pending until ${unlock.toISOString()}`);
        return 'purchased';
    }

    // Step 6. Refund or revoke of the friend's license.
    async function onLicenseRefunded(userId) {
        const uid = String(userId).toLowerCase();
        const { data: referral } = await supabase.from('referrals')
            .select('id, status, referrer_id')
            .eq('referred_user_id', uid)
            .maybeSingle();
        if (!referral || referral.status === 'void') return 'none';
        await voidReferral(referral.id, 'refunded');
        const { data: voided } = await supabase.from('referral_rewards')
            .update({ status: 'void', updated_at: iso() })
            .eq('referral_id', referral.id)
            .in('status', ['pending', 'available'])
            .select('id');
        if (voided && voided.length > 0) return 'void';
        const { data: reward } = await supabase.from('referral_rewards')
            .select('status').eq('referral_id', referral.id).maybeSingle();
        if (reward && reward.status !== 'void') {
            notifyAdmin({
                subject: '[EmotionLock] Refund na referral-beloning',
                lines: [`User ${uid} kreeg een refund, maar de beloning staat al op "${reward.status}".`, 'Niets automatisch teruggedraaid. Bekijk het in Command Center > Referrals.'],
            }).catch(() => {});
        }
        return 'void';
    }

    // Step 5. Hourly.
    async function runReferralJobs() {
        if (!enabled()) return;

        const { data: due } = await supabase.from('referral_rewards')
            .select('id, referral_id, referrer_id')
            .eq('status', 'pending')
            .lte('available_at', iso())
            .limit(200);
        for (const reward of due || []) {
            try {
                const { data: referral } = await supabase.from('referrals')
                    .select('id, referred_user_id, status').eq('id', reward.referral_id).maybeSingle();
                const purchase = referral && referral.status !== 'void' ? await getPurchase(referral.referred_user_id) : null;
                if (!referral || referral.status === 'void' || !purchase?.license_code) {
                    if (referral && referral.status !== 'void') await voidReferral(referral.id, 'license_gone');
                    await supabase.from('referral_rewards').update({ status: 'void', updated_at: iso() }).eq('id', reward.id).eq('status', 'pending');
                    continue;
                }
                const { data: freed } = await supabase.from('referral_rewards')
                    .update({ status: 'available', updated_at: iso() })
                    .eq('id', reward.id).eq('status', 'pending')
                    .select('id');
                if (!freed || freed.length === 0) continue;
                await supabase.from('referrals').update({ status: 'qualified', qualified_at: iso(), updated_at: iso() })
                    .eq('id', referral.id).eq('status', 'purchased');
                const referrerRow = await getReferrer(reward.referrer_id);
                if (referrerRow?.email) {
                    const mail = rewardAvailableMail({ referrerName: referrerRow.first_name });
                    await sendUserMail({ to: referrerRow.email, subject: mail.subject, text: mail.text, html: mail.html, templateKey: 'referral_reward_available' });
                }
                log(`reward ${short(reward.id)} available`);
            } catch (e) {
                log(`reward ${short(reward.id)} skipped: ${e.message}`);
            }
        }

        // Friend mails that waited for new codes (or failed to send).
        const since = new Date(now().getTime() - FRIEND_MAIL_RETRY_DAYS * 24 * 3600 * 1000).toISOString();
        const { data: waiting } = await supabase.from('referrals')
            .select('referred_user_id')
            .in('status', ['signed_up', 'trial_started'])
            .is('friend_mail_sent_at', null)
            .gte('created_at', since)
            .limit(50);
        for (const r of waiting || []) {
            const p = await getPurchase(r.referred_user_id).catch(() => null);
            if (p?.app_trial_started_at) await onTrialStarted(r.referred_user_id).catch(e => log(`retry failed: ${e.message}`));
        }

        const { count } = await supabase.from('referral_offer_codes')
            .select('id', { count: 'exact', head: true })
            .eq('kind', 'friend_discount')
            .is('assigned_user_id', null);
        if (typeof count === 'number' && count < LOW_POOL_THRESHOLD) {
            notifyAdminOnce({
                subject: `[EmotionLock] Nog ${count} referral-codes over (week ${isoWeek(now())})`,
                lines: [`Er zijn nog ${count} ongebruikte 20%-codes voor vrienden.`, 'Maak nieuwe one-time-use codes in App Store Connect en voeg ze toe in Command Center > Referrals.'],
            }).catch(() => {});
        }
    }

    return { onAttribution, onTrialStarted, onLicensePurchased, onLicenseRefunded, runReferralJobs, enabled };
}

function isoWeek(d) {
    const t = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
    const day = t.getUTCDay() || 7;
    t.setUTCDate(t.getUTCDate() + 4 - day);
    const yearStart = new Date(Date.UTC(t.getUTCFullYear(), 0, 1));
    return `${t.getUTCFullYear()}-${Math.ceil(((t - yearStart) / 86400000 + 1) / 7)}`;
}

module.exports = {
    createReferrals,
    REWARD_CENTS,
    HOLD_DAYS,
    _test: { extractCodeCandidates, normalizeCode, normalizeEmail, redeemUrl, availableAt, friendDiscountMail, renderMail, isoWeek },
};
