'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');

const apple = require('../apple-notifications');
const { verifyChain, certHasOid, OID_APPLE_LEAF_DER, OID_APPLE_INTERMEDIATE_DER } = apple._internal;

// Apple Worldwide Developer Relations CA G6 (public, from apple.com/certificateauthority).
// The real intermediate of App Store signed transactions.
const WWDR_G6_B64 = 'MIIDFjCCApygAwIBAgIUIsGhRwp0c2nvU4YSycafPTjzbNcwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwSQXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMjEwMzE3MjAzNzEwWhcNMzYwMzE5MDAwMDAwWjB1MUQwQgYDVQQDDDtBcHBsZSBXb3JsZHdpZGUgRGV2ZWxvcGVyIFJlbGF0aW9ucyBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTELMAkGA1UECwwCRzYxEzARBgNVBAoMCkFwcGxlIEluYy4xCzAJBgNVBAYTAlVTMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEbsQKC94PrlWmZXnXgtxzdVJL8T0SGYngDRGpngn3N6PT8JMEb7FDi4bBmPhCnZ3/sq6PF/cGcKXWsL5vOteRhyJ45x3ASP7cOB+aao90fcpxSv/EZFbniAbNgZGhIhpIo4H6MIH3MBIGA1UdEwEB/wQIMAYBAf8CAQAwHwYDVR0jBBgwFoAUu7DeoVgziJqkipnevr3rr9rLJKswRgYIKwYBBQUHAQEEOjA4MDYGCCsGAQUFBzABhipodHRwOi8vb2NzcC5hcHBsZS5jb20vb2NzcDAzLWFwcGxlcm9vdGNhZzMwNwYDVR0fBDAwLjAsoCqgKIYmaHR0cDovL2NybC5hcHBsZS5jb20vYXBwbGVyb290Y2FnMy5jcmwwHQYDVR0OBBYEFD8vlCNR01DJmig97bB85c+lkGKZMA4GA1UdDwEB/wQEAwIBBjAQBgoqhkiG92NkBgIBBAIFADAKBggqhkjOPQQDAwNoADBlAjBAXhSq5IyKogMCPtw490BaB677CaEGJXufQB/EqZGd6CSjiCtOnuMTbXVXmxxcxfkCMQDTSPxarZXvNrkxU3TkUMI33yzvFVVRT4wxWJC994OsdcZ4+RGNsYDyR5gmdr0nDGg=';
const wwdrG6 = new crypto.X509Certificate(Buffer.from(WWDR_G6_B64, 'base64'));

test('OID DER encodings match Apple OIDs', () => {
    assert.strictEqual(OID_APPLE_LEAF_DER.toString('hex'), '060a2a864886f76364060b01');
    assert.strictEqual(OID_APPLE_INTERMEDIATE_DER.toString('hex'), '060a2a864886f76364060201');
});

test('real Apple WWDR G6 intermediate carries the intermediate OID, not the leaf OID', () => {
    assert.ok(wwdrG6.ca);
    assert.ok(certHasOid(wwdrG6, OID_APPLE_INTERMEDIATE_DER));
    assert.ok(!certHasOid(wwdrG6, OID_APPLE_LEAF_DER));
});

test('chain must have exactly 3 certificates', () => {
    assert.throws(() => verifyChain([WWDR_G6_B64, WWDR_G6_B64]), /exactly 3/);
    assert.throws(() => verifyChain(undefined), /exactly 3/);
});

test('a leaf without the App Store OID is rejected', () => {
    delete process.env.APPLE_JWS_OID_CHECK;
    assert.throws(() => verifyChain([WWDR_G6_B64, WWDR_G6_B64, WWDR_G6_B64]), /not an Apple App Store signing certificate/);
});

test('escape hatch turns the OID check into a log, other checks still apply', () => {
    process.env.APPLE_JWS_OID_CHECK = 'off';
    const warn = console.warn; console.warn = () => {};
    try {
        assert.throws(() => verifyChain([WWDR_G6_B64, WWDR_G6_B64, WWDR_G6_B64]), /leaf must not be a CA/);
    } finally {
        console.warn = warn;
        delete process.env.APPLE_JWS_OID_CHECK;
    }
});
