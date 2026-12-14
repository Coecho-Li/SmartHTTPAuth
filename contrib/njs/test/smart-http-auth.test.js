// SPDX-License-Identifier: GPL-3.0-or-later
//
// Behaviour tests for contrib/njs/smart-http-auth.js. Run with:
//   njs -m contrib/njs/test/smart-http-auth.test.js
//
// The harness mocks the nginx request object and writes a throwaway ticket
// key + policy snapshot under a temporary directory, so it needs no nginx.

import fs from 'fs';
import crypto from 'crypto';
import smart_auth from '../smart-http-auth.js';

const ROOT = process.env.SHA_TICKET_DIR ||
             (process.env.TMPDIR || '/tmp') + '/sha-njs-test-' + process.pid;
const SITE = 'blog';
const KEY = Buffer.from('0123456789abcdef0123456789abcdef');

let failures = 0;

function check(condition, message, detail) {
    if (!condition) {
        failures++;
        console.log('FAIL: ' + message + (detail === undefined ? '' : ' (' + detail + ')'));
    }
}

function b64url(buffer) {
    return buffer.toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
}

function hmac(key, data) {
    return crypto.createHmac('sha256', key).update(data).digest();
}

function ticket(payload) {
    const body = b64url(Buffer.from(JSON.stringify(payload)));
    const mac = b64url(hmac(KEY, 'v1.' + body));
    return 'v1.' + body + '.' + mac;
}

function makeRequest(cookie, uri, scheme) {
    const r = {
        variables: {
            sha_site: SITE,
            request_uri: uri,
            scheme: scheme || 'https',
        },
        headersIn: cookie === null ? {} : { Cookie: 'sha_corp=' + cookie },
        headersOut: {},
        status: 0,
        errors: [],
    };
    r.error = function (message) {
        r.errors.push(message);
    };
    r.return = function (status) {
        r.status = status;
    };
    return r;
}

function payload(overrides) {
    const now = Date.now();
    const base = {
        ns: 'corp',
        uid: 'u1',
        uname: 'alice',
        groups: ['staff'],
        score: 10,
        fexp: now + 86400000,
        iat: now - 1000,
        exp: now + 900000,
        abs: now + 604800000,
        mode: 'mixed',
        provider: '',
    };
    const keys = Object.keys(overrides || {});
    for (let i = 0; i < keys.length; i++) {
        base[keys[i]] = overrides[keys[i]];
    }
    return base;
}

function access(ticketValue, uri, scheme) {
    const r = makeRequest(ticketValue, uri, scheme);
    smart_auth.access(r);
    return r;
}

fs.mkdirSync(ROOT, { recursive: true });
fs.mkdirSync(ROOT + '/policy', { recursive: true });
fs.writeFileSync(ROOT + '/ticket.key', KEY);
const POLICY = {
    site: SITE,
    namespace: 'corp',
    mode: 'mixed',
    cookie: 'sha_corp',
    domain: '.example.com',
    ttl: 900000,
    freshness: 86400000,
    default: 10,
    hosts: ['blog.example.com'],
    paths: [
        { path: '/admin', threshold: 15, allow_groups: ['admins'], allow_users: null, relax: false },
        { path: '/public', threshold: 0, allow_groups: null, allow_users: ['alice'], relax: true },
    ],
    headers: [],
};
fs.writeFileSync(ROOT + '/policy/' + SITE + '.json', JSON.stringify(POLICY));

// A valid ticket passes and publishes the identity variables.
let r = access(ticket(payload({})), '/');
check(r.status === 0, 'valid ticket is accepted', r.status);
check(r.variables.sha_user === 'alice', 'user variable is set', r.variables.sha_user);
check(r.variables.sha_groups === 'staff', 'groups variable is set', r.variables.sha_groups);
check(r.variables.sha_score === '10', 'score variable is set', r.variables.sha_score);
check(r.variables.sha_namespace === 'corp', 'namespace variable is set', r.variables.sha_namespace);
check(r.variables.sha_mode === 'mixed', 'mode variable is set', r.variables.sha_mode);

// Missing, malformed and tampered tickets are rejected.
check(access(null, '/').status === 401, 'missing cookie is rejected');
check(access('v1.bad', '/').status === 401, 'short ticket is rejected');
check(access(ticket(payload({})).slice(0, -2) + 'xx', '/').status === 401,
      'bad MAC is rejected');
check(access(ticket(payload({ ns: 'other' })), '/').status === 401,
      'namespace mismatch is rejected');
check(access(ticket(payload({ exp: Date.now() - 1 })), '/').status === 401,
      'expired ticket is rejected');
check(access(ticket(payload({ abs: Date.now() - 1 })), '/').status === 401,
      'ticket past the absolute lifetime is rejected');
check(access(ticket(payload({ fexp: Date.now() - 1 })), '/').status === 401,
      'stale factors are rejected');

// Thresholds and ACLs follow the policy snapshot.
check(access(ticket(payload({ score: 9 })), '/').status === 401,
      'score below the default threshold is rejected');
check(access(ticket(payload({ score: 4, groups: ['admins'] })), '/admin').status === 401,
      'score below the path threshold is rejected');
check(access(ticket(payload({ score: 15 })), '/admin').status === 403,
      'path ACL denies a missing group');
check(access(ticket(payload({ score: 15, groups: ['staff', 'admins'] })), '/admin').status === 0,
      'path ACL accepts the group');
check(access(ticket(payload({ score: 0 })), '/public').status === 0,
      'allow_users accepts the listed user');
check(access(ticket(payload({ score: 0, uname: 'bob', groups: [] })), '/public').status === 403,
      'allow_users rejects another user');
check(access(ticket(payload({ score: 10, groups: ['admins'] })), '/admin?x=1').status === 401,
      'query string is ignored when matching');

// Path normalization: dot segments, encoded escapes and bad percent escapes.
check(access(ticket(payload({ score: 15, groups: ['admins'] })), '/other/../admin').status === 0,
      'dot segments are resolved');
check(access(ticket(payload({})), '/%2e%2e/etc').status === 400,
      'escaping the root is rejected');
check(access(ticket(payload({})), '/%zz').status === 400,
      'bad percent escape is rejected');

// Sliding renewal: a nearly expired ticket gets a replacement cookie, which
// the header filter emits.
r = access(ticket(payload({ exp: Date.now() + 1000 })), '/');
check(r.status === 0, 'nearly expired ticket still passes');
check(r.variables.sha_new_ticket !== undefined, 'renewal produces a ticket');
if (r.variables.sha_new_ticket !== undefined) {
    const renewed = access(r.variables.sha_new_ticket, '/');
    check(renewed.status === 0, 'renewed ticket verifies');
    check(r.variables.sha_ticket_cookie === 'sha_corp', 'renewal names the cookie');
    smart_auth.filter(r);
    const header = r.headersOut['Set-Cookie'];
    check(typeof header === 'string' && header.indexOf('sha_corp=') === 0,
          'header filter emits the cookie', header);
    check(header.indexOf('HttpOnly') > 0 && header.indexOf('Secure') > 0,
          'cookie is HttpOnly and Secure', header);
    check(header.indexOf('Domain=.example.com') > 0,
          'the SSO domain is carried over', header);
}
check(access(ticket(payload({})), '/').variables.sha_new_ticket === undefined,
      'fresh tickets are not renewed');

if (failures !== 0) {
    throw new Error(failures + ' njs check(s) failed');
}
console.log('njs tests passed');
