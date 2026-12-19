// SPDX-License-Identifier: GPL-3.0-or-later
//
// nginx njs helper for smart-http-auth "ticket" enforcement: verifies the
// HMAC-SHA256 ticket cookie without a subrequest, applies the site's path
// policy and re-signs the ticket while the user is active.
//
// nginx.conf:
//   js_import /etc/nginx/njs/smart-http-auth.js;
//   js_access       smart_auth.access;
//   js_header_filter smart_auth.filter;
//   set $sha_site "";
//   set $sha_user "";
//   set $sha_groups "";
//   set $sha_score "";
//   set $sha_namespace "";
//   set $sha_mode "";
//
// The service writes everything below /var/lib/smart-http-auth (override with
// the SHA_TICKET_DIR environment variable, declared with `env` in nginx.conf):
//   ticket.key              HMAC signing key (0600, shared between instances)
//   policy/<site>.json      policy snapshot for this site
//
// Identity variables are only readable when nginx declared them with `set`;
// the handler ignores variables that nginx does not know.

import fs from 'fs';
import crypto from 'crypto';

const BASE_DIR = process.env.SHA_TICKET_DIR || '/var/lib/smart-http-auth';
const KEY_PATH = BASE_DIR + '/ticket.key';

const state = {
    key: null,
    keyStamp: '',
    policies: {},
};

function stamp(path) {
    try {
        return String(fs.statSync(path).mtime);
    } catch (error) {
        return '';
    }
}

function loadKey() {
    const current = stamp(KEY_PATH);
    if (state.key !== null && state.keyStamp === current) {
        return state.key;
    }
    const key = fs.readFileSync(KEY_PATH);
    if (key.length !== 32) {
        throw new Error('ticket.key must be 32 bytes');
    }
    state.key = key;
    state.keyStamp = current;
    return key;
}

function loadPolicy(site) {
    const name = String(site).replace(/[^A-Za-z0-9_.-]/g, '_');
    const path = BASE_DIR + '/policy/' + name + '.json';
    const current = stamp(path);
    const cached = state.policies[site];
    if (cached !== undefined && cached.stamp === current) {
        return cached.policy;
    }
    const text = fs.readFileSync(path).toString();
    const policy = JSON.parse(text);
    state.policies[site] = { stamp: current, policy: policy };
    return policy;
}

function b64urlEncode(buffer) {
    return buffer.toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
}

function b64urlDecode(text) {
    let normalized = String(text).replace(/-/g, '+').replace(/_/g, '/');
    while (normalized.length % 4 !== 0) {
        normalized += '=';
    }
    return Buffer.from(normalized, 'base64');
}

function hmac(key, data) {
    return crypto.createHmac('sha256', key).update(data).digest();
}

function equalStrings(left, right) {
    const a = String(left);
    const b = String(right);
    if (a.length !== b.length) {
        return false;
    }
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
}

function verifyTicket(key, ticket, now) {
    if (typeof ticket !== 'string') {
        return null;
    }
    const parts = ticket.split('.');
    if (parts.length !== 3 || parts[0] !== 'v1') {
        return null;
    }
    const expected = b64urlEncode(hmac(key, 'v1.' + parts[1]));
    if (!equalStrings(expected, parts[2])) {
        return null;
    }
    let payload;
    try {
        payload = JSON.parse(b64urlDecode(parts[1]).toString());
    } catch (error) {
        return null;
    }
    if (payload === null || typeof payload.exp !== 'number' || payload.exp <= now) {
        return null;
    }
    if (typeof payload.abs === 'number' && payload.abs > 0 && payload.abs <= now) {
        return null;
    }
    // Factors go stale even while the sliding ticket is renewed.
    if (typeof payload.fexp === 'number' && payload.fexp > 0 && payload.fexp <= now) {
        return null;
    }
    return payload;
}

function cookieValue(header, name) {
    if (!header) {
        return null;
    }
    const parts = String(header).split(';');
    for (let i = 0; i < parts.length; i++) {
        const pair = parts[i];
        const equals = pair.indexOf('=');
        if (equals < 0) {
            continue;
        }
        if (pair.slice(0, equals).trim() === name) {
            return pair.slice(equals + 1).trim();
        }
    }
    return null;
}

function normalizePath(raw) {
    if (typeof raw !== 'string') {
        return null;
    }
    let value = raw;
    const cut = value.search(/[?#]/);
    if (cut >= 0) {
        value = value.slice(0, cut);
    }
    try {
        value = decodeURIComponent(value);
    } catch (error) {
        return null;
    }
    if (value.indexOf('\u0000') >= 0) {
        return null;
    }
    if (value === '') {
        return '/';
    }
    if (value.charAt(0) !== '/') {
        return null;
    }
    const segments = [];
    const parts = value.split('/');
    for (let i = 1; i < parts.length; i++) {
        const segment = parts[i];
        if (segment === '' || segment === '.') {
            continue;
        }
        if (segment === '..') {
            if (segments.length === 0) {
                return null;
            }
            segments.pop();
            continue;
        }
        segments.push(segment);
    }
    let normalized = '';
    for (let i = 0; i < segments.length; i++) {
        normalized += '/' + segments[i];
    }
    if (normalized === '') {
        return '/';
    }
    if (value.charAt(value.length - 1) === '/') {
        normalized += '/';
    }
    return normalized;
}

function matches(rulePath, path) {
    if (rulePath === '/') {
        return true;
    }
    if (path === rulePath) {
        return true;
    }
    if (rulePath.charAt(rulePath.length - 1) === '/') {
        return path.length > rulePath.length && path.slice(0, rulePath.length) === rulePath;
    }
    return path.length > rulePath.length &&
           path.slice(0, rulePath.length) === rulePath &&
           path.charAt(rulePath.length) === '/';
}

function evaluate(policy, path, payload) {
    let thresholdRule = null;
    let groupsRule = null;
    let usersRule = null;
    const rules = policy.paths || [];
    for (let i = 0; i < rules.length; i++) {
        const rule = rules[i];
        if (!matches(rule.path, path)) {
            continue;
        }
        if (thresholdRule === null && typeof rule.threshold === 'number') {
            thresholdRule = rule;
        }
        if (groupsRule === null && Array.isArray(rule.allow_groups)) {
            groupsRule = rule;
        }
        if (usersRule === null && Array.isArray(rule.allow_users)) {
            usersRule = rule;
        }
    }
    const required = thresholdRule !== null ? thresholdRule.threshold : policy.default;
    const allowedGroups = groupsRule !== null ? groupsRule.allow_groups : [];
    const allowedUsers = usersRule !== null ? usersRule.allow_users : [];

    if (allowedGroups.length > 0 || allowedUsers.length > 0) {
        let allowed = false;
        const groups = Array.isArray(payload.groups) ? payload.groups : [];
        for (let i = 0; i < allowedGroups.length && !allowed; i++) {
            if (groups.indexOf(allowedGroups[i]) >= 0) {
                allowed = true;
            }
        }
        const username = String(payload.uname === undefined ? '' : payload.uname).toLowerCase();
        for (let i = 0; i < allowedUsers.length && !allowed; i++) {
            if (String(allowedUsers[i]).toLowerCase() === username) {
                allowed = true;
            }
        }
        if (!allowed) {
            return 403;
        }
    }
    if (typeof payload.score !== 'number' || payload.score < required) {
        return 401;
    }
    return 0;
}

function setVariable(r, name, value) {
    try {
        r.variables[name] = value;
    } catch (error) {
        // The variable was not declared in nginx.conf; identity headers for it
        // simply stay empty.
    }
}

function access(r) {
    const site = r.variables.sha_site;
    if (!site) {
        r.error('smart-http-auth: sha_site is not set');
        r.return(401);
        return;
    }

    let policy;
    let key;
    try {
        policy = loadPolicy(site);
        key = loadKey();
    } catch (error) {
        r.error('smart-http-auth: ' + error.message);
        r.return(401);
        return;
    }

    const now = Date.now();
    const ticket = cookieValue(r.headersIn.Cookie, policy.cookie);
    const payload = ticket === null ? null : verifyTicket(key, ticket, now);
    if (payload === null) {
        r.return(401);
        return;
    }
    if (payload.ns !== policy.namespace) {
        r.return(401);
        return;
    }

    const path = normalizePath(r.variables.request_uri || r.uri);
    if (path === null) {
        r.return(400);
        return;
    }

    const verdict = evaluate(policy, path, payload);
    if (verdict !== 0) {
        r.return(verdict);
        return;
    }

    setVariable(r, 'sha_user', String(payload.uname === undefined ? '' : payload.uname));
    setVariable(r, 'sha_groups', Array.isArray(payload.groups) ? payload.groups.join(',') : '');
    setVariable(r, 'sha_score', String(payload.score));
    setVariable(r, 'sha_namespace', String(payload.ns));
    setVariable(r, 'sha_mode', String(payload.mode === undefined ? '' : payload.mode));

    // Sliding expiry: re-sign once less than half of the ticket lifetime is
    // left. The new cookie is emitted by the header filter below.
    const ttl = typeof policy.ttl === 'number' && policy.ttl > 0 ? policy.ttl : 900000;
    if (payload.exp - now < ttl / 2) {
        let expiry = now + ttl;
        if (typeof payload.abs === 'number' && payload.abs > 0 && payload.abs < expiry) {
            expiry = payload.abs;
        }
        const renewed = {
            ns: payload.ns,
            uid: payload.uid,
            uname: payload.uname,
            groups: payload.groups,
            score: payload.score,
            fexp: payload.fexp,
            iat: payload.iat,
            exp: expiry,
            abs: payload.abs,
            mode: payload.mode,
            provider: payload.provider,
        };
        const body = b64urlEncode(Buffer.from(JSON.stringify(renewed)));
        const mac = b64urlEncode(hmac(key, 'v1.' + body));
        setVariable(r, 'sha_new_ticket', 'v1.' + body + '.' + mac);
        setVariable(r, 'sha_ticket_cookie', policy.cookie);
    }
}

function filter(r) {
    const ticket = r.variables.sha_new_ticket;
    if (!ticket) {
        return;
    }
    let domain = '';
    try {
        domain = loadPolicy(r.variables.sha_site).domain || '';
    } catch (error) {
        // The policy was readable during access; if it vanished now, emit the
        // host-only cookie rather than dropping the renewal.
    }
    const name = r.variables.sha_ticket_cookie || 'sha_ticket';
    let cookie = name + '=' + ticket + '; Path=/';
    if (domain) {
        cookie += '; Domain=' + domain;
    }
    cookie += '; HttpOnly; SameSite=Lax';
    if (r.variables.scheme === 'https') {
        cookie += '; Secure';
    }
    // Append instead of assigning: the upstream response may already carry
    // its own Set-Cookie headers (application sessions, experiments, ...), and
    // replacing the header would silently drop them.
    const existing = r.headersOut['Set-Cookie'];
    if (Array.isArray(existing)) {
        existing.push(cookie);
    } else if (typeof existing === 'string' && existing.length > 0) {
        r.headersOut['Set-Cookie'] = [existing, cookie];
    } else {
        r.headersOut['Set-Cookie'] = cookie;
    }
}

export default { access, filter };
