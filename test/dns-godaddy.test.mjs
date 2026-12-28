import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { GoDaddyDnsProvider } from '../dist/dns/godaddy.js';

const realFetch = globalThis.fetch;
afterEach(() => {
    globalThis.fetch = realFetch;
});

const RECORD_URL = 'https://api.godaddy.com/v1/domains/example.com/records/TXT/_acme-challenge';
const existing = (...values) => values.map(data => ({ data, name: '_acme-challenge', ttl: 900, type: 'TXT' }));

/** Answers GET with `records`; `status` overrides the HTTP status per method. */
function fakeGoDaddy(records = [], status = {}) {
    const requests = [];
    globalThis.fetch = async (url, init = {}) => {
        const method = init.method ?? 'GET';
        assert.equal(String(url), RECORD_URL);
        assert.equal(new Headers(init.headers).get('authorization'), 'sso-key key:secret');
        requests.push({ method, body: init.body && JSON.parse(init.body) });
        const code = status[method] ?? (method === 'DELETE' ? 204 : 200);
        return new Response(code === 204 ? null : JSON.stringify(method === 'GET' ? records : {}), { status: code });
    };
    return requests;
}

const provider = () => new GoDaddyDnsProvider('key', 'secret');
const set = (value, ttl) => provider().setTxtRecord('example.com', '_acme-challenge', value, ttl);
const remove = value => provider().removeTxtRecord('example.com', '_acme-challenge', value);

test('GoDaddy: several values are written side by side in one PUT', async () => {
    const requests = fakeGoDaddy();
    await set(['one', 'two'], 700);
    assert.deepEqual(requests, [
        { method: 'GET', body: undefined },
        { method: 'PUT', body: [{ data: 'one', ttl: 700 }, { data: 'two', ttl: 700 }] },
    ]);
});

test('GoDaddy: a single string is still accepted', async () => {
    const requests = fakeGoDaddy();
    await set('one');
    assert.deepEqual(requests[1].body, [{ data: 'one', ttl: 600 }]);
});

test('GoDaddy: values that are there stay, the placeholder of version 1.0.0 goes', async () => {
    const requests = fakeGoDaddy(existing('other', 'removed', 'two'));
    await set(['one', 'two']);
    assert.deepEqual(requests[1].body, [{ data: 'other', ttl: 900 }, { data: 'two', ttl: 900 }, { data: 'one', ttl: 600 }]);
});

test('GoDaddy: removing the last values sends one DELETE', async () => {
    const requests = fakeGoDaddy(existing('one', 'two'));
    await remove(['one', 'two']);
    assert.deepEqual(requests.map(r => r.method), ['GET', 'DELETE']);
    assert.equal(requests[1].body, undefined);
});

test('GoDaddy: removing keeps the values of others', async () => {
    const requests = fakeGoDaddy(existing('one', 'other'));
    await remove('one');
    assert.deepEqual(requests.slice(1), [{ method: 'PUT', body: [{ data: 'other', ttl: 900 }] }]);
});

test('GoDaddy: removing changes nothing when the value is not there', async () => {
    const requests = fakeGoDaddy(existing('other'));
    await remove('one');
    assert.deepEqual(requests.map(r => r.method), ['GET']);
});

test('GoDaddy: no record set at all (404) is not an error', async () => {
    const requests = fakeGoDaddy([], { GET: 404 });
    await remove('one');
    assert.deepEqual(requests.map(r => r.method), ['GET']);
});

for (const method of ['GET', 'PUT', 'DELETE']) {
    test(`GoDaddy: a refused ${method} is an error`, async () => {
        const requests = fakeGoDaddy(existing('one'), { [method]: 403 });
        await assert.rejects(method === 'PUT' ? set('two') : remove('one'), /403/);
        assert.equal(requests.at(-1).method, method);
    });
}
