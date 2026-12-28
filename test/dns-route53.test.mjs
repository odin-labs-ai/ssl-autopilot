import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { Route53DnsProvider } from '../dist/dns/route53.js';

const realFetch = globalThis.fetch;
afterEach(() => {
    globalThis.fetch = realFetch;
});

const ACCESS_KEY = 'AKIDEXAMPLE';
const SECRET_KEY = 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY';
const RRSET_PATH = '/2013-04-01/hostedzone/Z123/rrset';

const recordSet = (name, type, ttl, values) =>
    `<ResourceRecordSet><Name>${name}</Name><Type>${type}</Type><TTL>${ttl}</TTL><ResourceRecords>${
        values.map(v => `<ResourceRecord><Value>${v}</Value></ResourceRecord>`).join('')
    }</ResourceRecords></ResourceRecordSet>`;

const listing = (...sets) =>
    `<?xml version="1.0"?>\n<ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ResourceRecordSets>${
        sets.join('')
    }</ResourceRecordSets><IsTruncated>false</IsTruncated><MaxItems>1</MaxItems></ListResourceRecordSetsResponse>`;

const ZONES = '<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/Z123</Id><Name>example.com.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone></HostedZones></ListHostedZonesByNameResponse>';

/** Keeps the raw URL string, exactly as handed to fetch. */
function fakeRoute53({ list = listing(), listStatus = 200, changeStatus = 200 } = {}) {
    const requests = [];
    globalThis.fetch = async (input, init = {}) => {
        const url = String(input);
        const method = init.method ?? 'GET';
        requests.push({ url, method, headers: new Headers(init.headers), body: init.body ?? '' });
        assert.ok(url.startsWith('https://route53.amazonaws.com/'), `unexpected request: ${url}`);
        if (method === 'POST') return new Response('<answer/>', { status: changeStatus });
        if (url.includes('/hostedzonesbyname')) return new Response(ZONES);
        return new Response(list, { status: listStatus });
    };
    return requests;
}

const provider = (region = 'us-east-1', zoneId = 'Z123') =>
    new Route53DnsProvider(ACCESS_KEY, SECRET_KEY, region, zoneId);

const sha256 = data => createHash('sha256').update(data, 'utf8').digest('hex');
const hmac = (key, data) => createHmac('sha256', key).update(data, 'utf8').digest();

function encode(text) {
    return [...Buffer.from(text, 'utf8')].map(byte => {
        const char = String.fromCharCode(byte);
        return /[A-Za-z0-9\-._~]/.test(char) ? char : `%${byte.toString(16).toUpperCase().padStart(2, '0')}`;
    }).join('');
}

/** Recomputes Signature V4 from the received request alone. */
function assertSigned({ url, method, headers, body }) {
    const [, host, path, rawQuery = ''] = url.match(/^https:\/\/([^/]+)([^?]*)(?:\?(.*))?$/);
    const canonicalQuery = rawQuery === '' ? '' : rawQuery.split('&')
        .map(pair => pair.split('=').map(part => encode(decodeURIComponent(part))))
        .sort(([a], [b]) => (a < b ? -1 : 1))
        .map(([key, value]) => `${key}=${value}`)
        .join('&');
    assert.equal(rawQuery, canonicalQuery, 'the fetched URL carries the canonical query');

    const auth = headers.get('authorization')
        .match(/^AWS4-HMAC-SHA256 Credential=([^,]+), ?SignedHeaders=([^,]+), ?Signature=([0-9a-f]{64})$/);
    assert.ok(auth, 'well-formed authorization header');
    const [, credential, signedHeaders, signature] = auth;

    const amzDate = headers.get('x-amz-date');
    assert.match(amzDate, /^\d{8}T\d{6}Z$/);
    const day = amzDate.slice(0, 8);
    const scope = `${day}/us-east-1/route53/aws4_request`;
    assert.equal(credential, `${ACCESS_KEY}/${scope}`);

    const names = signedHeaders.split(';');
    assert.deepEqual(names, [...names].sort());
    assert.ok(names.includes('host') && names.includes('x-amz-date'));
    const canonicalHeaders = names
        .map(name => `${name}:${name === 'host' ? host : headers.get(name).trim()}\n`)
        .join('');

    const canonicalRequest = `${method}\n${path}\n${canonicalQuery}\n${canonicalHeaders}\n${signedHeaders}\n${sha256(body)}`;
    const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${sha256(canonicalRequest)}`;
    const key = [day, 'us-east-1', 'route53', 'aws4_request'].reduce(hmac, `AWS4${SECRET_KEY}`);
    assert.equal(signature, hmac(key, stringToSign).toString('hex'));
}

const valuesIn = body => [...body.matchAll(/<Value>([^<]*)<\/Value>/g)].map(m => m[1]);

test('Route 53: a POST with a body carries a valid signature', async () => {
    const requests = fakeRoute53();
    await provider().setTxtRecord('example.com', '_acme-challenge', 'one');

    assert.deepEqual(requests.map(r => r.method), ['GET', 'POST']);
    assertSigned(requests[1]);
});

test('Route 53: a GET with a query carries a valid signature', async () => {
    const requests = fakeRoute53();
    await provider('us-east-1', '').setTxtRecord('example.com', '_acme-challenge', 'one');

    assert.equal(requests.length, 3);
    assert.equal(requests[0].url, 'https://route53.amazonaws.com/2013-04-01/hostedzonesbyname?dnsname=example.com&maxitems=100');
    requests.forEach(assertSigned);
});

test('Route 53: the signing region is us-east-1 whatever region is configured', async () => {
    const requests = fakeRoute53();
    await provider('eu-central-1').setTxtRecord('example.com', '_acme-challenge', 'one');

    assertSigned(requests[0]);
});

test('Route 53: the query is sorted and encoded the AWS way', async () => {
    const requests = fakeRoute53();
    await provider().removeTxtRecord('example.com', "a !'()*é", 'one');

    assert.equal(
        requests[0].url,
        `https://route53.amazonaws.com${RRSET_PATH}?maxitems=1&name=a%20%21%27%28%29%2A%C3%A9.example.com.&type=TXT`,
    );
    assertSigned(requests[0]);
});

test('Route 53: several values go side by side into one UPSERT', async () => {
    const requests = fakeRoute53();
    await provider().setTxtRecord('example.com', '_acme-challenge', ['one', 'two']);

    assert.equal(requests.length, 2);
    assert.match(requests[1].body, /<Action>UPSERT<\/Action>/);
    assert.match(requests[1].body, /<Name>_acme-challenge\.example\.com\.<\/Name>/);
    assert.deepEqual(valuesIn(requests[1].body), ['"one"', '"two"']);
});

test('Route 53: values and TTL that are there stay, the placeholder of version 1.0.0 goes', async () => {
    const requests = fakeRoute53({
        list: listing(recordSet('_acme-challenge.example.com.', 'TXT', 317, ['"other" "part"', '"removed"', '"two"'])),
    });
    await provider().setTxtRecord('example.com', '_acme-challenge', ['one', 'two']);

    const { body } = requests[1];
    assert.match(body, /<Action>UPSERT<\/Action>/);
    assert.match(body, /<TTL>317<\/TTL>/);
    assert.deepEqual(valuesIn(body), ['"other" "part"', '"two"', '"one"']);
});

test('Route 53: removing keeps the values of others', async () => {
    const requests = fakeRoute53({
        list: listing(recordSet('_acme-challenge.example.com.', 'TXT', 317, ['"one"', '"other"', '"two"'])),
    });
    await provider().removeTxtRecord('example.com', '_acme-challenge', ['one', 'two']);

    const { body } = requests[1];
    assert.match(body, /<Action>UPSERT<\/Action>/);
    assert.match(body, /<TTL>317<\/TTL>/);
    assert.deepEqual(valuesIn(body), ['"other"']);
});

test('Route 53: removing the last values deletes the set as listed', async () => {
    const values = ['"one"', '"two"'];
    const requests = fakeRoute53({
        list: listing(recordSet('_acme-challenge.example.com.', 'TXT', 317, values)),
    });
    await provider().removeTxtRecord('example.com', '_acme-challenge', ['one', 'two']);

    assert.deepEqual(requests.map(r => r.method), ['GET', 'POST']);
    assert.equal(
        requests[0].url,
        `https://route53.amazonaws.com${RRSET_PATH}?maxitems=1&name=_acme-challenge.example.com.&type=TXT`,
    );
    const { url, body } = requests[1];
    assert.equal(url, `https://route53.amazonaws.com${RRSET_PATH}`);
    assert.deepEqual([...body.matchAll(/<Action>(\w+)<\/Action>/g)].map(m => m[1]), ['DELETE']);
    assert.match(body, /<Name>_acme-challenge\.example\.com\.<\/Name>/);
    assert.match(body, /<Type>TXT<\/Type>/);
    assert.match(body, /<TTL>317<\/TTL>/);
    assert.deepEqual(valuesIn(body), values);
    requests.forEach(assertSigned);
});

test('Route 53: removing finds a wildcard name that is listed in octal form', async () => {
    const requests = fakeRoute53({ list: listing(recordSet('\\052.example.com.', 'TXT', 60, ['"one"'])) });
    await provider().removeTxtRecord('example.com', '*', 'one');

    assert.deepEqual(requests.map(r => r.method), ['GET', 'POST']);
    assert.match(requests[1].body, /<Action>DELETE<\/Action>/);
});

for (const [what, list] of [
    ['nothing is listed', listing()],
    ['the listed set has a later name', listing(recordSet('later.example.com.', 'TXT', 60, ['"keep"']))],
    ['the listed set has another type', listing(recordSet('_acme-challenge.example.com.', 'A', 60, ['192.0.2.1']))],
    ['only values of others are there', listing(recordSet('_acme-challenge.example.com.', 'TXT', 60, ['"other"']))],
]) {
    test(`Route 53: removing succeeds and changes nothing when ${what}`, async () => {
        const requests = fakeRoute53({ list });
        await provider().removeTxtRecord('example.com', '_acme-challenge', 'one');

        assert.deepEqual(requests.map(r => r.method), ['GET']);
    });
}

test('Route 53: a failed listing is an error', async () => {
    const requests = fakeRoute53({ listStatus: 403 });

    await assert.rejects(provider().removeTxtRecord('example.com', '_acme-challenge', 'one'), /403/);
    assert.deepEqual(requests.map(r => r.method), ['GET']);
});

test('Route 53: a failed delete is an error', async () => {
    const requests = fakeRoute53({
        list: listing(recordSet('_acme-challenge.example.com.', 'TXT', 60, ['"one"'])),
        changeStatus: 400,
    });

    await assert.rejects(provider().removeTxtRecord('example.com', '_acme-challenge', 'one'), /400/);
    assert.deepEqual(requests.map(r => r.method), ['GET', 'POST']);
});

for (const [form, quote] of [['plain', '"'], ['named', '&quot;'], ['decimal', '&#34;'], ['hexadecimal', '&#x22;']]) {
    const listed = (...values) => ({
        list: listing(recordSet('_acme-challenge.example.com.', 'TXT', 317, values.map(v => `${quote}${v}${quote}`))),
    });

    test(`Route 53: own values are recognised with ${form} quotes in the listing`, async () => {
        const requests = fakeRoute53(listed('one', 'other', 'two'));
        await provider().removeTxtRecord('example.com', '_acme-challenge', ['one', 'two']);

        assert.deepEqual(requests.map(r => r.method), ['GET', 'POST']);
        assert.match(requests[1].body, /<Action>UPSERT<\/Action>/);
        assert.deepEqual(valuesIn(requests[1].body), [`${quote}other${quote}`]);
    });

    test(`Route 53: a set with only own values is deleted as listed with ${form} quotes`, async () => {
        const requests = fakeRoute53(listed('one', 'two'));
        await provider().removeTxtRecord('example.com', '_acme-challenge', ['one', 'two']);

        assert.deepEqual(requests.map(r => r.method), ['GET', 'POST']);
        assert.match(requests[1].body, /<Action>DELETE<\/Action>/);
        assert.deepEqual(valuesIn(requests[1].body), [`${quote}one${quote}`, `${quote}two${quote}`]);
    });

    test(`Route 53: adding with ${form} quotes in the listing repeats no value and drops the placeholder`, async () => {
        const requests = fakeRoute53(listed('other', 'removed', 'two'));
        await provider().setTxtRecord('example.com', '_acme-challenge', ['one', 'two']);

        assert.deepEqual(valuesIn(requests[1].body), [`${quote}other${quote}`, `${quote}two${quote}`, '"one"']);
    });
}
