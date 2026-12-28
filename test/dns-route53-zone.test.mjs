import { afterEach, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { Route53DnsProvider } from '../dist/dns/route53.js';

const realFetch = globalThis.fetch;

let zones;
let lookupStatus;
let lookupBody;
let lookups;
let writes;

// Route53 orders zones by their labels in reverse: com.example.www
const sortKey = name => name.toLowerCase().replace(/\.$/, '').split('.').reverse().join('.');

const zoneXml = ({ id, name, isPrivate = false }) => `<HostedZone>
    <Id>/hostedzone/${id}</Id>
    <Name>${name}</Name>
    <CallerReference>ref-${id}</CallerReference>
    <Config><Comment>zone ${id}</Comment><PrivateZone>${isPrivate}</PrivateZone></Config>
    <ResourceRecordSetCount>2</ResourceRecordSetCount>
</HostedZone>`;

function listZones(params) {
    const from = sortKey(params.get('dnsname') ?? '');
    const found = zones
        .filter(z => sortKey(z.name) >= from)
        .sort((a, b) => (sortKey(a.name) < sortKey(b.name) ? -1 : sortKey(a.name) > sortKey(b.name) ? 1 : 0))
        .slice(0, Number(params.get('maxitems') ?? 100));
    return `<?xml version="1.0" encoding="UTF-8"?>
<ListHostedZonesByNameResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
<HostedZones>${found.map(zoneXml).join('')}</HostedZones>
</ListHostedZonesByNameResponse>`;
}

async function fakeFetch(input, init = {}) {
    const url = new URL(String(input));
    const method = init.method ?? 'GET';
    assert.equal(url.host, 'route53.amazonaws.com');

    if (method === 'GET' && url.pathname === '/2013-04-01/hostedzonesbyname') {
        lookups.push(url.searchParams.get('dnsname'));
        return new Response(lookupBody ?? listZones(url.searchParams), { status: lookupStatus });
    }
    const rrset = url.pathname.match(/^\/2013-04-01\/hostedzone\/(\w+)\/rrset\/?$/);
    if (method === 'GET' && rrset) return new Response('<ListResourceRecordSetsResponse/>');
    if (method === 'POST' && rrset) {
        writes.push(rrset[1]);
        return new Response('<ChangeResourceRecordSetsResponse/>', { status: 200 });
    }
    throw new Error(`unexpected request: ${method} ${url}`);
}

const newProvider = hostedZoneId => new Route53DnsProvider('AKIDEXAMPLE', 'secret', 'us-east-1', hostedZoneId);

beforeEach(() => {
    zones = [];
    lookupStatus = 200;
    lookupBody = undefined;
    lookups = [];
    writes = [];
    globalThis.fetch = fakeFetch;
});

afterEach(() => {
    globalThis.fetch = realFetch;
});

test('a missing zone is an error naming it, and the next zone in the list is not written to', async () => {
    zones = [{ id: 'ZSTRANGER', name: 'stranger.com.' }];
    await assert.rejects(newProvider().setTxtRecord('example.com', '_acme-challenge', 'v'), /example\.com/);
    assert.deepEqual(writes, []);
});

test('a zone whose name only contains the asked name is not accepted', async () => {
    zones = [{ id: 'ZSUB', name: 'sub.example.com.' }];
    await assert.rejects(newProvider().setTxtRecord('example.com', '_acme-challenge', 'v'), /example\.com/);
    assert.deepEqual(writes, []);
});

test('an empty list is an error naming the zone', async () => {
    await assert.rejects(newProvider().setTxtRecord('example.com', '_acme-challenge', 'v'), /example\.com/);
    assert.deepEqual(writes, []);
});

test('a zone that exists only as a private zone is an error', async () => {
    zones = [{ id: 'ZPRIVATE', name: 'example.com.', isPrivate: true }];
    await assert.rejects(newProvider().setTxtRecord('example.com', '_acme-challenge', 'v'), /example\.com/);
    assert.deepEqual(writes, []);
});

test('the public zone is found behind private zones with the same name', async () => {
    zones = [
        { id: 'ZPRIVATE1', name: 'example.com.', isPrivate: true },
        { id: 'ZPRIVATE2', name: 'example.com.', isPrivate: true },
        { id: 'ZPUBLIC', name: 'example.com.' },
        { id: 'ZSTRANGER', name: 'stranger.com.' },
    ];
    await newProvider().setTxtRecord('example.com', '_acme-challenge', 'v');
    assert.deepEqual(writes, ['ZPUBLIC']);
});

test('each zone gets its own id, looked up once', async () => {
    zones = [
        { id: 'ZONE1', name: 'example.com.' },
        { id: 'ZONE2', name: 'example.org.' },
    ];
    const provider = newProvider();
    await provider.setTxtRecord('example.com', '_acme-challenge', 'v');
    await provider.setTxtRecord('example.org', '_acme-challenge', 'v');
    await provider.setTxtRecord('example.com', '_acme-challenge', 'v');
    await provider.setTxtRecord('example.org', '_acme-challenge', 'v');
    assert.deepEqual(writes, ['ZONE1', 'ZONE2', 'ZONE1', 'ZONE2']);
    assert.equal(lookups.length, 2);
});

test('an HTTP error in the lookup is an error even when the body lists the zone', async () => {
    zones = [{ id: 'ZONE1', name: 'example.com.' }];
    lookupStatus = 500;
    await assert.rejects(newProvider().setTxtRecord('example.com', '_acme-challenge', 'v'), /500/);
    assert.deepEqual(writes, []);
});

test('a refused lookup reports the status and the answer of AWS', async () => {
    lookupStatus = 403;
    lookupBody = '<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>';
    await assert.rejects(newProvider().setTxtRecord('example.com', '_acme-challenge', 'v'), /403[\s\S]*AccessDenied/);
    assert.deepEqual(writes, []);
});

test('names are compared without regard to case', async () => {
    zones = [{ id: 'ZONE1', name: 'eXample.com.' }];
    await newProvider().setTxtRecord('Example.COM', '_acme-challenge', 'v');
    assert.deepEqual(writes, ['ZONE1']);
});

test('a hostedZoneId given to the constructor is used without a lookup', async () => {
    zones = [{ id: 'ZONE1', name: 'example.com.' }];
    await newProvider('ZGIVEN').setTxtRecord('example.com', '_acme-challenge', 'v');
    assert.deepEqual(writes, ['ZGIVEN']);
    assert.deepEqual(lookups, []);
});
