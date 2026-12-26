# whois2json (TypeScript) — Library Guide & API Examples

← Back to [README.md](README.md) · See also [CLI.md](CLI.md) · [CAPABILITIES.md](CAPABILITIES.md)

## Installation

```bash
npm install github:7c/whois2json-ts
# or pin a release tag:
npm install github:7c/whois2json-ts#v3.10.0
```

> Installing from GitHub automatically runs the `prepare` script (`tsc`), producing `dist/` with full TypeScript `.d.ts` declarations.

## 1. Domain Lookup (RDAP-first with Declarative WHOIS Fallback)

```ts
import { Whois } from 'whois2json'

const whois = new Whois({
    timeout: 10_000,
    // Optional native proxy (socks4://, socks4a://, socks5://, socks5h://, http://, https://):
    // proxy: 'socks5://user:pass@127.0.0.1:1080',
})

// Check if a hostname/URL is supported (reduces to eTLD+1):
const parsed = await whois.supports('https://www.bbc.co.uk/news')
console.log(parsed) // { domain: 'bbc.co.uk', tld: 'uk', ... }

// Perform lookup (RDAP first; falls back to declarative WHOIS engine when needed):
const res = await whois.perform('nic.de')
console.log(res.outcome)     // 'registered' | 'free' | 'reserved' | 'premium' | 'invalid' | 'error'
console.log(res.source)      // 'rdap' | 'whois'
console.log(res.toJSON())    // canonical plain object

// Force a specific classic WHOIS server (bypasses RDAP):
const viaWhois = await whois.perform('example.com', 'whois.verisign-grs.com')
console.log(viaWhois.source) // 'whois'
```

## 2. IPv4 / IPv6 and ASN Lookups (RDAP)

```ts
import { rdapDomain, rdapIp, rdapAsn, rdapBaseOfTld } from 'whois2json'

const ip = await rdapIp('8.8.8.8')
console.log(ip.cidr, ip.country, ip.name, ip.contacts)

const ipv6 = await rdapIp('2001:4860:4860::8888')
console.log(ipv6.ipVersion, ipv6.handle)

const asn = await rdapAsn('AS15169')
console.log(asn.name, asn.startAutnum, asn.endAutnum, asn.country)

// Check if a TLD has a known RDAP server:
console.log(rdapBaseOfTld('com')) // 'https://rdap.verisign.com/com/v1/'
console.log(rdapBaseOfTld('de'))  // null (WHOIS-only)

// Direct RDAP domain lookup with optional custom base URL:
const direct = await rdapDomain('example.com', 'com', new Date(), {
    baseUrl: 'https://rdap.verisign.com/com/v1/',
})
console.log(direct.outcome, direct.dnssec, direct.handle)
```

## 3. Low-Level Port-43 WHOIS Client (with Optional SOCKS Proxy)

```ts
import { WhoisClient } from 'whois2json'

const client = new WhoisClient({
    timeout: 10_000,
    // Optional SOCKS5 proxy:
    // proxy: { host: '127.0.0.1', port: 1080, type: 5 },
})
const rawText = await client.lookup('nic.de', { server: 'whois.denic.de' })
console.log(rawText)
```

## 4. Offline Parsing (Declarative WHOIS DSL & RDAP Mappers — Zero Network)

```ts
import { runWhoisRule, hasWhoisRule, mapRdapDomain, mapRdapIp, mapRdapAsn } from 'whois2json'

if (hasWhoisRule('de')) {
    const parsed = runWhoisRule('nic.de', 'de', 'whois.denic.de', rawWhoisText, new Date())
    console.log(parsed.toJSON())
}

// Map raw RFC 7483 RDAP JSON directly without making network calls:
const dom = mapRdapDomain('example.com', 'com', 'https://rdap.verisign.com/com/v1/', rawRdapObj, new Date())
const ip  = mapRdapIp('8.8.8.8', rawIpRdapObj, new Date())
const asn = mapRdapAsn('AS15169', rawAsnRdapObj, new Date())
```

## 5. DNS NS Cross-Check & Multi-Format Output

```ts
import { dnsVerify, verdictDns, formatOutput } from 'whois2json'

// Live DNS NS cross-check (flags conflict=true if outcome is 'free' yet NS records exist):
const check = await dnsVerify('example.com', 'free')
console.log(check) // { method: 'dns-ns', nsFound: true, conflict: true, note: '...', ns: [...] }

// Pure verdict matrix (unit-testable, zero network):
const pure = verdictDns('free', ['ns1.example.com'])

// Render results in any of the 8 supported formats (json|compact|ndjson|csv|yaml|xml|md|text):
const yamlStr = formatOutput([res.toJSON()], 'yaml', false)
const csvStr  = formatOutput([res.toJSON()], 'csv', false)
```

## Exported API Summary

| Export | Purpose |
| --- | --- |
| `Whois` | High-level RDAP-first + WHOIS-fallback domain resolver (`supports`, `perform`) |
| `WhoisClient` | Port-43 TCP WHOIS client with timeout & SOCKS proxy support |
| `rdapDomain`, `rdapIp`, `rdapAsn`, `rdapBaseOfTld` | Direct RFC 7483 RDAP lookup functions |
| `runWhoisRule`, `hasWhoisRule` | Offline declarative WHOIS rule engine (`data/rules.generated.json`) |
| `mapRdapDomain`, `mapRdapIp`, `mapRdapAsn` | Offline RFC 7483 JSON → canonical result mappers |
| `dnsVerify`, `verdictDns` | Opt-in DNS NS delegation cross-check |
| `formatOutput`, `pickFormat`, `FORMATS` | Byte-identical multi-format output emitters |
| `WhoisResult*`, `WhoisResultIpNetwork`, `WhoisResultAutnum` | Full TypeScript result classes & types |

## Canonical Result Schema

All 4 language implementations produce byte-identical JSON structures conforming to `spec/output.schema.json`:

- **Domain outcomes:** `registered`, `free`, `reserved`, `premium`, `invalid`, `error`
- **Core domain fields:** `domain`, `tld`, `outcome`, `source` (`"rdap"` | `"whois"`), `whoisServer` / `rdapServer`, `status[]` (canonical RFC 8056 EPP codes), `nameservers[]`, `created`, `updated`, `expiration`, `registrar {name, url, id, email, phone, whoisServer}`
- **Extended fields (#1–#5, omitted when unavailable):** `dnssec` (bool), `handle` (registry ROID), `registrant {org, country, state}`, `registrar.whoisServer`, `transferred` (ISO-8601), `redacted` (bool)
- **IP network fields:** `objectType: "ip"`, `query`, `handle`, `name`, `cidr`, `startAddress`, `endAddress`, `ipVersion`, `type`, `country`, `status[]`, `contacts[]`, `events[]`, `source: "rdap"`
- **ASN fields:** `objectType: "asn"`, `query`, `handle`, `name`, `startAutnum`, `endAutnum`, `type`, `country`, `status[]`, `contacts[]`, `events[]`, `source: "rdap"`
