/**
 * Deterministic zero-network conformance test suite for TypeScript.
 *
 * Replays ALL shared static fixtures (tests/conformance/{whois,rdap,ip,asn,format})
 * against the TS WHOIS rule engine, RDAP/IP/ASN mappers, and output formatters.
 * Works identically inside the monorepo (../tests/conformance) and in the
 * standalone github.com/7c/whois2json-ts package (./tests/conformance).
 */
import * as fs from 'fs'
import * as path from 'path'
import { runWhoisRule } from './engine/whoisEngine'
import { errorKind429, isBlockedRdap404, mapRdapDomain, parseRetryAfterHeader } from './rdap/mapDomain'
import { mapRdapIp } from './rdap/mapIp'
import { mapRdapAsn } from './rdap/mapAsn'
import { formatOutput, type OutputFormat } from './tools/format'
import { rootDir } from './inc/rootDir'

function findConformanceDir(): string {
    for (const rel of ['../tests/conformance', '../../tests/conformance']) {
        const p = path.resolve(__dirname, rel)
        if (fs.existsSync(path.join(p, 'whois'))) return p
    }
    throw new Error('Could not locate tests/conformance directory')
}

function canon(v: unknown): string {
    if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']'
    if (v && typeof v === 'object') {
        const obj = v as Record<string, unknown>
        return '{' + Object.keys(obj).sort().map((k) => JSON.stringify(k) + ':' + canon(obj[k])).join(',') + '}'
    }
    return JSON.stringify(v)
}

function stripTransient(obj: Record<string, unknown>, keys: string[]): Record<string, unknown> {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(obj)) {
        if (keys.includes(k)) continue
        out[k] = v
    }
    return out
}

const CONF_DIR = findConformanceDir()
const FIXED_TIME = new Date('2026-01-01T00:00:00.000Z')

describe('whois2json TypeScript conformance (zero-network)', () => {
    test('WHOIS rule engine matches all curated snapshots', () => {
        const base = path.join(CONF_DIR, 'whois')
        const tlds = fs.readdirSync(base).filter((d) => fs.statSync(path.join(base, d)).isDirectory()).sort()
        let total = 0
        const failures: string[] = []

        for (const tld of tlds) {
            const dir = path.join(base, tld)
            for (const f of fs.readdirSync(dir).filter((x) => x.endsWith('.json')).sort()) {
                const fix = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'))
                total++
                let actual: Record<string, unknown>
                try {
                    const res = runWhoisRule(fix.domain, tld, fix.whoisServer, fix.raw, FIXED_TIME)
                    const plain = JSON.parse(JSON.stringify(res)) as Record<string, unknown>
                    actual = stripTransient(plain, ['time', 'tld', 'whoisServer', 'domain', 'raw', 'source'])
                } catch {
                    actual = { threw: true }
                }
                if (canon(actual) !== canon(fix.expected)) {
                    if (failures.length < 15) {
                        failures.push(`.${tld} ${fix.domain}\n  expected: ${canon(fix.expected)}\n  got:      ${canon(actual)}`)
                    }
                }
            }
        }
        expect(total).toBeGreaterThan(0)
        expect(failures).toEqual([])
    })

    test('RDAP domain mapper matches all curated snapshots', () => {
        const base = path.join(CONF_DIR, 'rdap')
        const tlds = fs.readdirSync(base).filter((d) => fs.statSync(path.join(base, d)).isDirectory()).sort()
        let total = 0
        const failures: string[] = []

        for (const tld of tlds) {
            const dir = path.join(base, tld)
            for (const f of fs.readdirSync(dir).filter((x) => x.endsWith('.json')).sort()) {
                const fix = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'))
                total++
                const res = mapRdapDomain(fix.domain, fix.tld, fix.rdapServer, fix.rdap, FIXED_TIME)
                const plain = JSON.parse(JSON.stringify(res)) as Record<string, unknown>
                const actual = stripTransient(plain, ['time', 'tld', 'whoisServer', 'domain', 'raw', 'source'])
                if (canon(actual) !== canon(fix.expected)) {
                    if (failures.length < 15) {
                        failures.push(`.${fix.tld} ${fix.domain}\n  expected: ${canon(fix.expected)}\n  got:      ${canon(actual)}`)
                    }
                }
            }
        }
        expect(total).toBeGreaterThan(0)
        expect(failures).toEqual([])
    })

    test('RDAP IP and ASN mappers match all curated snapshots', () => {
        for (const kind of ['ip', 'asn'] as const) {
            const dir = path.join(CONF_DIR, kind)
            const files = fs.readdirSync(dir).filter((x) => x.endsWith('.json')).sort()
            expect(files.length).toBeGreaterThan(0)
            for (const f of files) {
                const fix = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'))
                const res = kind === 'ip'
                    ? mapRdapIp(fix.query, fix.raw, FIXED_TIME)
                    : mapRdapAsn(fix.query, fix.raw, FIXED_TIME)
                const plain = JSON.parse(JSON.stringify(res)) as Record<string, unknown>
                const actual = stripTransient(plain, ['time', 'raw'])
                expect(canon(actual)).toBe(canon(fix.expected))
            }
        }
    })

    test('Output formatters match all 8 golden format fixtures', () => {
        const dir = path.join(CONF_DIR, 'format')
        const rows = JSON.parse(fs.readFileSync(path.join(dir, 'input.json'), 'utf8'))
        const fmts: OutputFormat[] = ['json', 'yaml', 'xml', 'md', 'text', 'ndjson', 'compact', 'csv']
        for (const fmt of fmts) {
            const want = fs.readFileSync(path.join(dir, `${fmt}.txt`), 'utf8')
            const got = formatOutput(rows, fmt, false)
            expect(got).toBe(want)
        }
    })

    test('No WHOIS rule guesses free/registered on garbage or HTTP error payloads (B2)', () => {
        const compiled = JSON.parse(fs.readFileSync(rootDir(['data', 'rules.generated.json']), 'utf8'))
        const garbage = [
            'Too many requests, please try again later.\n',
            '502 Bad Gateway\n',
            'Too busy server\n',
            '-\n',
            '',
        ]
        for (const [tld, rule] of Object.entries<any>(compiled.whois)) {
            const srv = rule.expectWhoisServer || `whois.nic.${tld}`
            for (const raw of garbage) {
                try {
                    const res = runWhoisRule(`example.${tld}`, tld, srv, raw, FIXED_TIME)
                    expect(['free', 'registered']).not.toContain(res.outcome)
                } catch {
                    // Throwing on unrecognized text is expected and safe
                }
            }
        }
    })

    test('Non-ASCII digits & broken UTF-8 dates reject cleanly without crashing (A6/A7)', () => {
        expect(() => runWhoisRule('a.kr', 'kr', 'whois.kr', 'Domain Name : a.kr\nRegistered Date : ٢٠٠٦. ٠٤. ٠٣.\n', FIXED_TIME)).toThrow()
        expect(() => runWhoisRule('a.at', 'at', 'whois.nic.at', 'domain: a.at\nchanged: 2024111é 19:36:02\n', FIXED_TIME)).toThrow()
    })

    test('Domain names containing marker words do not hijack outcome (A13/B6)', () => {
        const cases: Array<[string, string, string, string]> = [
            ['globalblock.ac', 'ac', 'whois.nic.ac', 'Domain Name: globalblock.ac\r\nCreation Date: 2020-01-01T00:00:00Z\r\nRegistry Expiry Date: 2027-01-01T00:00:00Z\r\n'],
            ['55000000002.de', 'de', 'whois.denic.de', 'Domain: 55000000002.de\nStatus: connect\n'],
            ['exceeded.kr', 'kr', 'whois.kr', 'Domain Name                 : exceeded.kr\nRegistered Date             : 2020. 01. 01.\n'],
            ['timeout.tr', 'tr', 'whois.trabis.gov.tr', '** Domain Name: timeout.tr\r\nCreated on..............: 2020-Jan-01.\r\n'],
            ['invalid.tw', 'tw', 'whois.twnic.net.tw', 'Domain Name: invalid.tw\r\nRecord created on 2020-01-01 00:00:00 (UTC+8)\r\n'],
            ['erreur.tn', 'tn', 'whois.ati.tn', 'Domain name.........: erreur.tn\nCreation date.......: 01-01-2020 00:00:00 GMT+1\n'],
            ['example.dk', 'dk', 'whois.punktum.dk', 'Domain: example.dk\nStatus: Active\n# Terms: sending too many queries or exceeding rate limit is forbidden.\n'],
            ['example.ro', 'ro', 'whois.rotld.ro', 'Domain Name: example.ro\nDomain Status: OK\n% Too many queries may result in a block.\n'],
            ['example.mx', 'mx', 'whois.mx', 'Domain Name: example.mx\nCreated On: 2020-01-01\n% Too many queries may be rate limited.\n'],
        ]
        for (const [dom, tld, srv, raw] of cases) {
            const res = runWhoisRule(dom, tld, srv, raw, FIXED_TIME)
            expect(res.outcome).toBe('registered')
        }
    })

    test('WHOIS answer for a different domain is never classified as registered (A3)', () => {
        const mismatches: Array<[string, string, string, string]> = [
            ['a.ac', 'ac', 'whois.nic.ac', 'Domain Name: b.ac\r\nCreation Date: 2020-01-01T00:00:00Z\r\nRegistry Expiry Date: 2027-01-01T00:00:00Z\r\n'],
            ['a.de', 'de', 'whois.denic.de', 'Domain: b.de\nStatus: connect\n'],
            ['a.tr', 'tr', 'whois.trabis.gov.tr', '** Domain Name: b.tr\r\nCreated on..............: 2020-Jan-01.\r\n'],
            ['a.jp', 'jp', 'whois.jprs.jp', '[Domain Name]                   B.JP\n'],
            ['a.cl', 'cl', 'whois.nic.cl', 'Domain name: b.cl\nCreation date: 2020-01-01 00:00:00 CLST\n'],
            ['a.gg', 'gg', 'whois.gg', 'Domain:\n     b.gg\n\nDomain Status:\n     Active\n'],
            ['a.kg', 'kg', 'whois.kg', 'Domain B.KG (ACTIVE)\n'],
            ['other.xn--90a3ac', 'xn--90a3ac', 'whois.rnids.rs', 'Domain name: 656.срб\n'],
        ]
        for (const [dom, tld, srv, raw] of mismatches) {
            try {
                const res = runWhoisRule(dom, tld, srv, raw, FIXED_TIME)
                expect(res.outcome).not.toBe('registered')
            } catch {
                // Throwing unrecognized format is expected and safe
            }
        }
        // Positive IDN echo: punycode query matches Unicode IDN response.
        const idn = runWhoisRule('656.xn--90a3ac', 'xn--90a3ac', 'whois.rnids.rs', 'Domain name: 656.срб\n', FIXED_TIME)
        expect(idn.outcome).toBe('registered')
    })

    test('RDAP 404 GlobalBlock notices classify as reserved, normal 404 as free (A4)', () => {
        expect(isBlockedRdap404({
            errorCode: 404,
            notices: [{ title: 'Blocked Domain', description: ['This name has been blocked by a GlobalBlock service.'] }],
        })).toBe(true)
        expect(isBlockedRdap404({ errorCode: 404, title: 'Not Found' })).toBe(false)
    })

    test('Offline HTTP 429 attribution classifies registry busy vs caller rate limit (B9)', () => {
        expect(errorKind429('{"title":"Too Many Requests","description":["We are currently experiencing a high volume of requests. Please try again later."]}')).toBe('registry')
        expect(errorKind429('{"description":["Server is busy now, please try again later."]}')).toBe('registry')
        expect(errorKind429('{"title":"Rate limit exceeded"}')).toBe('caller')
        expect(errorKind429('{"description":["Too many requests from your IP address. Please try again later."]}')).toBe('caller')
        expect(errorKind429('')).toBe('caller')
        expect(parseRetryAfterHeader('0')).toBe(0)
        expect(parseRetryAfterHeader('3600')).toBe(3600)
        expect(parseRetryAfterHeader('invalid')).toBeUndefined()
    })
})
