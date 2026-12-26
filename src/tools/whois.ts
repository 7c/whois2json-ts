#!/usr/bin/env node
/*
    whois2json CLI — RDAP-first domain/IP/ASN lookup tool.
*/
import * as crypto from 'crypto'
import * as fs from 'fs'
import * as path from 'path'
import minimist from 'minimist'
import chalk from 'chalk'
import { getQueryType } from 'rdap'
import { parseDomain, tldDetails } from 'whoisserver-world'
import { Whois } from '../models/Whois'
import { rdapDomain, rdapIp, rdapAsn, rdapBaseOfTld } from '../rdap/RdapClient'
import { findServerOverride, hasWhoisRule } from '../engine/whoisEngine'
import { whoisServerOfTld } from '../inc/whoisServerOfTld'
import type { WhoisLookupResult } from '../parsers/root'
import { formatOutput, pickFormat } from './format'
import { dnsVerify } from './verify'
import { parseProxy, redactProxy, type ParsedProxy } from '../inc/proxy'

const args = minimist(process.argv.slice(2), {
    string: ['tld', 'server', 'only', 'concurrency', 'expiring', 'timeout', 'cache', 'cache-ttl', 'proxy'],
    boolean: [
        'raw', 'help', 'color', 'dry', 'verify', 'stdin', 'stats',
        'json', 'yaml', 'yml', 'xml', 'md', 'markdown', 'text', 'txt',
        'ndjson', 'jsonl', 'compact', 'csv',
    ],
    alias: { h: 'help', c: 'compact', j: 'concurrency' },
})

/** A --server override: an RDAP base URL (http/https) or a classic WHOIS host. */
type ServerOverride = { kind: 'rdap' | 'whois'; uri: string }

/** Auto-detect server kind: an http(s) URL is RDAP, anything else is a WHOIS host. */
function detectServer(server: string | undefined): ServerOverride | undefined {
    const uri = server?.trim()
    if (!uri) return undefined
    return { kind: /^https?:\/\//i.test(uri) ? 'rdap' : 'whois', uri }
}

/** Process exit codes (also documented in --help). */
const EXIT = { OK: 0, PARTIAL: 1, USAGE: 2, FAILED: 3, EXPIRING: 4 } as const

// Colorful help for human consumption (disabled only when NO_COLOR is set).
const hc = new chalk.Instance({ level: process.env.NO_COLOR ? 0 : 1 })
const c = {
    title: (s: string) => hc.bold.cyan(s),
    head: (s: string) => hc.bold.yellow(s),
    flag: (s: string) => hc.green(s),
    cmd: (s: string) => hc.cyan(s),
    dim: (s: string) => hc.dim(s),
}

/** Colour an example line "cmd ...   # comment" → cyan command, dim comment. */
function example(line: string): string {
    const i = line.indexOf('#')
    if (i === -1) return '  ' + c.cmd(line.trim())
    return '  ' + c.cmd(line.slice(0, i).trimEnd()) + ' ' + c.dim(line.slice(i))
}

function helpText(): string {
    const h = c.head
    return `${c.title('whois2json')} ${c.dim('— registration data as JSON, RDAP-first')}

${h('DESCRIPTION')}
  Resolves domains, IP addresses and ASNs to structured JSON. Each argument is
  auto-detected and routed:

    ${c.flag('domain')}   queried over RDAP first; falls back to classic port-43 WHOIS when
             the TLD has no RDAP server or RDAP fails transiently. A 404 means
             the domain is available ("free"). ~1200 TLDs are covered via RDAP,
             plus 188 via the declarative WHOIS engine for the fallback path.
    ${c.flag('IPv4/v6')}  queried over RDAP (RIR data: network range, type, country, abuse).
    ${c.flag('ASN')}      queried over RDAP ("AS15169" or bare "15169").

  Output is JSON: a single object for one argument, or an array for several.
  Every successful result carries a "source" field: "rdap" or "whois".

${h('USAGE')}
  ${c.cmd('whois2json <query> [more ...] [--raw] [--yaml|--xml|--md|--text]')}
  ${c.cmd('whois2json --tld <tld>')}      ${c.dim('show what whoisserver-world knows about a TLD')}
  ${c.cmd('whois2json --help')}

${h('ARGUMENTS')}
  ${c.flag('<query>')}   one or more of: domain (example.com), IPv4 (8.8.8.8),
            IPv6 (2001:4860:4860::8888), or ASN (AS15169 / 15169)

${h('OPTIONS')}
  ${c.flag('--tld <tld>')}   print the whoisserver-world TLD record (whois + RDAP servers, IDN, …)
  ${c.flag('--server <uri>')} override the server: an http(s) URL → RDAP, else a classic
                 WHOIS host. Forces that server (no RDAP↔WHOIS fallback).
  ${c.flag('--raw')}         include the raw RDAP/WHOIS payload under "raw"
  ${c.flag('--verify')}      cross-check vs DNS NS delegation; adds a "verify" block,
                 warns when a "free" domain is NS-delegated (likely registered)
  ${c.flag('--dry')}         print resolved operation per query without network I/O
  ${c.flag('--stdin')}       read queries from stdin (auto-enabled when piped; ignores # comments)
  ${c.flag('-j, --concurrency <N>')} run up to N lookups concurrently (default: 1, streams --ndjson)
  ${c.flag('--only <csv>')}  filter results by outcome, EPP status, kind, or source (e.g. free,pendingDelete)
  ${c.flag('--expiring <days>')} annotate ageDays/expiresInDays/expiringSoon; exit 4 if any <= days
  ${c.flag('--timeout <ms>')} per-query network timeout in ms (default: 15000, range 500..120000)
  ${c.flag('--cache <dir>')} on-disk shared JSON cache dir (reusable across TS/Go/Rust/Python CLIs)
  ${c.flag('--cache-ttl <sec>')} cache TTL in seconds (default: 3600)
  ${c.flag('--proxy <url>')} route RDAP & WHOIS via socks4/socks4a/socks5/socks5h/http/https proxy
  ${c.flag('--stats')}       print a 1-line colored batch summary to stderr
  ${c.flag('--json')}        output JSON, pretty-printed (default)
  ${c.flag('--compact|-c')}  output JSON, single line (minified)
  ${c.flag('--ndjson')}      output newline-delimited JSON (one result per line)
  ${c.flag('--csv')}         output CSV (flattened columns; best for many domains)
  ${c.flag('--yaml|--yml')}  output YAML
  ${c.flag('--xml')}         output XML
  ${c.flag('--md')}          output Markdown
  ${c.flag('--text|--txt')}  output plain indented text
  ${c.flag('--color')}       colorize JSON output (keys, values, outcome/source)
  ${c.flag('-h, --help')}    show this help

${c.head('EXIT CODES')}
  ${c.flag('0')}  all lookups succeeded
  ${c.flag('1')}  partial — some queries succeeded, some errored
  ${c.flag('2')}  usage error (no arguments, unknown --tld)
  ${c.flag('3')}  all queries errored
  ${c.flag('4')}  expiry alert — one or more domains expire within --expiring <days>

${h('OUTPUT FIELDS')}
  ${c.flag('domain')}   outcome (registered|reserved|free|premium|invalid|error), status[],
           nameservers[], created/updated/expiration, registrar{...}, source,
           and for RDAP: handle, dnssec
  ${c.flag('ip')}       handle, startAddress/endAddress, cidr, ipVersion, name, type,
           country, parentHandle, status[], contacts[], events[]
  ${c.flag('asn')}      handle, startAutnum/endAutnum, name, type, status[], contacts[], events[]

${h('EXAMPLES')}
${example('whois2json example.com                         # one domain (RDAP)')}
${example('whois2json nic.shop                            # RDAP-only TLD')}
${example('whois2json google.de                           # no RDAP → WHOIS fallback')}
${example('whois2json 8.8.8.8                             # IPv4 network')}
${example('whois2json 2001:4860:4860::8888                # IPv6 network')}
${example('whois2json AS15169                             # ASN')}
${example('whois2json example.com 1.1.1.1 AS13335         # mixed, returns a JSON array')}
${example('whois2json --tld shop                          # TLD metadata from whoisserver-world')}
${example('whois2json nic.shop --server https://rdap.gmoregistry.net/rdap/   # force this RDAP server')}
${example('whois2json google.com --server whois.verisign-grs.com             # force this WHOIS host')}
${example('whois2json --raw nic.shop                      # include the raw RDAP payload')}
${example('whois2json --yaml nic.shop                     # YAML output')}
${example('whois2json --xml 8.8.8.8                       # XML output')}
${example('whois2json --md AS15169                        # Markdown output')}
${example('cat domains.txt | whois2json -j 8 --ndjson     # concurrent streaming pipeline')}
${example('cat ideas.txt | whois2json -j 6 --only free    # filter only available domains')}
${example('whois2json --expiring 30 example.com nic.de    # CI/cron expiry monitor (exit 4)')}
`
}

/** Strip a URL/host-path input down to the bare host (https://www.x.org/p → www.x.org). */
function hostFromQuery(q: string): string {
    const s = q.trim()
    if (s.includes('://')) {
        try {
            const u = new URL(s)
            if (u.hostname) return u.hostname.replace(/^\[|\]$/g, '') // strip IPv6 [] (Go's url.Hostname does too)
        } catch {
            /* fall through to manual stripping */
        }
    }
    const cut = s.search(/[/?#]/)
    let h = cut >= 0 ? s.slice(0, cut) : s
    // strip a single :port (but not an IPv6 literal)
    if (h.includes(':') && !h.includes('::') && (h.match(/:/g) || []).length === 1) h = h.slice(0, h.indexOf(':'))
    return h
}

/** Resolve a query to the operation that WOULD run, without network I/O (--dry). */
function planOne(input: string): Record<string, unknown> {
    const host = hostFromQuery(input)
    const type = getQueryType(host)
    if (type === 'ip') return { query: input, kind: 'ip', host, source: 'rdap' }
    if (type === 'autnum') return { query: input, kind: 'asn', host, source: 'rdap' }
    const parsed = parseDomain(host)
    if (!parsed || !parsed.domain || !parsed.tld) return { query: input, kind: 'invalid', host }
    const plan: Record<string, unknown> = { query: input, kind: 'domain', host, domain: parsed.domain, tld: parsed.tld }
    const ov = findServerOverride(parsed.domain)
    if (ov) {
        if (ov.unsupported) { plan.source = 'none'; return plan }
        if (ov.rdapServer) { plan.source = 'rdap'; plan.server = ov.rdapServer; return plan }
        if (ov.whoisServer && hasWhoisRule(ov.rule ?? parsed.tld)) { plan.source = 'whois'; plan.server = ov.whoisServer; return plan }
    }
    const rdapBase = rdapBaseOfTld(parsed.tld)
    if (rdapBase) { plan.source = 'rdap'; plan.server = rdapBase }
    else if (hasWhoisRule(parsed.tld)) { plan.source = 'whois'; plan.server = whoisServerOfTld(parsed.tld) }
    else plan.source = 'none'
    return plan
}

async function lookupOne(
    whois: Whois,
    input: string,
    server?: ServerOverride,
    proxy?: ParsedProxy | null,
    timeout?: number,
): Promise<WhoisLookupResult> {
    const host = hostFromQuery(input) // accept URLs/paths; parseDomain reduces to the registrable domain
    const type = getQueryType(host) // domain | ip | autnum | nameserver | entity | help
    const time = new Date()
    // For IP/ASN only an RDAP server makes sense; a WHOIS host is ignored.
    const rdapOpts = {
        ...(server?.kind === 'rdap' ? { baseUrl: server.uri } : {}),
        ...(proxy ? { proxy } : {}),
        ...(timeout ? { timeout } : {}),
    }

    if (type === 'ip') return rdapIp(host, time, rdapOpts)
    if (type === 'autnum') return rdapAsn(host, time, rdapOpts)

    // Domain. With --server, use exactly that server (no RDAP↔WHOIS fallback).
    if (server) {
        if (server.kind === 'whois') return whois.perform(host, server.uri) // force classic WHOIS at this host
        const parsed = parseDomain(host)
        if (!parsed || !parsed.domain || !parsed.tld) throw new Error(`Invalid domain: ${input}`)
        return rdapDomain(parsed.domain, parsed.tld, time, { baseUrl: server.uri, proxy: proxy ?? undefined, timeout })
    }
    // Default: RDAP-first via Whois.perform (with WHOIS fallback).
    return whois.perform(host)
}

/** Read non-empty queries from stdin, stripping full-line and inline # comments. */
function readStdinQueries(): string[] {
    let raw = ''
    try {
        raw = fs.readFileSync(0, 'utf8')
    } catch {
        return []
    }
    const out: string[] = []
    for (const line of raw.split(/\r?\n/)) {
        const clean = line.split('#')[0].trim()
        if (clean) out.push(clean)
    }
    return out
}

/** Check whether a result object matches the --only CSV filter tokens. */
function matchesOnly(rec: Record<string, unknown>, only: Set<string>): boolean {
    if (only.size === 0) return true
    const check = (v: unknown) => typeof v === 'string' && only.has(v.toLowerCase())
    if (check(rec.outcome) || check(rec.kind) || check(rec.source)) return true
    if (rec.error !== undefined && only.has('error')) return true
    if (Array.isArray(rec.status)) {
        for (const s of rec.status) if (check(s)) return true
    }
    return false
}

/** Annotate registered results with ageDays / expiresInDays / expiringSoon when --expiring is set. */
function applyExpiring(rec: Record<string, unknown>, thresholdDays: number, nowMs: number): boolean {
    if (rec.outcome !== 'registered' || typeof rec.expiration !== 'string') return false
    const expMs = Date.parse(rec.expiration)
    if (isNaN(expMs)) return false
    const expiresInDays = Math.floor((expMs - nowMs) / 86400_000)
    if (typeof rec.created === 'string') {
        const crMs = Date.parse(rec.created)
        if (!isNaN(crMs)) rec.ageDays = Math.floor((nowMs - crMs) / 86400_000)
    }
    rec.expiresInDays = expiresInDays
    const soon = expiresInDays <= thresholdDays
    rec.expiringSoon = soon
    if (soon) {
        const msg = expiresInDays < 0
            ? `EXPIRED ${Math.abs(expiresInDays)}d ago (${rec.expiration})`
            : `expires in ${expiresInDays}d (${rec.expiration})`
        console.error(`expiring: ${rec.domain} — ${msg}`)
    }
    return soon
}

/** Cross-language shared cache key (matches Go, Rust, Python byte-for-byte). */
function cacheHash(input: string, serverUri: string, raw: boolean, verify: boolean): string {
    const key = `v1|${input.trim().toLowerCase()}|${serverUri}|${raw ? '1' : '0'}|${verify ? '1' : '0'}`
    return crypto.createHash('sha256').update(key, 'utf8').digest('hex')
}

function cacheRead(dir: string, hash: string, ttlSec: number): Record<string, unknown> | null {
    const p = path.join(dir, `${hash}.json`)
    try {
        const doc = JSON.parse(fs.readFileSync(p, 'utf8'))
        const nowSec = Math.floor(Date.now() / 1000)
        if (typeof doc?.cachedAt === 'number' && nowSec - doc.cachedAt <= ttlSec && doc.result && typeof doc.result === 'object') {
            return { ...doc.result }
        }
    } catch { /* cache miss */ }
    return null
}

function cacheWrite(dir: string, hash: string, ttlSec: number, result: Record<string, unknown>): void {
    try {
        fs.mkdirSync(dir, { recursive: true })
        const p = path.join(dir, `${hash}.json`)
        const payload = JSON.stringify({ cachedAt: Math.floor(Date.now() / 1000), ttlSec, result })
        fs.writeFileSync(p, payload)
    } catch { /* ignore cache write error */ }
}

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
    return new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error(`lookup timeout after ${ms}ms`)), ms)
        promise.then(
            (v) => { clearTimeout(t); resolve(v) },
            (e) => { clearTimeout(t); reject(e) },
        )
    })
}

async function main(): Promise<void> {
    if (args.help) {
        console.log(helpText())
        process.exit(0)
    }

    const format = pickFormat(args)

    // Parse & validate new pipeline/monitor flags.
    let concurrency = 1
    if (args.concurrency !== undefined && args.concurrency !== '') {
        concurrency = Number(args.concurrency)
        if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 64) {
            console.error(`Invalid --concurrency/-j value: ${args.concurrency} (must be integer 1..64)`)
            process.exit(EXIT.USAGE)
        }
    }
    let expiringDays: number | null = null
    if (args.expiring !== undefined && args.expiring !== '') {
        expiringDays = Number(args.expiring)
        if (!Number.isInteger(expiringDays) || expiringDays < 0) {
            console.error(`Invalid --expiring value: ${args.expiring} (must be integer >= 0)`)
            process.exit(EXIT.USAGE)
        }
    }
    let timeoutMs = 15000
    if (args.timeout !== undefined && args.timeout !== '') {
        timeoutMs = Number(args.timeout)
        if (!Number.isInteger(timeoutMs) || timeoutMs < 500 || timeoutMs > 120000) {
            console.error(`Invalid --timeout value: ${args.timeout} (must be integer 500..120000)`)
            process.exit(EXIT.USAGE)
        }
    }
    const cacheDir = typeof args.cache === 'string' && args.cache.trim() ? args.cache.trim() : null
    let cacheTtl = 3600
    if (args['cache-ttl'] !== undefined && args['cache-ttl'] !== '') {
        cacheTtl = Number(args['cache-ttl'])
        if (!Number.isInteger(cacheTtl) || cacheTtl < 1) {
            console.error(`Invalid --cache-ttl value: ${args['cache-ttl']} (must be integer >= 1)`)
            process.exit(EXIT.USAGE)
        }
    }
    let proxyCfg: ParsedProxy | null = null
    if (args.proxy !== undefined && args.proxy !== '') {
        try {
            proxyCfg = parseProxy(String(args.proxy))
        } catch (err) {
            console.error(`Invalid --proxy value: ${err instanceof Error ? err.message : String(err)}`)
            process.exit(EXIT.USAGE)
        }
    }
    const onlySet = new Set<string>(
        String(args.only ?? '')
            .split(',')
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean),
    )

    // --tld mode: print the whoisserver-world record for a TLD.
    if (args.tld) {
        const tld = String(args.tld).replace(/^\./, '').trim().toLowerCase()
        const details = tldDetails(tld)
        if (!details) {
            console.error(`Unknown TLD: ${tld}`)
            process.exit(EXIT.USAGE)
        }
        const plain = JSON.parse(JSON.stringify(details))
        console.log(formatOutput([plain], format, args.color))
        process.exit(EXIT.OK)
    }

    const rawArgs: string[] = args._.map(String)
    const hasDash = rawArgs.includes('-')
    const inputs: string[] = rawArgs.filter((a) => a !== '-')
    if (args.stdin || hasDash || (inputs.length === 0 && !process.stdin.isTTY)) {
        inputs.push(...readStdinQueries())
    }

    if (inputs.length === 0) {
        console.error(helpText())
        process.exit(EXIT.USAGE)
    }

    const server = detectServer(args.server)
    const whois = new Whois({ timeout: timeoutMs, ...(proxyCfg ? { proxy: proxyCfg } : {}) })
    const started = Date.now()
    const streamNdjson = format === 'ndjson'
    const results: Record<string, unknown>[] = new Array(inputs.length)
    let errors = 0
    let expiringHits = 0
    let cacheHits = 0
    let shownCount = 0

    const processOne = async (idx: number): Promise<void> => {
        const input = inputs[idx]
        let rec: Record<string, unknown>
        if (args.dry) {
            rec = planOne(input)
            if (proxyCfg) rec.proxy = redactProxy(proxyCfg)
        } else {
            const hash = cacheDir ? cacheHash(input, server?.uri ?? '', Boolean(args.raw), Boolean(args.verify)) : ''
            const cached = cacheDir ? cacheRead(cacheDir, hash, cacheTtl) : null
            if (cached) {
                cacheHits++
                rec = cached
                if (expiringDays !== null && applyExpiring(rec, expiringDays, Date.now())) {
                    expiringHits++
                }
            } else {
                try {
                    const result = await withTimeout(lookupOne(whois, input, server, proxyCfg, timeoutMs), timeoutMs)
                    rec = JSON.parse(JSON.stringify(result)) as Record<string, unknown>
                    if (!args.raw) delete rec.raw
                    if (args.verify && rec.domain && rec.objectType === undefined) {
                        const v = await dnsVerify(String(rec.domain), String(rec.outcome))
                        rec.verify = v
                        if (v.conflict) console.error(`verify: ${rec.domain} — ${v.note}`)
                    }
                    if (cacheDir && rec.outcome !== 'error') {
                        cacheWrite(cacheDir, hash, cacheTtl, rec)
                    }
                    if (expiringDays !== null && applyExpiring(rec, expiringDays, Date.now())) {
                        expiringHits++
                    }
                } catch (err) {
                    errors++
                    rec = { query: input, error: err instanceof Error ? err.message : String(err) }
                }
            }
        }
        results[idx] = rec
        if (streamNdjson && matchesOnly(rec, onlySet)) {
            shownCount++
            process.stdout.write(formatOutput([rec as any], 'ndjson', args.color) + '\n')
        }
    }

    // Bounded worker pool (size = min(concurrency, inputs.length))
    let nextIdx = 0
    const workers = Math.min(concurrency, inputs.length)
    await Promise.all(
        Array.from({ length: workers }, async () => {
            while (true) {
                const idx = nextIdx++
                if (idx >= inputs.length) break
                await processOne(idx)
            }
        }),
    )

    if (!streamNdjson) {
        const filtered = results.filter((r) => matchesOnly(r, onlySet))
        shownCount = filtered.length
        if (filtered.length > 0) {
            console.log(formatOutput(filtered as any[], format, args.color))
        } else if (format === 'json' || format === 'compact') {
            console.log('[]')
        }
    }

    if (args.stats) {
        const counts: Record<string, number> = {}
        for (const r of results) {
            const k = String(r.outcome ?? r.kind ?? (r.error ? 'error' : 'ok'))
            counts[k] = (counts[k] || 0) + 1
        }
        const breakdown = Object.entries(counts)
            .sort((a, b) => a[0].localeCompare(b[0]))
            .map(([k, v]) => `${k}:${v}`)
            .join(' ')
        const parts = [`${inputs.length} queried (${breakdown})`]
        if (onlySet.size > 0) parts.push(`${shownCount} shown`)
        if (cacheDir) parts.push(`${cacheHits} cached`)
        if (expiringDays !== null) parts.push(`${expiringHits} expiring <=${expiringDays}d`)
        parts.push(`${Date.now() - started}ms`)
        console.error(`${c.head('stats:')} ${parts.join(' · ')}`)
    }

    // Exit code: 0 all ok · 1 some failed · 3 all failed · 4 expiry alert.
    const code =
        errors === 0
            ? (expiringHits > 0 ? EXIT.EXPIRING : EXIT.OK)
            : errors === inputs.length
                ? EXIT.FAILED
                : EXIT.PARTIAL
    process.exit(code)
}

main().catch((err) => {
    console.error(err)
    process.exit(EXIT.FAILED)
})
