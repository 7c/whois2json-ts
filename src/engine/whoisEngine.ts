/**
 * whoisEngine — interprets declarative per-TLD WHOIS rules (compiled from
 * rules/whois/*.yaml) into the canonical WhoisResult model. This is the
 * language-neutral logic; a Go engine implements the same primitives and both
 * are verified by the shared conformance suite.
 *
 * Primitive set (PoC subset): predicates contains/containsAny/matches/keyExists/
 * keyEquals/allOf/anyOf/default; extractors kv/kvMulti; transforms trim/lower/
 * upper/firstToken/stripTrailingDot; date formats iso; status maps; required.
 */
import fs from 'fs'
import {
    WhoisResult,
    WhoisResultRegistered,
    WhoisResultFree,
    WhoisResultReserved,
    WhoisResultPremium,
    WhoisResultInvalid,
    WhoisResultError,
    DomainStatus,
    DomainStatusItem,
    DomainRegistrar,
} from '../parsers/root'
import { rootDir } from '../inc/rootDir'
import { ukDate, ukStatus, ukNameservers, ukRegistrar } from './strategies/uk'

type Dict = Record<string, any>
// Compiled from rules/*.yaml by codegen/compile-rules.js (language-neutral data file).
const compiled = JSON.parse(fs.readFileSync(rootDir(['data', 'rules.generated.json']), 'utf8'))
const STATUS = compiled.status as { codes: string[]; maps: Record<string, Record<string, string>> }
const WHOIS = compiled.whois as Record<string, Dict>
const OVERRIDES = (compiled.overrides ?? {}) as Record<string, ServerOverrideRule>

export interface ServerOverrideRule {
    whoisServer?: string
    rdapServer?: string
    rule?: string
    unsupported?: boolean
    errorKind?: 'caller' | 'registry' | 'domain' | 'unknown'
    note?: string
}

/** Longest-matching suffix override from rules/overrides.yaml (e.g. "ukserp.ac.uk" → overrides["ac.uk"], "police.uk" → overrides["police.uk"]). */
export function findServerOverride(domain: string): ServerOverrideRule | null {
    const labels = domain.trim().replace(/\.$/, '').toLowerCase().split('.')
    for (let i = 0; i < labels.length; i++) {
        const suffix = labels.slice(i).join('.')
        if (OVERRIDES[suffix]) return OVERRIDES[suffix]
    }
    return null
}

// Named strategies — the controlled escape hatch for irregular TLDs. Each is a
// fixed, spec'd function the Go engine must implement identically.
const STRATEGIES: Record<string, (raw: string, spec: Dict) => any> = {
    'uk-dates': (raw, spec) => ukDate(raw, spec),
    'uk-status': (raw) => ukStatus(raw),
    'uk-nameservers': (raw) => ukNameservers(raw),
    'uk-registrar': (raw) => ukRegistrar(raw),
}
function callStrategy(raw: string, spec: Dict): any {
    const fn = STRATEGIES[spec.strategy]
    if (!fn) throw new Error(`unknown strategy: ${spec.strategy}`)
    return fn(raw, spec)
}

export function hasWhoisRule(tld: string): boolean {
    return !!WHOIS[tld]
}

/** Run the rule for `ruleKey ?? tld` against a raw WHOIS response → canonical WhoisResult. */
export function runWhoisRule(
    domain: string,
    tld: string,
    whoisServer: string,
    raw: string,
    time: Date,
    ruleKey?: string,
): WhoisResult {
    const key = ruleKey ?? tld
    const rule = WHOIS[key]
    if (!rule) throw new Error(`No WHOIS rule for tld: ${key}`)

    if (rule.expectWhoisServer && whoisServer !== rule.expectWhoisServer) {
        throw new Error(`Rule for .${key} expects ${rule.expectWhoisServer}, got ${whoisServer}`)
    }
    for (const must of rule.requireContains ?? []) {
        if (!raw.includes(must)) throw new Error(`.${key}: missing required marker "${must}"`)
    }

    const det = detect(rule, raw, domain, key)
    switch (det.outcome) {
        case 'free': return new WhoisResultFree(domain, time, raw, tld, whoisServer)
        case 'reserved': return new WhoisResultReserved(domain, time, raw, tld, whoisServer)
        case 'premium': return new WhoisResultPremium(domain, time, raw, tld, whoisServer)
        case 'invalid': return new WhoisResultInvalid(domain, time, raw, tld, whoisServer)
        case 'error': return new WhoisResultError(domain, time, raw, tld, whoisServer, det.message ?? 'server error', undefined, det.errorKind as any)
        case 'registered': return buildRegistered(rule, domain, tld, whoisServer, raw, time, det)
        default: throw new Error(`.${tld}: unhandled outcome "${det.outcome}"`)
    }
}

/* ----------------------------- detection ----------------------------- */

interface Detected { outcome: string; message?: string; errorKind?: string; status?: string[] }

function detect(rule: Dict, raw: string, domain: string, tld: string): Detected {
    for (const step of rule.detect ?? []) {
        if ('default' in step) {
            if (step.default === 'throw') break
            return { outcome: step.default, message: step.message, errorKind: step.errorKind, status: step.status }
        }
        if (evalPredicate(step.when, raw, domain)) {
            return { outcome: step.outcome, message: step.message, errorKind: step.errorKind, status: step.status }
        }
    }
    throw new Error(`.${tld}: unrecognized WHOIS format for ${domain}`)
}

function domainValueMatches(actualRaw: string, domain: string): boolean {
    const tok = actualRaw.trim().split(/\s+/)[0] ?? ''
    const a = tok.replace(/^\.+|\.+$/g, '').toLowerCase()
    const d = domain.trim().replace(/\.+$/g, '').toLowerCase()
    if (!a || !d) return false
    if (a === d) return true
    const aLabels = a.split('.')
    const dLabels = d.split('.')
    if (aLabels.length !== dLabels.length || aLabels.length < 2) return false
    const isAscii = (s: string) => /^[\x00-\x7f]*$/.test(s)
    for (let i = 0; i < aLabels.length; i++) {
        const al = aLabels[i]
        const dl = dLabels[i]
        if (al === dl) continue
        if (!isAscii(al) && dl.startsWith('xn--')) continue
        if (!isAscii(dl) && al.startsWith('xn--')) continue
        return false
    }
    return true
}

function evalPredicate(p: Dict, raw: string, domain: string): boolean {
    const sub = (s: string) => s.replace('{domain}', domain)
    if ('contains' in p) return raw.toLowerCase().includes(sub(String(p.contains)).toLowerCase())
    if ('containsAny' in p) return p.containsAny.some((s: string) => raw.toLowerCase().includes(sub(s).toLowerCase()))
    if ('matches' in p) return new RegExp(p.matches, 'im').test(raw)
    if ('keyExists' in p) return kv(raw, p.keyExists) !== null
    if ('keyMatchesDomain' in p) {
        const actual = kv(raw, p.keyMatchesDomain)
        return actual !== null && domainValueMatches(actual, domain)
    }
    if ('keyEquals' in p) {
        const { key, value, ci } = p.keyEquals
        const actual = kv(raw, key)
        if (actual == null) return false
        const expected = String(value).replace('{domain}', domain)
        return ci ? actual.toLowerCase() === expected.toLowerCase() : actual === expected
    }
    if ('allOf' in p) return p.allOf.every((x: Dict) => evalPredicate(x, raw, domain))
    if ('anyOf' in p) return p.anyOf.some((x: Dict) => evalPredicate(x, raw, domain))
    throw new Error(`unknown predicate: ${JSON.stringify(p)}`)
}

/* ----------------------------- extraction ----------------------------- */

function buildRegistered(
    rule: Dict, domain: string, tld: string, whoisServer: string, raw: string, time: Date, det: Detected,
): WhoisResultRegistered {
    const ex = rule.extract ?? {}

    const created = fieldDate(raw, ex.created)
    const updated = fieldDate(raw, ex.updated)
    const expiration = fieldDate(raw, ex.expiration)
    const nameservers = fieldNameservers(raw, ex.nameservers)
    // A detect step may pin a fixed status (e.g. .de Status:connect → [ok]); else extract/strategy.
    const status = det.status
        ? new DomainStatus(...det.status.map((c) => DomainStatusItem.from(c)))
        : fieldStatus(raw, ex.status)
    const registrar = fieldRegistrar(raw, ex.registrar)

    if (ex.created?.required && !created) throw new Error(`.${tld}: missing Creation Date for ${domain}`)
    if (ex.expiration?.required && !expiration) throw new Error(`.${tld}: missing Expiry Date for ${domain}`)
    if (ex.registrar?.name?.required && !registrar?.name) throw new Error(`.${tld}: missing Registrar for ${domain}`)

    const result = new WhoisResultRegistered(
        domain, time, raw, tld, whoisServer,
        status, nameservers, created, updated, expiration, registrar,
    )
    if (ex.handle) result.handle = kv(raw, ex.handle.kv)
    if (ex.dnssec) result.dnssec = fieldDnssec(raw, ex.dnssec)
    if (ex.transferred) result.transferred = fieldDate(raw, ex.transferred)
    if (ex.registrant) result.registrant = fieldRegistrant(raw, ex.registrant)
    result.source = 'whois'
    return result
}

const REDACTED_EXACT = new Set([
    'n/a', 'none', '-', 'private', 'private person', 'private company',
    'redacted', 'hidden', 'hidden!', 'not disclosed', 'not applicable',
])
const REDACTED_SUBSTR = [
    'redacted', 'not disclosed', 'statutory masking', 'gdpr masked', 'data protected', 'hidden personal data',
]

/** Strip GDPR/privacy placeholder strings so registrant metadata contains only real non-PII values. */
export function cleanNonRedacted(v: string | null | undefined): string | null {
    if (v == null) return null
    const s = v.trim()
    if (!s) return null
    const low = s.toLowerCase()
    if (REDACTED_EXACT.has(low)) return null
    if (REDACTED_SUBSTR.some((sub) => low.includes(sub))) return null
    return s
}

function fieldRegistrant(raw: string, spec: Dict | undefined): { org: string | null; country: string | null; state: string | null } | null {
    if (!spec) return null
    const get = (f: Dict | undefined) => (f?.kv ? cleanNonRedacted(kv(raw, f.kv)) : null)
    const org = get(spec.org)
    const country = get(spec.country)
    const state = get(spec.state)
    if (org || country || state) return { org, country, state }
    return null
}

const DNSSEC_TRUE = new Set([
    'signeddelegation', 'signed delegation', 'signed', 'yes', 'active', 'true', 'delegationsigned', '서명',
])
const DNSSEC_FALSE = new Set([
    'unsigned', 'unsigned delegation', 'unsigneddelegation', 'no', 'inactive', 'false', 'not signed', '미서명',
])

/** Normalize a WHOIS DNSSEC field value to boolean | null across all registries. */
function fieldDnssec(raw: string, spec: Dict | undefined): boolean | null {
    if (!spec?.kv) return null
    const v = kv(raw, spec.kv)
    if (v == null) return null
    const low = v.trim().toLowerCase()
    if (DNSSEC_TRUE.has(low)) return true
    if (DNSSEC_FALSE.has(low)) return false
    return null
}

/* field resolvers: a strategy wins; otherwise the declarative extractor. */
function fieldDate(raw: string, spec: Dict | undefined): Date | null {
    if (!spec) return null
    return spec.strategy ? (callStrategy(raw, spec) as Date | null) : dateField(raw, spec)
}
function fieldNameservers(raw: string, spec: Dict | undefined): string[] | null {
    if (!spec) return null
    if (spec.strategy) return callStrategy(raw, spec) as string[] | null
    if (spec.section) {
        const vals = sectionLines(raw, spec.section)
            .map((l) => transform(l.trim(), spec.transform))
            .filter((v) => v !== '')
        return orNull(vals)
    }
    if (spec.regex) {
        const re = new RegExp(spec.regex, 'gim')
        const vals: string[] = []
        let m: RegExpExecArray | null
        while ((m = re.exec(raw)) !== null) {
            const v = transform((m[1] ?? '').trim(), spec.transform)
            if (v) vals.push(v)
        }
        return orNull(vals)
    }
    return orNull(kvMulti(raw, spec.kvMulti).map((v) => transform(v, spec.transform)))
}
function fieldStatus(raw: string, spec: Dict | undefined): DomainStatus | null {
    if (!spec) return null
    return spec.strategy ? (callStrategy(raw, spec) as DomainStatus | null) : buildStatus(raw, spec)
}
function fieldRegistrar(raw: string, spec: Dict | undefined): DomainRegistrar | null {
    if (!spec) return null
    if (spec.strategy) return callStrategy(raw, spec) as DomainRegistrar | null
    if (spec.section) {
        const text = sectionLines(raw, spec.section).join('\n')
        if (spec.firstLine) {
            const first = text.split('\n').map((l) => l.trim()).find((l) => l !== '') ?? null
            return first ? new DomainRegistrar(first, null, null, null, null) : null
        }
        return buildRegistrar(text, spec) // kv lookups scoped to the section slice
    }
    return buildRegistrar(raw, spec)
}

/**
 * sectionLines — slice the indented/grouped block beneath a header line.
 * `start` is a substring (or /regex/) marking the header; `end` is 'blank'
 * (default — stop at the next empty line), 'dedent' (stop at the next column-0
 * line, i.e. the next header), or a /regex/ tested against each line. A blank
 * line always terminates. Returns the raw content lines (header excluded).
 */
function sectionLines(raw: string, sec: Dict): string[] {
    const lines = raw.split(/\r?\n/)
    const matchStart = lineMatcher(String(sec.start))
    const startIdx = lines.findIndex(matchStart)
    if (startIdx < 0) return []
    const endMode = sec.end ?? 'blank'
    const endRe = endMode !== 'blank' && endMode !== 'dedent' ? new RegExp(endMode) : null
    const out: string[] = []
    for (let i = startIdx + 1; i < lines.length; i++) {
        const line = lines[i]
        if (line.trim() === '') break // a blank line ends every section
        if (endMode === 'dedent' && !/^\s/.test(line)) break // next column-0 header
        if (endRe && endRe.test(line)) break
        out.push(line)
    }
    return out
}
function lineMatcher(start: string): (l: string) => boolean {
    const m = /^\/(.*)\/([a-z]*)$/.exec(start)
    if (m) {
        const re = new RegExp(m[1], m[2])
        return (l) => re.test(l)
    }
    return (l) => l.includes(start)
}

function buildStatus(raw: string, spec: Dict | undefined): DomainStatus | null {
    if (!spec) return null
    let values: string[] = []
    if (spec.regex) {
        const re = new RegExp(spec.regex, 'gim')
        let m: RegExpExecArray | null
        while ((m = re.exec(raw)) !== null) {
            const v = (m[1] ?? '').trim()
            if (v) values.push(v)
        }
    } else if (spec.kvMulti) {
        values = kvMulti(raw, spec.kvMulti)
    }
    if (spec.split) values = values.flatMap((v) => v.split(spec.split)) // CSV status (.tw "a,b")
    const tokens = values.map((v) => transform(v, spec.transform))
    const items = tokens
        .map((t) => mapStatus(t, spec.map ?? 'epp'))
        .filter((s): s is DomainStatusItem => s !== null) // skip unknown status codes (lenient)
    return items.length ? new DomainStatus(...items) : null
}

function buildRegistrar(raw: string, spec: Dict | undefined): DomainRegistrar | null {
    if (!spec) return null
    const f = (s: Dict | undefined) => (s ? kv(raw, s.kv) : null)
    const name = f(spec.name), url = f(spec.url), id = f(spec.id), email = f(spec.email), phone = f(spec.phone)
    const whoisServer = f(spec.whoisServer)
    if (name || url || id || email || phone || whoisServer) {
        return new DomainRegistrar(name, url, id, email, phone, whoisServer)
    }
    return null
}

function mapStatus(token: string, mapName: string): DomainStatusItem | null {
    const map = STATUS.maps[mapName]
    if (!map) throw new Error(`unknown status map: ${mapName}`)
    const canonical = Object.keys(map).length ? (map[token] ?? token) : token // {} = identity
    if (!STATUS.codes.includes(canonical)) return null // unknown → skip (lenient)
    return DomainStatusItem.from(canonical)
}

/* ----------------------------- primitives ----------------------------- */

function escapeRe(s: string): string {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}
// `[^\S\r\n]` = horizontal whitespace only, so an empty field doesn't bleed
// its capture across the newline into the next line.
function kvPattern(key: string): string {
    return '^[^\\S\\r\\n]*' + escapeRe(key) + '[^\\S\\r\\n]*:[^\\S\\r\\n]*(.+)$'
}
function kv(raw: string, key: string): string | null {
    const m = raw.match(new RegExp(kvPattern(key), 'im'))
    const v = m && m[1] != null ? m[1].trim() : ''
    return v === '' ? null : v // present-but-empty fields are treated as absent
}
function kvMulti(raw: string, key: string): string[] {
    const re = new RegExp(kvPattern(key), 'gim')
    const out: string[] = []
    let m: RegExpExecArray | null
    while ((m = re.exec(raw)) !== null) {
        const v = (m[1] ?? '').trim()
        if (v !== '') out.push(v)
    }
    return out
}
function transform(v: string, transforms: string[] = []): string {
    let x = v
    for (const t of transforms) {
        if (t === 'trim') x = x.trim()
        else if (t === 'lower') x = x.toLowerCase()
        else if (t === 'upper') x = x.toUpperCase()
        else if (t === 'firstToken') x = x.split(/\s+/)[0] ?? x
        else if (t === 'stripTrailingDot') x = x.replace(/\.$/, '')
        else if (t === 'stripTrailingComma') x = x.replace(/,$/, '')
        else throw new Error(`unknown transform: ${t}`)
    }
    return x
}
// MONTHS — for ymd-mon / dmy-mon / en-date (3-letter and full English month names).
const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec']
const MONTH_MAP: Record<string, number> = {
    jan: 0, january: 0, feb: 1, february: 1, mar: 2, march: 2, apr: 3, april: 3,
    may: 4, jun: 5, june: 5, jul: 6, july: 6, aug: 7, august: 7,
    sep: 8, sept: 8, september: 8, oct: 9, october: 9, nov: 10, november: 10, dec: 11, december: 11,
}
const NAMED_TZ_MINS: Record<string, number> = {
    JST: 540, KST: 540, CLST: -180, CLT: -240, EEST: 180, EET: 120,
    CEST: 120, CET: 60, BRT: -180, MSK: 180, IST: 330,
}

/** Extract a trailing timezone offset in minutes (+HH:MM, GMT+N, (JST), CLST, ...); 0 when absent. */
function trailingTzMinutes(tail: string): number {
    if (!tail) return 0
    const gmt = tail.match(/(?:GMT|UTC)\s*([+-])([0-9]{1,2})(?::([0-9]{2}))?/i)
    if (gmt) {
        const sign = gmt[1] === '-' ? -1 : 1
        return sign * (+gmt[2] * 60 + +(gmt[3] ?? 0))
    }
    const num = tail.match(/([+-])([0-9]{2}):?([0-9]{2})\b/)
    if (num) {
        const sign = num[1] === '-' ? -1 : 1
        return sign * (+num[2] * 60 + +num[3])
    }
    const named = tail.match(/\b(JST|KST|CLST|CLT|EEST|EET|CEST|CET|BRT|MSK|IST)\b/i)
    if (named) return NAMED_TZ_MINS[named[1].toUpperCase()] ?? 0
    return 0
}

function dateValue(raw: string, spec: Dict): string | null {
    const scope = spec.section ? sectionLines(raw, spec.section).join('\n') : raw
    if (spec.kv) return kv(scope, spec.kv)
    if (spec.regex) {
        const m = scope.match(new RegExp(spec.regex, 'im'))
        const v = m && m[1] != null ? m[1].trim() : ''
        return v === '' ? null : v
    }
    return null
}
function dateField(raw: string, spec: Dict | undefined): Date | null {
    if (!spec) return null
    const v = dateValue(raw, spec)
    if (v == null) return null
    if (spec.date === 'ymd-mon') {
        // "YYYY-Mon-DD" (.tr "2023-Jan-20.") — UTC midnight.
        const m = v.match(/^([0-9]{4})-([A-Za-z]{3})-([0-9]{2})/)
        const mo = m ? MONTHS.indexOf(m[2].toLowerCase()) : -1
        if (!m || mo < 0) throw new Error(`invalid ymd-mon date: ${v}`)
        return new Date(Date.UTC(+m[1], mo, +m[3]))
    }
    if (spec.date === 'ymdhms-tz') {
        // "YYYY-MM-DD HH:MM:SS (UTC+8)" (.tw) — shift the named offset to UTC.
        const m = v.match(/^([0-9]{4})-([0-9]{2})-([0-9]{2})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}).*\(UTC([+-]?[0-9]{1,2})\)/)
        if (!m) throw new Error(`invalid ymdhms-tz date: ${v}`)
        const utcMs = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6])
        return new Date(utcMs - +m[7] * 3600_000) // local = UTC + offset ⇒ UTC = local − offset
    }
    if (spec.date === 'iso') {
        const d = new Date(v)
        if (isNaN(d.getTime())) throw new Error(`invalid date: ${v}`)
        return d
    }
    // Explicit-UTC formats (with optional trailing timezone conversion to UTC).
    if (spec.date === 'ymdhms') {
        // "YYYY-MM-DD HH:MM:SS[ +03:00|CLST|GMT+0:00]" — UTC (shifts when TZ present).
        const m = v.match(/^([0-9]{4})-([0-9]{2})-([0-9]{2})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2})(.*)$/)
        if (!m) throw new Error(`invalid ymdhms date: ${v}`)
        const tzMin = trailingTzMinutes(m[7])
        return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) - tzMin * 60_000)
    }
    if (spec.date === 'ymd-compact') {
        // "YYYYMMDD" possibly with a trailing token (.br "20171114 #17711339") — UTC midnight.
        const m = v.match(/^([0-9]{4})([0-9]{2})([0-9]{2})/)
        if (!m) throw new Error(`invalid ymd-compact date: ${v}`)
        return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]))
    }
    if (spec.date === 'ymd-dot') {
        // "YYYY.MM.DD[ HH:MM:SS]" (.pl, .kr "YYYY. MM. DD.") — interpreted as UTC.
        const m = v.match(/^([0-9]{4})\.\s*([0-9]{2})\.\s*([0-9]{2})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?/)
        if (!m) throw new Error(`invalid ymd-dot date: ${v}`)
        return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] ?? 0), +(m[5] ?? 0), +(m[6] ?? 0)))
    }
    if (spec.date === 'dmy') {
        // "DD/MM/YYYY", "DD.MM.YYYY", "DD-MM-YYYY" (+ optional HH:MM:SS + optional TZ).
        const m = v.match(/^([0-9]{2})[./-]([0-9]{2})[./-]([0-9]{4})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?(.*)$/)
        if (!m) throw new Error(`invalid dmy date: ${v}`)
        const tzMin = m[4] ? trailingTzMinutes(m[7]) : 0
        return new Date(Date.UTC(+m[3], +m[2] - 1, +m[1], +(m[4] ?? 0), +(m[5] ?? 0), +(m[6] ?? 0)) - tzMin * 60_000)
    }
    if (spec.date === 'dmy-mon') {
        // "DD-Mon-YYYY[ HH:MM:SS]" (.qa "23-Jun-2026 07:02:45 UTC") — UTC.
        const m = v.match(/^([0-9]{1,2})[-\s]([A-Za-z]{3})[-\s]([0-9]{4})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?/)
        const mo = m ? MONTHS.indexOf(m[2].toLowerCase()) : -1
        if (!m || mo < 0) throw new Error(`invalid dmy-mon date: ${v}`)
        return new Date(Date.UTC(+m[3], mo, +m[1], +(m[4] ?? 0), +(m[5] ?? 0), +(m[6] ?? 0)))
    }
    if (spec.date === 'ymd-slash') {
        // "YYYY/MM/DD[ HH:MM:SS][ (JST)]" (.jp) — UTC (shifts when TZ present).
        const m = v.match(/^([0-9]{4})\/([0-9]{2})\/([0-9]{2})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?(.*)$/)
        if (!m) throw new Error(`invalid ymd-slash date: ${v}`)
        const tzMin = m[4] ? trailingTzMinutes(m[7]) : 0
        return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] ?? 0), +(m[5] ?? 0), +(m[6] ?? 0)) - tzMin * 60_000)
    }
    if (spec.date === 'en-date') {
        // "Tue Dec 12 2000" (.be), "Tue Jan 16 10:31:46 2001" (.kg), "30th April 2003 at 00:00:00.000" (.gg/.je).
        const m1 = v.match(/^(?:[A-Za-z]{3},?\s+)?([A-Za-z]{3,9})\s+([0-9]{1,2})(?:st|nd|rd|th)?,?\s+(?:([0-9]{2}):([0-9]{2}):([0-9]{2})\s+)?([0-9]{4})/)
        if (m1) {
            const mo = MONTH_MAP[m1[1].toLowerCase()]
            if (mo !== undefined) {
                return new Date(Date.UTC(+m1[6], mo, +m1[2], +(m1[3] ?? 0), +(m1[4] ?? 0), +(m1[5] ?? 0)))
            }
        }
        const m2 = v.match(/^(?:[A-Za-z]{3,9},?\s+)?([0-9]{1,2})(?:st|nd|rd|th)?\s+([A-Za-z]{3,9})\s+([0-9]{4})(?:\s+(?:at\s+)?([0-9]{2}):([0-9]{2}):([0-9]{2}))?/)
        if (m2) {
            const mo = MONTH_MAP[m2[2].toLowerCase()]
            if (mo !== undefined) {
                return new Date(Date.UTC(+m2[3], mo, +m2[1], +(m2[4] ?? 0), +(m2[5] ?? 0), +(m2[6] ?? 0)))
            }
        }
        throw new Error(`invalid en-date: ${v}`)
    }
    throw new Error(`unsupported date format: ${spec.date}`)
}
function orNull<T>(arr: T[]): T[] | null {
    return arr.length ? arr : null
}
