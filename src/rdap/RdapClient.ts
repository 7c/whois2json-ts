/**
 * RDAP client: query → map → typed WhoisResult, with normalized errors.
 *
 * Thin wrapper over the `rdap` library. Domain queries return a domain
 * WhoisResult (NotFound → Free, which is authoritative — no WHOIS fallback);
 * NoServer/Transient errors are thrown so the dispatcher can fall back to classic
 * WHOIS. IP/ASN queries return the new result types. An optional `schedule` hook
 * (see HostRateLimiter) lets the baseline tool rate-limit per registry host.
 */
import {
    queryDomain,
    queryIP,
    queryASN,
    formatAsn,
    type RdapDomain,
    type RdapIpNetwork,
    type RdapAutnum,
} from 'rdap'
import { tldDetails } from 'whoisserver-world'
import {
    WhoisResult,
    WhoisResultError,
    WhoisResultFree,
    WhoisResultReserved,
    WhoisResultIpNetwork,
    WhoisResultAutnum,
} from '../parsers/root'
import { isBlockedRdap404, mapRdapDomain } from './mapDomain'
import { mapRdapIp } from './mapIp'
import { mapRdapAsn } from './mapAsn'
import { getRdapOverride } from './overrides'
import { classifyRdapError, RdapNotFoundError, RdapRateLimitError, RdapTransientError } from './errors'
import { proxiedHttpGet, resolveProxy, type ParsedProxy } from '../inc/proxy'

export type Scheduler = <T>(host: string, fn: () => Promise<T>) => Promise<T>
const direct: Scheduler = (_host, fn) => fn()

export interface RdapRunOptions {
    schedule?: Scheduler
    /** Override the RDAP base URL (e.g. CLI --server), bypassing tld/IANA bootstrap. */
    baseUrl?: string
    /** Proxy URL or parsed proxy config (socks4, socks4a, socks5, socks5h, http, https). */
    proxy?: string | ParsedProxy | null
    /** Network timeout in ms (used when routing via proxy; default 15000). */
    timeout?: number
    /** When true, rethrow RdapRateLimitError so caller (Whois.perform) can fall back to WHOIS. */
    allowFallback?: boolean
}

const CALLER_429_MARKERS = [
    'your ip', 'rate limit', 'quota', 'too many requests from', 'client limit', 'per-ip', 'single ip',
]
const REGISTRY_429_MARKERS = [
    'high volume of requests', 'server is busy', 'temporarily unavailable', 'service unavailable', 'overloaded', 'try again later',
]

function parseRetryAfterHeader(hdr: string | null | undefined): number | undefined {
    if (!hdr) return undefined
    const s = hdr.trim()
    return /^[0-9]+$/.test(s) ? Number(s) : undefined
}

function extract429Detail(rawBody: string): string {
    const trimmed = rawBody.trim()
    if (!trimmed) return ''
    try {
        const doc = JSON.parse(trimmed)
        if (doc && typeof doc === 'object' && !Array.isArray(doc)) {
            const parts: string[] = []
            if (typeof doc.title === 'string' && doc.title.trim()) parts.push(doc.title.trim())
            if (Array.isArray(doc.description)) {
                for (const d of doc.description) {
                    if (typeof d === 'string' && d.trim()) parts.push(d.trim())
                }
            }
            if (parts.length === 0 && Array.isArray(doc.notices)) {
                for (const n of doc.notices) {
                    if (!n || typeof n !== 'object') continue
                    if (typeof n.title === 'string' && n.title.trim()) parts.push(n.title.trim())
                    if (Array.isArray(n.description)) {
                        for (const d of n.description) {
                            if (typeof d === 'string' && d.trim()) parts.push(d.trim())
                        }
                    }
                }
            }
            if (parts.length > 0) return parts.join(' — ').replace(/\s+/g, ' ').slice(0, 200)
        }
    } catch { /* plain text */ }
    const low = trimmed.toLowerCase()
    if (low.startsWith('<!doctype') || low.startsWith('<html') || low.startsWith('<head')) return ''
    return trimmed.split(/\r?\n/)[0].trim().replace(/\s+/g, ' ').slice(0, 200)
}

/** Build a structured HTTP 429 error result preserving body, Retry-After, and caller vs registry attribution. */
export function buildRdap429Result(
    domain: string,
    tld: string,
    base: string,
    time: Date,
    rawBody: string,
    retryAfter?: number,
): WhoisResultError {
    const detail = extract429Detail(rawBody)
    const low = (detail || rawBody).toLowerCase()
    const errorKind: 'caller' | 'registry' =
        CALLER_429_MARKERS.some((m) => low.includes(m))
            ? 'caller'
            : REGISTRY_429_MARKERS.some((m) => low.includes(m))
                ? 'registry'
                : 'caller'
    const prefix = errorKind === 'registry' ? 'registry busy (HTTP 429)' : 'rate limited (HTTP 429)'
    const msg = detail ? `${prefix}: ${detail}` : 'rate limited (HTTP 429)'
    const raw = rawBody.trim() ? rawBody : JSON.stringify({ status: 429 })
    const res = new WhoisResultError(domain, time, raw, tld, base, msg, undefined, errorKind, retryAfter)
    res.source = 'rdap'
    return res
}

async function fetchRdapJson<T>(url: string, proxy: ParsedProxy | null, timeoutMs = 15000): Promise<T> {
    let lastErr: Error | null = null
    for (let attempt = 0; attempt < 2; attempt++) {
        try {
            let status: number
            let body: string
            let retryAfterHeader: string | null | undefined
            if (proxy) {
                const res = await proxiedHttpGet(url, proxy, timeoutMs)
                status = res.status
                body = res.body
                retryAfterHeader = res.retryAfter
            } else {
                const resp = await fetch(url, {
                    headers: { Accept: 'application/rdap+json', 'User-Agent': 'whois2json/3' },
                    signal: AbortSignal.timeout(timeoutMs),
                })
                status = resp.status
                body = await resp.text()
                retryAfterHeader = resp.headers.get('retry-after')
            }
            if (status === 404) {
                // Guard against broken web servers (e.g. Tomcat/nginx HTML 404 pages on rdap.nic.net.ng):
                // an HTML 404 is NEVER an authoritative "domain is free" RDAP response.
                const trimmed = body.trimStart().toLowerCase()
                if (trimmed.startsWith('<!doctype') || trimmed.startsWith('<html') || trimmed.startsWith('<head')) {
                    throw new RdapTransientError(url, 'RDAP endpoint returned HTML 404 (server misconfigured)')
                }
                const err: any = new Error(`RDAP resource not found: ${url}`)
                err.status = 404
                try { err.data = JSON.parse(body) } catch { /* ignore non-JSON 404 */ }
                throw err
            }
            if (status === 429) {
                lastErr = new RdapRateLimitError(url, 'HTTP 429', body, parseRetryAfterHeader(retryAfterHeader))
                if (attempt === 0) await new Promise((r) => setTimeout(r, 1000))
                continue
            }
            if (status >= 500) {
                lastErr = new RdapTransientError(url, `HTTP ${status}`)
                if (attempt === 0) await new Promise((r) => setTimeout(r, 1000))
                continue
            }
            if (status !== 200) {
                throw new RdapTransientError(url, `HTTP ${status}`)
            }
            return JSON.parse(body) as T
        } catch (err: any) {
            if (err?.status === 404) throw err
            lastErr = err instanceof Error ? err : new Error(String(err))
            if (attempt === 1) throw lastErr
        }
    }
    throw lastErr ?? new Error(`RDAP request failed for ${url}`)
}

/** The configured RDAP base URL for a TLD, or null when the registry has no RDAP. */
export function rdapBaseOfTld(tld: string): string | null {
    const d = tldDetails(tld)
    return d && d.rdapServers && d.rdapServers.length > 0 ? d.rdapServers[0] : null
}

function hostOf(url: string): string {
    try {
        return new URL(url).host
    } catch {
        return url
    }
}

/**
 * RDAP-query a domain. Returns a domain WhoisResult.
 * @throws RdapNoServerError | RdapTransientError — caller should fall back to WHOIS.
 */
export async function rdapDomain(
    domain: string,
    tld: string,
    time: Date,
    opts: RdapRunOptions = {},
): Promise<WhoisResult> {
    const base = opts.baseUrl ?? rdapBaseOfTld(tld)
    if (!base) throw classifyRdapError(domain, new Error(`No RDAP server found for TLD: ${tld}`))
    const run = opts.schedule ?? direct
    const proxy = resolveProxy(opts.proxy)
    const url = `${base.replace(/\/+$/, '')}/domain/${domain}`
    try {
        const rdap = (await run(hostOf(base), () =>
            fetchRdapJson<RdapDomain>(url, proxy, opts.timeout ?? 15000),
        )) as RdapDomain
        let result = mapRdapDomain(domain, tld, base, rdap, time)
        const override = getRdapOverride(tld)
        if (override) result = override(rdap, result, { domain, tld, rdapServer: base, time })
        result.source = 'rdap' // tag all RDAP outcomes (registered, reserved, ...) uniformly
        return result
    } catch (err) {
        if (err instanceof RdapRateLimitError) {
            if (opts.baseUrl && !opts.allowFallback) {
                return buildRdap429Result(domain, tld, base, time, err.rawBody, err.retryAfter)
            }
            throw err
        }
        const e = classifyRdapError(domain, err)
        if (e instanceof RdapNotFoundError) {
            const rawData = (err as any)?.data
            if (isBlockedRdap404(rawData)) {
                const reserved = new WhoisResultReserved(domain, time, JSON.stringify(rawData), tld, base)
                reserved.source = 'rdap'
                return reserved
            }
            const free = new WhoisResultFree(domain, time, JSON.stringify({ notFound: true }), tld, base)
            free.source = 'rdap'
            return free
        }
        throw e
    }
}

/** RDAP-query an IP address (v4/v6). */
export async function rdapIp(
    query: string,
    time: Date,
    opts: RdapRunOptions = {},
): Promise<WhoisResultIpNetwork> {
    const run = opts.schedule ?? direct
    const queryOpts = opts.baseUrl ? { baseUrl: opts.baseUrl } : undefined
    const host = opts.baseUrl ? hostOf(opts.baseUrl) : `ip:${query}`
    const proxy = resolveProxy(opts.proxy)
    const base = (opts.baseUrl ?? 'https://rdap.org').replace(/\/+$/, '')
    const rdap = (await run(host, () =>
        proxy
            ? fetchRdapJson<RdapIpNetwork>(`${base}/ip/${query}`, proxy, opts.timeout ?? 15000)
            : queryIP(query, queryOpts),
    )) as RdapIpNetwork
    return mapRdapIp(query, rdap, time)
}

/** RDAP-query an ASN (accepts "AS15169" or "15169"); registries expect the bare number. */
export async function rdapAsn(
    query: string,
    time: Date,
    opts: RdapRunOptions = {},
): Promise<WhoisResultAutnum> {
    const run = opts.schedule ?? direct
    const num = formatAsn(query)
    const queryOpts = opts.baseUrl ? { baseUrl: opts.baseUrl } : undefined
    const host = opts.baseUrl ? hostOf(opts.baseUrl) : `asn:${num}`
    const proxy = resolveProxy(opts.proxy)
    const base = (opts.baseUrl ?? 'https://rdap.org').replace(/\/+$/, '')
    const rdap = (await run(host, () =>
        proxy
            ? fetchRdapJson<RdapAutnum>(`${base}/autnum/${num}`, proxy, opts.timeout ?? 15000)
            : queryASN(num, queryOpts),
    )) as RdapAutnum
    return mapRdapAsn(query, rdap, time)
}
