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
    WhoisResultFree,
    WhoisResultIpNetwork,
    WhoisResultAutnum,
} from '../parsers/root'
import { mapRdapDomain } from './mapDomain'
import { mapRdapIp } from './mapIp'
import { mapRdapAsn } from './mapAsn'
import { getRdapOverride } from './overrides'
import { classifyRdapError, RdapNotFoundError } from './errors'

export type Scheduler = <T>(host: string, fn: () => Promise<T>) => Promise<T>
const direct: Scheduler = (_host, fn) => fn()

export interface RdapRunOptions {
    schedule?: Scheduler
    /** Override the RDAP base URL (e.g. CLI --server), bypassing tld/IANA bootstrap. */
    baseUrl?: string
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
    const base = opts.baseUrl ?? rdapBaseOfTld(tld) ?? 'rdap'
    const run = opts.schedule ?? direct
    const queryOpts = opts.baseUrl ? { baseUrl: opts.baseUrl } : undefined
    try {
        const rdap = (await run(hostOf(base), () => queryDomain(domain, queryOpts))) as RdapDomain
        let result = mapRdapDomain(domain, tld, base, rdap, time)
        const override = getRdapOverride(tld)
        if (override) result = override(rdap, result, { domain, tld, rdapServer: base, time })
        result.source = 'rdap' // tag all RDAP outcomes (registered, reserved, ...) uniformly
        return result
    } catch (err) {
        const e = classifyRdapError(domain, err)
        if (e instanceof RdapNotFoundError) {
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
    const rdap = (await run(host, () => queryIP(query, queryOpts))) as RdapIpNetwork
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
    const rdap = (await run(host, () => queryASN(num, queryOpts))) as RdapAutnum
    return mapRdapAsn(query, rdap, time)
}
