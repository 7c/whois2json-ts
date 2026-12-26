//#region imports
import debug from 'debug'
import { parseDomain } from 'whoisserver-world'
// whoisserver-world >=1.1.x no longer re-exports the result type from the root;
// derive it from parseDomain's return so we don't depend on an internal subpath.
type DomainParseResult = NonNullable<ReturnType<typeof parseDomain>>
import { WhoisClient } from './WhoisClient'
import { whoisServerOfTld } from '../inc/whoisServerOfTld'
import { LookupOptions } from './WhoisClient'
import { WhoisResult, WhoisResultError } from '../parsers/root'
import { findServerOverride, hasWhoisRule, runWhoisRule } from '../engine/whoisEngine'
import { buildRdap429Result, rdapBaseOfTld, rdapDomain } from '../rdap/RdapClient'
import { RdapNoServerError, RdapRateLimitError, RdapTransientError } from '../rdap/errors'
import { parseProxy, splitHostPort, type ParsedProxy } from '../inc/proxy'
//#endregion
const dbg = debug('_Whois')
dbg.enabled = dbg.enabled || typeof jest !== 'undefined'

export class Whois {
    private whoisClient: WhoisClient
    private proxy?: ParsedProxy
    private timeout?: number
    constructor(clientOptions: Partial<LookupOptions> = {}) {
        dbg('constructor')
        this.whoisClient = new WhoisClient(clientOptions)
        this.timeout = clientOptions.timeout
        if (clientOptions.proxy) {
            if (typeof clientOptions.proxy === 'string') {
                if (clientOptions.proxy.includes('://')) this.proxy = parseProxy(clientOptions.proxy)
                else {
                    const { host, port } = splitHostPort(clientOptions.proxy, 1080)
                    this.proxy = { scheme: 'socks5', host, port, url: `socks5://${host}:${port}` }
                }
            } else if ('scheme' in clientOptions.proxy) {
                this.proxy = clientOptions.proxy
            } else {
                const scheme = clientOptions.proxy.type === 4 ? 'socks4' : 'socks5'
                this.proxy = {
                    scheme,
                    host: clientOptions.proxy.ipaddress,
                    port: clientOptions.proxy.port,
                    username: clientOptions.proxy.username,
                    password: clientOptions.proxy.password,
                    url: `${scheme}://${clientOptions.proxy.ipaddress}:${clientOptions.proxy.port}`,
                }
            }
        }
    }

    async supports(hostname: string) : Promise<DomainParseResult | false>{
        const parsedHostname = parseDomain(hostname) // get the domainpart
        if (!parsedHostname || !parsedHostname.domain || !parsedHostname.tld) {
            dbg(`invalid domain or hostname or tld : ${hostname}`)
            return false
        }
        // Supported when the TLD has an override, an RDAP server, OR a declarative WHOIS rule.
        if (findServerOverride(parsedHostname.domain) || rdapBaseOfTld(parsedHostname.tld) || hasWhoisRule(parsedHostname.tld))
            return parsedHostname
        return false
    }

    /**
     * Resolve a domain to a WhoisResult — RDAP first, classic WHOIS as fallback.
     * Passing an explicit `whoisServer` forces the classic WHOIS path (used by the
     * training/invalid-probe callers that target a specific server).
     */
    async perform(hostname: string, whoisServer?: string): Promise<WhoisResult> {
        const parsedHostname = await this.supports(hostname)
        if (!parsedHostname) throw new Error(`No RDAP/WHOIS support for: ${hostname}`)
        const domain = parsedHostname.domain
        const tld = parsedHostname.tld
        const time = new Date()
        dbg(`domain: ${domain}, tld: ${tld}`)

        // 0) Per-suffix / delegated sub-registry override (rules/overrides.yaml, e.g. .ac.uk → whois.ja.net).
        const override = !whoisServer ? findServerOverride(domain) : null
        if (override) {
            if (override.unsupported) {
                const res = new WhoisResultError(
                    domain,
                    time,
                    '',
                    tld,
                    '',
                    override.note || 'unsupported TLD or sub-registry',
                    undefined,
                    override.errorKind ?? 'domain',
                )
                res.source = 'none'
                return res
            }
            let overrideRateLimited: { base: string; err: RdapRateLimitError } | null = null
            if (override.rdapServer) {
                try {
                    return await rdapDomain(domain, tld, time, {
                        baseUrl: override.rdapServer,
                        proxy: this.proxy,
                        timeout: this.timeout,
                        allowFallback: true,
                    })
                } catch (err) {
                    if (err instanceof RdapRateLimitError) {
                        overrideRateLimited = { base: override.rdapServer, err }
                    } else if (!(err instanceof RdapNoServerError || err instanceof RdapTransientError)) {
                        throw err
                    }
                }
            }
            const ruleKey = override.rule ?? tld
            if (override.whoisServer && hasWhoisRule(ruleKey)) {
                try {
                    const raw = await this.whoisClient.lookup(domain, override.whoisServer, { follow: 0 })
                    const result = runWhoisRule(domain, tld, override.whoisServer, raw[0].data, time, ruleKey)
                    result.source = 'whois'
                    return result
                } catch (err) {
                    if (overrideRateLimited) {
                        return buildRdap429Result(domain, tld, overrideRateLimited.base, time, overrideRateLimited.err.rawBody, overrideRateLimited.err.retryAfter)
                    }
                    throw err
                }
            }
            if (overrideRateLimited) {
                return buildRdap429Result(domain, tld, overrideRateLimited.base, time, overrideRateLimited.err.rawBody, overrideRateLimited.err.retryAfter)
            }
        }

        // 1) RDAP first — unless an explicit whoisServer forces WHOIS, or the TLD has no RDAP.
        let rdapRateLimited: { base: string; err: RdapRateLimitError } | null = null
        let rdapStubResult: WhoisResult | null = null
        const rdapBase = rdapBaseOfTld(tld)
        if (!whoisServer && rdapBase) {
            try {
                dbg(`Whois.perform ${domain} via RDAP`)
                const res = await this.performRdap(domain, tld, time)
                if (isEmptyRdapStub(res) && hasWhoisRule(tld)) {
                    // Truncated RDAP stub (e.g. Registro.br reserved domains with 200 + no events/ns/status/registrar):
                    // consult WHOIS to distinguish reserved vs registered.
                    rdapStubResult = res
                } else {
                    return res
                }
            } catch (err) {
                if (err instanceof RdapRateLimitError) {
                    rdapRateLimited = { base: rdapBase, err }
                } else if (!(err instanceof RdapNoServerError || err instanceof RdapTransientError)) {
                    throw err
                }
                dbg(`RDAP failed for ${domain} (${(err as Error).message}); falling back to WHOIS`)
            }
        }

        // 2) Classic WHOIS fallback — interpreted by the declarative engine.
        if (!hasWhoisRule(tld)) {
            if (rdapStubResult) return rdapStubResult
            if (rdapRateLimited) {
                return buildRdap429Result(domain, tld, rdapRateLimited.base, time, rdapRateLimited.err.rawBody, rdapRateLimited.err.retryAfter)
            }
            throw new Error(`RDAP unavailable and no WHOIS rule for tld: ${tld}`)
        }
        const server = whoisServer ?? whoisServerOfTld(tld)
        dbg(`Whois.perform ${domain} at ${server} (whois)`)
        try {
            const raw = await this.whoisClient.lookup(domain, server, { follow: 0 })
            const result = runWhoisRule(domain, tld, server, raw[0].data, time)
            result.source = 'whois'
            return result
        } catch (err) {
            if (rdapStubResult) return rdapStubResult
            if (rdapRateLimited) {
                return buildRdap429Result(domain, tld, rdapRateLimited.base, time, rdapRateLimited.err.rawBody, rdapRateLimited.err.retryAfter)
            }
            throw err
        }
    }

    /** RDAP-only lookup for a parsed domain. Throws RdapNoServer/Transient on failure. */
    private async performRdap(domain: string, tld: string, time: Date): Promise<WhoisResult> {
        return rdapDomain(domain, tld, time, { proxy: this.proxy, timeout: this.timeout })
    }
}

function isEmptyRdapStub(r: WhoisResult): boolean {
    if (r.outcome !== 'registered') return false
    const reg = r as any
    return !reg.status && !reg.nameservers && !reg.created && !reg.updated && !reg.expiration && !reg.registrar
}