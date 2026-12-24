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
import { rdapBaseOfTld, rdapDomain } from '../rdap/RdapClient'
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
        // Supported when the TLD has an RDAP server OR a declarative WHOIS rule.
        if (rdapBaseOfTld(parsedHostname.tld) || hasWhoisRule(parsedHostname.tld))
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
            let overrideRateLimitedBase: string | null = null
            if (override.rdapServer) {
                try {
                    return await rdapDomain(domain, tld, time, {
                        baseUrl: override.rdapServer,
                        proxy: this.proxy,
                        timeout: this.timeout,
                    })
                } catch (err) {
                    if (err instanceof RdapRateLimitError) {
                        overrideRateLimitedBase = override.rdapServer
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
                    if (overrideRateLimitedBase) {
                        const limited = new WhoisResultError(domain, time, JSON.stringify({ status: 429 }), tld, overrideRateLimitedBase, 'rate limited (HTTP 429)', undefined, 'caller')
                        limited.source = 'rdap'
                        return limited
                    }
                    throw err
                }
            }
            if (overrideRateLimitedBase) {
                const limited = new WhoisResultError(domain, time, JSON.stringify({ status: 429 }), tld, overrideRateLimitedBase, 'rate limited (HTTP 429)', undefined, 'caller')
                limited.source = 'rdap'
                return limited
            }
        }

        // 1) RDAP first — unless an explicit whoisServer forces WHOIS, or the TLD has no RDAP.
        let rdapRateLimitedBase: string | null = null
        const rdapBase = rdapBaseOfTld(tld)
        if (!whoisServer && rdapBase) {
            try {
                dbg(`Whois.perform ${domain} via RDAP`)
                return await this.performRdap(domain, tld, time)
            } catch (err) {
                if (err instanceof RdapRateLimitError) {
                    rdapRateLimitedBase = rdapBase
                } else if (!(err instanceof RdapNoServerError || err instanceof RdapTransientError)) {
                    throw err
                }
                dbg(`RDAP failed for ${domain} (${(err as Error).message}); falling back to WHOIS`)
            }
        }

        // 2) Classic WHOIS fallback — interpreted by the declarative engine.
        if (!hasWhoisRule(tld)) {
            if (rdapRateLimitedBase) {
                const limited = new WhoisResultError(domain, time, JSON.stringify({ status: 429 }), tld, rdapRateLimitedBase, 'rate limited (HTTP 429)', undefined, 'caller')
                limited.source = 'rdap'
                return limited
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
            if (rdapRateLimitedBase) {
                const limited = new WhoisResultError(domain, time, JSON.stringify({ status: 429 }), tld, rdapRateLimitedBase, 'rate limited (HTTP 429)', undefined, 'caller')
                limited.source = 'rdap'
                return limited
            }
            throw err
        }
    }

    /** RDAP-only lookup for a parsed domain. Throws RdapNoServer/Transient on failure. */
    private async performRdap(domain: string, tld: string, time: Date): Promise<WhoisResult> {
        return rdapDomain(domain, tld, time, { proxy: this.proxy, timeout: this.timeout })
    }
}