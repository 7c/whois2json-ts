/**
 * Generic RDAP domain → WhoisResult mapper.
 *
 * RDAP responses are standardized (RFC 7483), so this one mapper covers every
 * registry. Registry-specific quirks are handled by optional per-TLD overrides
 * (see overrides.ts), not by forking this logic. "Free" (404) is decided by the
 * caller via RdapNotFoundError — a present domain object means registered (or
 * reserved when the registry says so in status).
 */
import type { RdapDomain } from 'rdap'
import {
    DomainRegistrant,
    DomainRegistrar,
    WhoisResult,
    WhoisResultRegistered,
    WhoisResultReserved,
} from '../parsers/root'
import { cleanNonRedacted } from '../engine/whoisEngine'
import { mapRdapStatuses } from './status'
import { findEntityByRole, vcardField, stripScheme, entityName } from './vcard'

/** Pull the date for a given RDAP event action (registration / expiration / last changed). */
function eventDate(rdap: RdapDomain, action: string): Date | null {
    const ev = rdap.events?.find((e) => e.eventAction === action)
    if (!ev?.eventDate) return null
    const d = new Date(ev.eventDate)
    return isNaN(d.getTime()) ? null : d
}

/** Build a DomainRegistrar from the registrar entity and its nested abuse contact. */
function toRegistrar(rdap: RdapDomain): DomainRegistrar | null {
    const reg = findEntityByRole(rdap.entities, 'registrar')
    if (!reg) return null
    const ianaId =
        reg.publicIds?.find((p) => /iana/i.test(p.type))?.identifier ?? reg.handle ?? null
    const url =
        vcardField(reg, 'url') ??
        reg.links?.find((l) => l.rel === 'about' || l.rel === 'self')?.href ??
        null
    const abuse = findEntityByRole([reg], 'abuse')
    const rawPort43 = (rdap as unknown as { port43?: unknown }).port43 ?? (reg as unknown as { port43?: unknown }).port43
    const whoisServer = typeof rawPort43 === 'string' && rawPort43.trim() ? rawPort43.trim() : null
    return new DomainRegistrar(
        entityName(reg),
        url,
        ianaId,
        stripScheme(vcardField(abuse ?? reg, 'email')),
        stripScheme(vcardField(abuse ?? reg, 'tel')),
        whoisServer,
    )
}

/** Pull non-PII registrant org/country/state from the registrant jCard, stripping redacted placeholders. */
function toRegistrant(rdap: RdapDomain): DomainRegistrant | null {
    const ent = findEntityByRole(rdap.entities, 'registrant')
    if (!ent) return null
    const org = cleanNonRedacted(vcardField(ent, 'org'))
    let country: string | null = null
    let state: string | null = null
    const props = ent.vcardArray?.[1]
    if (Array.isArray(props)) {
        const adr = props.find((p) => Array.isArray(p) && p[0] === 'adr')
        if (adr) {
            const params = adr[1] as Record<string, unknown> | undefined
            const val = adr[3] as unknown
            if (params && typeof params.cc === 'string') country = cleanNonRedacted(params.cc)
            if (Array.isArray(val)) {
                if (!country && typeof val[6] === 'string') country = cleanNonRedacted(val[6])
                if (typeof val[4] === 'string') state = cleanNonRedacted(val[4])
            }
        }
    }
    if (org || country || state) return { org, country, state }
    return null
}

/**
 * Map a parsed RDAP domain object to a WhoisResult.
 * @param domain      the queried domain (e.g. "example.com")
 * @param tld         its tld (e.g. "com")
 * @param rdapServer  the RDAP base URL used (recorded as whoisServer in output)
 * @param rdap        the RDAP domain response
 * @param time        query timestamp
 */
export function mapRdapDomain(
    domain: string,
    tld: string,
    rdapServer: string,
    rdap: RdapDomain,
    time: Date,
): WhoisResult {
    const rawStatuses = (rdap.status ?? []).map((s) => s.toLowerCase())

    // Some registries signal a registry-reserved name directly in status,
    // or (e.g. Registro.br) via remarks on a stub 200 response with no events/nameservers.
    if (rawStatuses.some((s) => s === 'reserved') || remarksIndicateReserved(rdap)) {
        return new WhoisResultReserved(domain, time, JSON.stringify(rdap), tld, rdapServer)
    }

    const { status } = mapRdapStatuses(rdap.status)
    const nameservers = (rdap.nameservers ?? [])
        .map((ns) => ns.ldhName)
        .filter((n): n is string => !!n)

    const result = new WhoisResultRegistered(
        domain,
        time,
        JSON.stringify(rdap),
        tld,
        rdapServer,
        status.length > 0 ? status : null,
        nameservers.length > 0 ? nameservers : null,
        eventDate(rdap, 'registration'),
        eventDate(rdap, 'last changed'),
        eventDate(rdap, 'expiration'),
        toRegistrar(rdap),
    )
    result.source = 'rdap'
    result.handle = rdap.handle ?? null
    result.dnssec = rdap.secureDNS ? !!rdap.secureDNS.delegationSigned : null
    result.transferred = eventDate(rdap, 'transfer')
    const rawRedacted = (rdap as unknown as { redacted?: unknown }).redacted
    result.redacted = Array.isArray(rawRedacted) ? rawRedacted.length > 0 : null
    result.registrant = toRegistrant(rdap)
    return result
}

const RESERVED_REMARK_MARKERS = [
    'domain reserved by',
    'reserved by the registry',
    'reserved name',
    'domain is reserved',
]

function remarksIndicateReserved(rdap: RdapDomain): boolean {
    if ((rdap.events?.length ?? 0) > 0 || (rdap.nameservers?.length ?? 0) > 0) return false
    const remarks = (rdap as unknown as { remarks?: unknown }).remarks
    if (!Array.isArray(remarks)) return false
    const texts: string[] = []
    for (const r of remarks) {
        if (!r || typeof r !== 'object') continue
        const rm = r as Record<string, unknown>
        if (typeof rm.title === 'string') texts.push(rm.title)
        if (Array.isArray(rm.description)) {
            for (const d of rm.description) if (typeof d === 'string') texts.push(d)
        }
    }
    const joined = texts.join('\n').toLowerCase()
    return RESERVED_REMARK_MARKERS.some((m) => joined.includes(m))
}

const BLOCKED_404_MARKERS = [
    'blocked domain',
    'globalblock',
    'blocked by',
    'reserved domain',
    'domain is reserved',
    'prohibited string',
]

/** Inspect an RDAP HTTP 404 JSON body for registry-blocked / reserved notices (e.g. GlobalBlock). */
export function isBlockedRdap404(body: unknown): boolean {
    if (!body || typeof body !== 'object') return false
    const doc = body as Record<string, unknown>
    const texts: string[] = []
    if (typeof doc.title === 'string') texts.push(doc.title)
    if (Array.isArray(doc.description)) {
        for (const d of doc.description) if (typeof d === 'string') texts.push(d)
    }
    if (Array.isArray(doc.notices)) {
        for (const n of doc.notices) {
            if (!n || typeof n !== 'object') continue
            const nm = n as Record<string, unknown>
            if (typeof nm.title === 'string') texts.push(nm.title)
            if (Array.isArray(nm.description)) {
                for (const d of nm.description) if (typeof d === 'string') texts.push(d)
            }
        }
    }
    const joined = texts.join('\n').toLowerCase()
    return BLOCKED_404_MARKERS.some((m) => joined.includes(m))
}

const CALLER_429_MARKERS = [
    'your ip', 'rate limit', 'quota', 'too many requests from', 'client limit', 'per-ip', 'single ip',
]
const REGISTRY_429_MARKERS = [
    'high volume of requests', 'server is busy', 'temporarily unavailable', 'service unavailable', 'overloaded', 'try again later',
]

/** Parse a numeric HTTP Retry-After header (seconds) or return undefined. */
export function parseRetryAfterHeader(hdr: string | null | undefined): number | undefined {
    if (!hdr) return undefined
    const s = hdr.trim()
    return /^[0-9]+$/.test(s) ? Number(s) : undefined
}

/** Extract a concise human-readable message from an RDAP HTTP 429 response body. */
export function extract429Detail(rawBody: string): string {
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

/**
 * Offline HTTP 429 attribution: returns `"registry"` when the response body
 * describes server-wide overload/busyness without mentioning client/IP limits,
 * and `"caller"` otherwise (safe default).
 */
export function errorKind429(rawBody: string): 'caller' | 'registry' {
    const detail = extract429Detail(rawBody)
    const low = (detail || rawBody).toLowerCase()
    if (CALLER_429_MARKERS.some((m) => low.includes(m))) return 'caller'
    if (REGISTRY_429_MARKERS.some((m) => low.includes(m))) return 'registry'
    return 'caller'
}
