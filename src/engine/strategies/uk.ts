/**
 * Named strategies for .uk (Nominet) — the controlled escape hatch for a TLD
 * too irregular for pure declarative rules (section blocks, semantic status,
 * DD-Mon-YYYY dates, [Tag=ID] registrar). Each strategy is a fixed, spec'd
 * function referenced by name from rules/whois/uk.yaml; the Go engine implements
 * the same named strategies, verified by the shared conformance suite.
 *
 * Ported from src/parsers/uk/gemini.ts.
 */
import { DomainStatus, DomainStatusItem, DomainRegistrar } from '../../parsers/root'

function ukLines(raw: string): string[] {
    return raw.split('\n').map((l) => l.trim()).filter((l) => l.length > 0 && !l.startsWith('--'))
}

const MONTHS: Record<string, number> = {
    Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11,
}
function parseUKDate(s: string): Date {
    const [d, mon, y] = s.split('-')
    const day = parseInt(d, 10), year = parseInt(y, 10), month = MONTHS[mon]
    if (month === undefined) throw new Error(`uk: unknown month "${mon}" in "${s}"`)
    const date = new Date(Date.UTC(year, month, day))
    if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month || date.getUTCDate() !== day)
        throw new Error(`uk: invalid date "${s}"`)
    return date
}

/** uk-dates: pull one of registered/expiry/lastUpdated from the "Relevant dates:" block. */
export function ukDate(raw: string, spec: any): Date | null {
    const field: 'registered' | 'expiry' | 'lastUpdated' = spec.field
    const want = field === 'registered' ? 'Registered on' : field === 'expiry' ? 'Expiry date' : 'Last updated'
    const lines = ukLines(raw)
    const start = lines.findIndex((l) => l.startsWith('Relevant dates:'))
    if (start === -1) return null
    const re = /^(Registered on|Expiry date|Last updated):(.*)$/
    for (const line of lines.slice(start + 1)) {
        if (line.startsWith('Registration status:') || line.startsWith('Name servers:')) break
        const m = line.match(re)
        if (!m || m[1].trim() !== want) continue
        const dateStr = m[2].trim()
        if (dateStr.toLowerCase() === 'before aug-1996') {
            if (field === 'registered') return null
            throw new Error(`uk: unexpected "${dateStr}" for ${want}`)
        }
        return parseUKDate(dateStr)
    }
    return null
}

/** uk-status: map Nominet's semantic "Registration status:" text to canonical codes. */
export function ukStatus(raw: string): DomainStatus | null {
    const lines = ukLines(raw)
    const start = lines.findIndex((l) => l.startsWith('Registration status:'))
    if (start === -1) return null
    const items: DomainStatusItem[] = []
    for (const line of lines.slice(start + 1)) {
        if (line.startsWith('Name servers:') || line.startsWith('Registrar:')) break
        if (line.includes('*** This registration has been SUSPENDED. ***')) { items.push(DomainStatusItem.ServerHold); continue }
        const m = line.match(/^Registration status:\s*(.*)$/)
        if (!m) continue
        const text = m[1].trim()
        if (text === 'Registered until expiry date.') items.push(DomainStatusItem.Ok)
        else if (text === 'No longer required') items.push(DomainStatusItem.PendingDelete)
        else if (text === 'Renewal required.' || text === 'No registration status listed.') continue
        else if (DomainStatusItem.ALL.some((s) => s.code === text)) items.push(DomainStatusItem.from(text))
        else throw new Error(`uk: unrecognized registration status "${text}"`)
    }
    // The header line itself is the first "Registration status:" — include its text too.
    const headerText = lines[start].replace(/^Registration status:\s*/, '').trim()
    if (headerText === 'Registered until expiry date.') items.unshift(DomainStatusItem.Ok)
    else if (headerText === 'No longer required') items.unshift(DomainStatusItem.PendingDelete)
    else if (headerText.includes('SUSPENDED')) items.unshift(DomainStatusItem.ServerHold)
    const codes = Array.from(new Set(items.map((s) => s.code)))
    return codes.length ? new DomainStatus(...codes.map((c) => DomainStatusItem.from(c))) : null
}

/** uk-nameservers: the "Name servers:" block, first token per line, until the footer. */
export function ukNameservers(raw: string): string[] | null {
    const lines = ukLines(raw)
    const start = lines.findIndex((l) => l.startsWith('Name servers:'))
    if (start === -1) return null
    const out: string[] = []
    for (const line of lines.slice(start + 1)) {
        if (line.startsWith('WHOIS lookup made at')) break
        const m = line.match(/^([\w.-]+)\s*(.*)?$/)
        if (m && m[1]) out.push(m[1].trim())
    }
    return out.length ? out : null
}

/** uk-registrar: the "Registrar:" line with optional [Tag=ID] and following URL: line. */
export function ukRegistrar(raw: string): DomainRegistrar | null {
    const lines = ukLines(raw)
    const i = lines.findIndex((l) => l.startsWith('Registrar:'))
    if (i === -1) return null
    const m = lines[i].match(/^Registrar:\s*(.*)$/)
    if (!m || !m[1] || lines[i].includes('No registrar listed')) return null
    let name = m[1].trim()
    let id: string | null = null
    const tag = name.match(/\[Tag\s*=\s*([\w-]+)\]$/)
    if (tag) { id = tag[1]; name = name.replace(tag[0], '').trim() }
    let url: string | null = null
    const next = lines[i + 1]
    const um = next && next.match(/^URL:\s*(.*)$/)
    if (um && um[1]) url = um[1].trim()
    return new DomainRegistrar(name, url, id, null, null)
}
