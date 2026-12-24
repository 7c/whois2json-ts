/**
 * Map RDAP status strings to our DomainStatusItem codes.
 *
 * RDAP (RFC 8056) reports statuses as space-separated lowercase words, e.g.
 * "client transfer prohibited", which is the camelCase EPP code
 * "clientTransferProhibited" that DomainStatusItem already knows. A few RDAP
 * values have no 1:1 EPP code (notably "active" → ok); those are special-cased.
 * Anything still unrecognised is collected (not thrown) so the baseline/validate
 * pass can surface registries that need a per-TLD override.
 */
import { DomainStatus, DomainStatusItem } from '../parsers/root'

/** RDAP values that don't camelCase straight onto an EPP code. */
const SPECIAL: Record<string, string> = {
    active: 'ok',
}

/**
 * RDAP-only statuses that intentionally have no EPP DomainStatusItem. They are
 * recognised (so they aren't reported as "unknown") but carry no status code:
 * "reserved"/"associated" are handled at the outcome level, not as a status.
 */
const IGNORED = new Set([
    'reserved', 'associated', 'obscured', 'private', 'removed',
    // CoCCA RDAP (.cm, .cx, …) operational DNS automation flags (not EPP statuses).
    'ds automation disabled', 'ns automation disabled',
])

// Case-insensitive lookup for registries that omit spaces in RDAP statuses
// (e.g. TWNIC .tw emitting "pendingdelete" instead of "pending delete").
const CANONICAL_BY_LOWER = new Map<string, string>(
    DomainStatusItem.ALL.map((s) => [s.code.toLowerCase(), s.code]),
)

/** "client transfer prohibited" → "clientTransferProhibited" */
function toCamel(rdapStatus: string): string {
    const words = rdapStatus.trim().toLowerCase().split(/\s+/).filter(Boolean)
    if (words.length === 0) return ''
    return words
        .map((w, i) => (i === 0 ? w : w.charAt(0).toUpperCase() + w.slice(1)))
        .join('')
}

export interface MappedStatus {
    status: DomainStatus
    unknown: string[]
}

export function mapRdapStatuses(rdapStatus: string[] | undefined): MappedStatus {
    const items: DomainStatusItem[] = []
    const unknown: string[] = []
    const seen = new Set<string>()

    for (const raw of rdapStatus ?? []) {
        const norm = raw.trim().toLowerCase()
        if (IGNORED.has(norm)) continue
        const camel = SPECIAL[norm] ?? toCamel(raw)
        const code = CANONICAL_BY_LOWER.get(camel.toLowerCase()) ?? camel
        if (!code || seen.has(code)) continue
        try {
            items.push(DomainStatusItem.from(code))
            seen.add(code)
        } catch {
            unknown.push(raw)
        }
    }
    return { status: new DomainStatus(...items), unknown }
}
