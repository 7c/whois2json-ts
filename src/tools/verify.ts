/*
 * DNS-NS verification — an independent cross-check of a domain outcome.
 *
 * Catches the dangerous false-positive: outcome "free" for a domain that is in
 * fact NS-delegated (hence registered). Annotate-only — it never changes the
 * outcome, just reports a `verify` block. NS delegation can only DISPROVE
 * "free"; its absence proves nothing (registered domains may be undelegated).
 *
 * Kept identical to go/lookup/verify.go (note text + verdict matrix).
 */
import { promises as dns } from 'dns'

export interface VerifyResult {
    method: 'dns-ns'
    nsFound: boolean
    conflict: boolean
    note: string
    ns?: string[]
}

// Identical to the Go-side constants.
const NOTE_FREE_CONFLICT = 'free but NS-delegated — likely registered'
const NOTE_FREE_OK = 'consistent — no NS delegation'
const NOTE_CONFIRMED = 'confirmed — NS-delegated'
const NOTE_NO_NS = 'no NS delegation (parked/hold/new — DNS cannot confirm)'

function noteFor(outcome: string, nsFound: boolean): string {
    if (outcome === 'free' && nsFound) return NOTE_FREE_CONFLICT
    if (outcome === 'free') return NOTE_FREE_OK
    if (nsFound) return NOTE_CONFIRMED
    return NOTE_NO_NS
}

/** Pure verdict (no DNS). `errCode` set ⇒ a resolver error; ENOTFOUND/ENODATA mean "absent", others "inconclusive". */
export function verdictDns(outcome: string, ns: string[] | null, errCode?: string): VerifyResult {
    if (errCode && errCode !== 'ENOTFOUND' && errCode !== 'ENODATA') {
        return { method: 'dns-ns', nsFound: false, conflict: false, note: `dns lookup inconclusive: ${errCode}` }
    }
    const list = (ns ?? []).map((h) => h.toLowerCase().replace(/\.$/, '')).sort()
    const nsFound = list.length > 0
    const v: VerifyResult = { method: 'dns-ns', nsFound, conflict: outcome === 'free' && nsFound, note: noteFor(outcome, nsFound) }
    if (nsFound) v.ns = list
    return v
}

/** Resolve NS for `domain` and return the verdict. Never throws. */
export async function dnsVerify(domain: string, outcome: string): Promise<VerifyResult> {
    try {
        const ns = await dns.resolveNs(domain)
        return verdictDns(outcome, ns)
    } catch (e) {
        return verdictDns(outcome, null, (e as NodeJS.ErrnoException)?.code ?? 'EUNKNOWN')
    }
}
