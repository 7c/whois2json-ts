import { verdictDns } from './verify'

describe('verdictDns — DNS-NS cross-check matrix (must match go/lookup/verify.go)', () => {
    test('free + NS = conflict', () => {
        const v = verdictDns('free', ['a.ns', 'b.ns'])
        expect(v).toEqual({ method: 'dns-ns', nsFound: true, conflict: true, note: 'free but NS-delegated — likely registered', ns: ['a.ns', 'b.ns'] })
    })
    test('free + no NS = consistent (no conflict)', () => {
        const v = verdictDns('free', [])
        expect(v).toEqual({ method: 'dns-ns', nsFound: false, conflict: false, note: 'consistent — no NS delegation' })
        expect(v).not.toHaveProperty('ns')
    })
    test('registered + NS = confirmed', () => {
        const v = verdictDns('registered', ['NS1.X.', 'ns0.x'])
        expect(v.conflict).toBe(false)
        expect(v.nsFound).toBe(true)
        expect(v.note).toBe('confirmed — NS-delegated')
        expect(v.ns).toEqual(['ns0.x', 'ns1.x']) // lowercased, trailing dot stripped, sorted
    })
    test('registered + no NS = DNS cannot confirm', () => {
        expect(verdictDns('registered', null)).toEqual({ method: 'dns-ns', nsFound: false, conflict: false, note: 'no NS delegation (parked/hold/new — DNS cannot confirm)' })
    })
    test('reserved + NS = no conflict (only free conflicts)', () => {
        expect(verdictDns('reserved', ['a.ns']).conflict).toBe(false)
    })
    test('resolver error = inconclusive, never conflict', () => {
        const v = verdictDns('free', null, 'ESERVFAIL')
        expect(v.conflict).toBe(false)
        expect(v.nsFound).toBe(false)
        expect(v.note).toMatch(/^dns lookup inconclusive:/)
    })
    test('ENOTFOUND/ENODATA are treated as absent, not inconclusive', () => {
        expect(verdictDns('free', null, 'ENOTFOUND').note).toBe('consistent — no NS delegation')
    })
})
