/**
 * Optional per-TLD RDAP overrides.
 *
 * RDAP is standardized, so the generic mapper handles almost everything. Where a
 * registry deviates (e.g. signals reserved/premium in a non-standard way), drop a
 * `rdap.ts` into that TLD's parser folder exporting:
 *
 *     export const override: RdapOverride = (rdap, generic, ctx) => { ... }
 *
 * It receives the raw RDAP object and the generic mapping, and returns a possibly
 * adjusted WhoisResult. Loaded lazily from the compiled dist/ (same convention as
 * ParserRegistry). Absent file → no override.
 */
import fs from 'fs'
import path from 'path'
import { rootDir } from '../inc/rootDir'
import type { RdapDomain } from 'rdap'
import type { WhoisResult } from '../parsers/root'

export interface RdapOverrideContext {
    domain: string
    tld: string
    rdapServer: string
    time: Date
}

export type RdapOverride = (
    rdap: RdapDomain,
    generic: WhoisResult,
    ctx: RdapOverrideContext,
) => WhoisResult

const cache = new Map<string, RdapOverride | null>()

/** Return the override fn for a tld, or null if none is deployed. */
export function getRdapOverride(tld: string): RdapOverride | null {
    if (cache.has(tld)) return cache.get(tld)!
    const file = rootDir(['dist', 'parsers', tld, 'rdap.js'])
    let override: RdapOverride | null = null
    if (fs.existsSync(file)) {
        try {
            const mod = require(path.join(rootDir(['dist', 'parsers', tld]), 'rdap'))
            if (typeof mod.override === 'function') override = mod.override as RdapOverride
        } catch {
            override = null
        }
    }
    cache.set(tld, override)
    return override
}
