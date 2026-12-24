/**
 * Helpers for pulling human-readable fields out of RDAP entities.
 *
 * RDAP entities carry contact details in a jCard array (`vcardArray`), an
 * awkward `["vcard", [[name, params, type, value], ...]]` shape. These helpers
 * isolate that quirk so the mappers stay readable.
 */
import type { RdapEntity } from 'rdap'
import { RdapContact } from '../parsers/root'

/** Read a single jCard property value (e.g. 'fn', 'email', 'tel', 'url'). */
export function vcardField(entity: RdapEntity, field: string): string | null {
    const props = entity.vcardArray?.[1]
    if (!props) return null
    const prop = props.find((p) => p[0] === field)
    if (!prop) return null
    const val = prop[3] as unknown
    if (Array.isArray(val)) return (val as string[]).filter(Boolean).join(', ') || null
    return typeof val === 'string' && val.length > 0 ? val : null
}

/** Phone/email values often arrive as `tel:+1.234` / `mailto:x@y` — strip the URI scheme. */
export function stripScheme(value: string | null): string | null {
    if (!value) return null
    return value.replace(/^(tel|mailto|fax):/i, '').trim() || null
}

/** Find the first entity (searching nested entities too) that holds the given role. */
export function findEntityByRole(
    entities: RdapEntity[] | undefined,
    role: string,
): RdapEntity | null {
    for (const e of entities ?? []) {
        if (e.roles?.includes(role)) return e
        const nested = findEntityByRole(e.entities, role)
        if (nested) return nested
    }
    return null
}

/** Best-effort display name for an entity: fn → org → handle. */
export function entityName(entity: RdapEntity): string | null {
    return vcardField(entity, 'fn') ?? vcardField(entity, 'org') ?? entity.handle ?? null
}

/** Distil an RDAP entity into our flat RdapContact (used for IP/ASN results). */
export function toContact(entity: RdapEntity): RdapContact {
    const abuse = findEntityByRole([entity], 'abuse')
    return new RdapContact(
        entity.handle ?? null,
        entityName(entity),
        stripScheme(vcardField(abuse ?? entity, 'email')),
        stripScheme(vcardField(abuse ?? entity, 'tel')),
        entity.roles ?? [],
    )
}
