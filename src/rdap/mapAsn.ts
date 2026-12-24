/**
 * Generic RDAP autnum → WhoisResultAutnum mapper.
 */
import type { RdapAutnum, RdapEvent } from 'rdap'
import { RdapTimelineEvent, WhoisResultAutnum } from '../parsers/root'
import { toContact } from './vcard'

function toEvents(events: RdapEvent[] | undefined): RdapTimelineEvent[] {
    return (events ?? []).map((e) => {
        const d = e.eventDate ? new Date(e.eventDate) : null
        return new RdapTimelineEvent(e.eventAction, d && !isNaN(d.getTime()) ? d : null)
    })
}

export function mapRdapAsn(query: string, rdap: RdapAutnum, time: Date): WhoisResultAutnum {
    return new WhoisResultAutnum(
        query,
        time,
        rdap,
        rdap.handle ?? null,
        typeof rdap.startAutnum === 'number' ? rdap.startAutnum : null,
        typeof rdap.endAutnum === 'number' ? rdap.endAutnum : null,
        rdap.name ?? null,
        rdap.type ?? null,
        (rdap as unknown as { country?: string }).country ?? null,
        rdap.status ?? null,
        (rdap.entities ?? []).map(toContact),
        toEvents(rdap.events),
    )
}
