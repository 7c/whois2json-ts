// parser function signature which needs to adhere to with export 
export type parserFunction = (domain: string, tld: string, whoisServer: string, raw: string, time: Date) => WhoisResult;

// llm need to decide 
export const WhoisOutcome = {
    Registered: 'registered', // if domain is already registered
    Reserved: 'reserved', // if domain is reserved by registrar
    Free: 'free', // if domain is registerable
    Premium: 'premium', // if domain is free but only registerable by premium
    Invalid: 'invalid', // if domain is not hosted at this whoisServer or the query is not valid like (idn domain passed where idn not supported)
    Error: 'error' // any error on server side which is normally temporary but sometimes invalids also throw errors
} as const;
export type WhoisOutcome = typeof WhoisOutcome[keyof typeof WhoisOutcome];

export class DomainStatus extends Array<DomainStatusItem> { 
    constructor(...items: DomainStatusItem[]) {
        super(...items)
        Object.setPrototypeOf(this, new.target.prototype)
    }
    includes(status:DomainStatusItem): boolean {
        return this.some(d => d.code === status.code);
    }

    toJSON() : string[] {
        return this.map(s => s.code)
    }

}
export class DomainStatusItem {
    private constructor(public readonly code: string) { }

    /* ---------- static enum instances ---------- */
    static readonly Ok = new DomainStatusItem('ok'); // alias for 'active' too
    static readonly Inactive = new DomainStatusItem('inactive');
    static readonly HiddenInWhois = new DomainStatusItem('hiddenInWhois');
    static readonly RedemptionPeriod = new DomainStatusItem('redemptionPeriod');
    static readonly PendingCreate = new DomainStatusItem('pendingCreate');
    static readonly AutoRenewPeriod = new DomainStatusItem('autoRenewPeriod');
    static readonly PendingDelete = new DomainStatusItem('pendingDelete');
    static readonly PendingRenew = new DomainStatusItem('pendingRenew');
    static readonly PendingRestore = new DomainStatusItem('pendingRestore');
    static readonly PendingTransfer = new DomainStatusItem('pendingTransfer');
    static readonly PendingUpdate = new DomainStatusItem('pendingUpdate');
    static readonly RenewPeriod = new DomainStatusItem('renewPeriod');
    static readonly AddPeriod = new DomainStatusItem('addPeriod');
    static readonly TransferPeriod = new DomainStatusItem('transferPeriod');
    static readonly ServerHold = new DomainStatusItem('serverHold');
    static readonly ServerRecoverProhibited = new DomainStatusItem('serverRecoverProhibited');
    static readonly ServerDeleteProhibited = new DomainStatusItem('serverDeleteProhibited');
    static readonly ServerTransferProhibited = new DomainStatusItem('serverTransferProhibited');
    static readonly ServerUpdateProhibited = new DomainStatusItem('serverUpdateProhibited');
    static readonly ServerReleaseProhibited = new DomainStatusItem('serverReleaseProhibited');
    static readonly ServerRenewProhibited = new DomainStatusItem('serverRenewProhibited');
    static readonly ServerLock = new DomainStatusItem('serverLock');
    static readonly ServerRegistrantChangeProhibited = new DomainStatusItem('serverRegistrantChangeProhibited');
    static readonly ServerPendingDelete = new DomainStatusItem('serverPendingDelete');
    static readonly ServerPendingTransfer = new DomainStatusItem('serverPendingTransfer');
    static readonly ServerPendingUpdate = new DomainStatusItem('serverPendingUpdate');
    static readonly ClientDeleteProhibited = new DomainStatusItem('clientDeleteProhibited');
    static readonly ClientTransferProhibited = new DomainStatusItem('clientTransferProhibited');
    static readonly ClientUpdateProhibited = new DomainStatusItem('clientUpdateProhibited');
    static readonly ClientHold = new DomainStatusItem('clientHold');
    static readonly ClientRenewProhibited = new DomainStatusItem('clientRenewProhibited');
    static readonly Unknown = new DomainStatusItem('unknown');

    /* ---------- helpers ---------- */
    static readonly ALL: DomainStatusItem[] = Object
        .values(DomainStatusItem)
        .filter(v => v instanceof DomainStatusItem) as DomainStatusItem[];

    /** convert raw/not‑normalised text to a DomainStatus instance */
    static from(code: string): DomainStatusItem {
        const found = DomainStatusItem.ALL.find(d => d.code === code);
        if (!found) throw new Error(`Unknown domain status code: ${code}`);
        return found;
    }

    toString() { return this.code; }
}

export interface DomainRegistrant {
    org: string | null;
    country: string | null;
    state: string | null;
}

export class DomainRegistrar {
    public readonly whoisServer?: string;
    constructor(
        public readonly name: string | null,
        public readonly url: string | null,
        public readonly id: string | null,
        public readonly email: string | null,
        public readonly phone: string | null,
        whoisServer?: string | null,
    ) {
        if (whoisServer) this.whoisServer = whoisServer
    }
}

export abstract class WhoisResultBase {
    public readonly domain: string;
    // which protocol produced this result: 'rdap', 'whois', or 'none'. Set by the dispatcher.
    public source?: 'rdap' | 'whois' | 'none';
    constructor(
        domain: string,
        public readonly time: Date,
        public raw: string,
        public readonly tld: string,
        public readonly whoisServer: string,
        public readonly outcome : WhoisOutcome
    ) {
        this.domain = domain.toLowerCase().trim();
    }
}

export class WhoisResultRegistered extends WhoisResultBase {
    // Registry handle, DNSSEC, transfer, redaction & non-PII registrant (undefined → omitted from JSON)
    public handle?: string | null;
    public dnssec?: boolean | null;
    public transferred?: Date | null;
    public redacted?: boolean | null;
    public registrant?: DomainRegistrant | null;
    constructor(
        domain: string,
        time: Date,
        raw: string,
        tld: string,
        whoisServer: string,
        public readonly status: DomainStatus | null,
        public readonly nameservers: string[] | null,
        public readonly created: Date | null,
        public readonly updated: Date | null,
        public readonly expiration: Date | null,
        public readonly registrar: DomainRegistrar | null,
        public readonly outcome : WhoisOutcome = WhoisOutcome.Registered
    ) {
        super(domain, time, raw, tld, whoisServer, outcome)
        // lowercase all nameservers
        if (this.nameservers) this.nameservers = this.nameservers.map(ns => ns.toLowerCase().trim())
    }   
}

export class WhoisResultReserved extends WhoisResultBase {
    constructor(
        domain: string,
        time: Date,
        raw: string,
        tld: string,
        whoisServer: string,
        public readonly outcome : WhoisOutcome = WhoisOutcome.Reserved
    ) {
        super(domain, time, raw, tld, whoisServer, outcome);
    }
}

export class WhoisResultFree extends WhoisResultBase {
    constructor(
        domain: string,
        time: Date,
        raw: string,
        tld: string,
        whoisServer: string,
        public readonly outcome : WhoisOutcome = WhoisOutcome.Free
    ) {
        super(domain, time, raw, tld, whoisServer, outcome);
    }
}

export class WhoisResultPremium extends WhoisResultBase {
    // only few % of domains are premium registerable
    constructor(
        domain: string,
        time: Date,
        raw: string,
        tld: string,
        whoisServer: string,
        public readonly outcome : WhoisOutcome = WhoisOutcome.Premium
    ) {
        super(domain, time, raw, tld, whoisServer, outcome);
    }
}

export class WhoisResultInvalid extends WhoisResultBase {
    constructor(
        domain: string,
        time: Date,
        raw: string,
        tld: string,
        whoisServer: string,
        public readonly outcome : WhoisOutcome = WhoisOutcome.Invalid
    ) {
        super(domain, time, raw, tld, whoisServer, outcome);
    }
}

export class WhoisResultError extends WhoisResultBase {
    public readonly errorKind?: 'caller' | 'registry' | 'domain' | 'unknown';
    public readonly retryAfter?: number;
    constructor(
        domain: string,
        time: Date,
        raw: string,
        tld: string,
        whoisServer: string,
        public readonly error: string,
        public readonly outcome : WhoisOutcome = WhoisOutcome.Error,
        errorKind?: 'caller' | 'registry' | 'domain' | 'unknown',
        retryAfter?: number,
    ) {
        super(domain, time, raw, tld, whoisServer, outcome);
        if (errorKind) this.errorKind = errorKind;
        if (retryAfter !== undefined) this.retryAfter = retryAfter;
    }
}

export type WhoisResult =
    | WhoisResultRegistered
    | WhoisResultReserved
    | WhoisResultFree
    | WhoisResultPremium
    | WhoisResultInvalid
    | WhoisResultError;


/* ====================================================================
 * RDAP-only result types: IP networks and Autonomous System Numbers.
 * These are not produced by classic-WHOIS parserFunctions; they come
 * exclusively from the RDAP path and are surfaced through the same CLI.
 * ==================================================================== */

/** A contact (organisation / abuse / registrant) distilled from an RDAP entity. */
export class RdapContact {
    constructor(
        public readonly handle: string | null,
        public readonly name: string | null,
        public readonly email: string | null,
        public readonly phone: string | null,
        public readonly roles: string[],
    ) { }
}

/** A single RDAP lifecycle event, e.g. { action: 'registration', date: Date }. */
export class RdapTimelineEvent {
    constructor(
        public readonly action: string,
        public readonly date: Date | null,
    ) { }
}

export class WhoisResultIpNetwork {
    public readonly objectType = 'ip' as const;
    public readonly source = 'rdap' as const;
    constructor(
        public readonly query: string,
        public readonly time: Date,
        public raw: any,
        public readonly handle: string | null,
        public readonly startAddress: string | null,
        public readonly endAddress: string | null,
        public readonly cidr: string | null,
        public readonly ipVersion: string | null,
        public readonly name: string | null,
        public readonly type: string | null,
        public readonly country: string | null,
        public readonly parentHandle: string | null,
        public readonly status: string[] | null,
        public readonly contacts: RdapContact[],
        public readonly events: RdapTimelineEvent[],
    ) { }
}

export class WhoisResultAutnum {
    public readonly objectType = 'asn' as const;
    public readonly source = 'rdap' as const;
    constructor(
        public readonly query: string,
        public readonly time: Date,
        public raw: any,
        public readonly handle: string | null,
        public readonly startAutnum: number | null,
        public readonly endAutnum: number | null,
        public readonly name: string | null,
        public readonly type: string | null,
        public readonly country: string | null,
        public readonly status: string[] | null,
        public readonly contacts: RdapContact[],
        public readonly events: RdapTimelineEvent[],
    ) { }
}

/** Anything the CLI can emit: a domain WhoisResult, or an IP / ASN result. */
export type WhoisLookupResult = WhoisResult | WhoisResultIpNetwork | WhoisResultAutnum;

