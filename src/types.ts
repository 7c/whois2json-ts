// export const WhoisOutcome = {
//     Registered: 'registered', // if domain is already registered
//     Reserved: 'reserved', // if domain is reserved
//     Free: 'free', // if domain is registerable
//     Invalid: 'invalid', // if domain is not hosted at this whoisServer
//     Error: 'error' // any error on server
// }
// export type WhoisOutcome = typeof WhoisOutcome[keyof typeof WhoisOutcome]

// export const DomainStatus = {
//     // A domain might have multiple of these statuses
//     // set by registry
//     Ok: 'ok',
//     Inactive: 'inactive',
//     HiddenInWhois: 'hiddenInWhois',
//     RedemptionPeriod: 'redemptionPeriod',
//     PendingCreate: 'pendingCreate',
//     AutoRenewPeriod: 'autoRenewPeriod',
//     PendingDelete: 'pendingDelete',
//     PendingRenew: 'pendingRenew',
//     PendingRestore: 'pendingRestore',
//     PendingTransfer: 'pendingTransfer',
//     PendingUpdate: 'pendingUpdate',
//     RenewPeriod: 'renewPeriod',
//     TransferPeriod: 'transferPeriod',
//     ServerHold: 'serverHold',
//     ServerDeleteProhibited: 'serverDeleteProhibited',
//     ServerTransferProhibited: 'serverTransferProhibited',
//     ServerUpdateProhibited: 'serverUpdateProhibited',
//     ServerRenewProhibited: 'serverRenewProhibited',
//     ServerLock: 'serverLock',
//     ServerRegistrantChangeProhibited: 'serverRegistrantChangeProhibited',
//     ServerPendingDelete: 'serverPendingDelete',
//     ServerPendingTransfer: 'serverPendingTransfer',
//     ServerPendingUpdate: 'serverPendingUpdate',
//     // set by registrar
//     ClientDeleteProhibited: 'clientDeleteProhibited',
//     ClientTransferProhibited: 'clientTransferProhibited',
//     ClientUpdateProhibited: 'clientUpdateProhibited',
//     ClientHold: 'clientHold',
//     ClientRenewProhibited: 'clientRenewProhibited',
//     Unknown: 'unknown' // if the status has never been observed
// }
// export type DomainStatus = typeof DomainStatus[keyof typeof DomainStatus]

// export type WhoisResultBase = {
//     domain: string, // domain name lowercased, trimmed
//     time: Date, // when was this whois result retrieved
//     raw: string // raw whois result
//     outcome: WhoisOutcome
//     tld: string
//     whoisServer: string
// }

// export type Registrar = {
//     name: string | null
//     url: string | null
//     id: string | null
//     email: string | null
//     phone: string | null
// }


// export type WhoisResultRegistered = WhoisResultBase & {
//     outcome: typeof WhoisOutcome['Registered']
//     status: DomainStatus[] | null
//     nameservers: string[] | null
//     // dates
//     created: Date | null // when was this domain created
//     updated: Date | null // when was this domain last updated
//     expiration: Date | null // when will this domain expire
//     // registrar
//     registrar: Registrar | null
// }

// export type WhoisResultReserved = WhoisResultBase & {
//     outcome: typeof WhoisOutcome['Reserved']
// }

// export type WhoisResultFree = WhoisResultBase & {
//     outcome: typeof WhoisOutcome['Free']
// }

// export type WhoisResultInvalid = WhoisResultBase & {
//     outcome: typeof WhoisOutcome['Invalid']
// }

// export type WhoisResultError = WhoisResultBase & {
//     outcome: typeof WhoisOutcome['Error']
//     error: string
// }
    
// export type WhoisResult =
//     | WhoisResultRegistered
//     | WhoisResultReserved
//     | WhoisResultFree
//     | WhoisResultInvalid
//     | WhoisResultError;