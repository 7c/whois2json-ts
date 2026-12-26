/**
 * Output formatters for the whois2json CLI.
 *
 * Takes a plain JSON-shaped value (object / array / scalar — already serialized
 * from a result instance) and renders it as JSON, YAML, XML, Markdown or text.
 * No external deps: the value space is limited to objects, arrays, strings,
 * numbers, booleans and null, so small hand-rolled emitters are enough.
 */

import chalk from 'chalk'

export type OutputFormat = 'json' | 'yaml' | 'xml' | 'md' | 'text' | 'ndjson' | 'compact' | 'csv'

export const FORMATS: OutputFormat[] = ['json', 'yaml', 'xml', 'md', 'text', 'ndjson', 'compact', 'csv']

type Json = null | string | number | boolean | Json[] | { [k: string]: Json }

// Canonical field order for result objects — matches go/format/format.go keyOrder
// (and Rust/Python formatters) so all 4 CLIs emit byte-identical JSON/YAML/XML/etc.
// Keys not listed sort alphabetically after these.
const KEY_ORDER = [
    'time', 'query', 'tld', 'whoisServer', 'rdapServer', 'outcome', 'domain',
    'objectType', 'handle', 'name', 'url', 'id', 'email', 'phone', 'status',
    'nameservers', 'created', 'updated', 'expiration', 'transferred',
    'ageDays', 'expiresInDays', 'expiringSoon',
    'registrar', 'registrant', 'org', 'state', 'dnssec', 'redacted',
    'contacts', 'events', 'cidr', 'startAddress', 'endAddress', 'ipVersion',
    'type', 'country', 'startAutnum', 'endAutnum', 'source', 'verify', 'error', 'errorKind', 'retryAfter',
]
const KEY_RANK = new Map<string, number>(KEY_ORDER.map((k, i) => [k, i]))

/** Return an object's keys in canonical order (known keys first, then alphabetical). */
function orderedKeys(obj: { [k: string]: Json }): string[] {
    return Object.keys(obj).sort((a, b) => {
        const ra = KEY_RANK.get(a)
        const rb = KEY_RANK.get(b)
        if (ra !== undefined && rb !== undefined) return ra - rb
        if (ra !== undefined) return -1
        if (rb !== undefined) return 1
        return a < b ? -1 : a > b ? 1 : 0
    })
}

/** Recursively rebuild objects with canonical key order for deterministic JSON serialization. */
function canonicalize(v: Json): Json {
    if (Array.isArray(v)) return v.map(canonicalize)
    if (isObject(v)) {
        const out: { [k: string]: Json } = {}
        for (const k of orderedKeys(v)) out[k] = canonicalize(v[k])
        return out
    }
    return v
}

function isObject(v: unknown): v is { [k: string]: Json } {
    return typeof v === 'object' && v !== null && !Array.isArray(v)
}
function isContainer(v: unknown): boolean {
    return Array.isArray(v) || isObject(v)
}
function isEmptyContainer(v: Json): boolean {
    if (Array.isArray(v)) return v.length === 0
    if (isObject(v)) return Object.keys(v).length === 0
    return true
}

/** Pick the requested format from parsed CLI flags (json is the default). */
export function pickFormat(args: Record<string, unknown>): OutputFormat {
    if (args.ndjson || args.jsonl) return 'ndjson'
    if (args.compact) return 'compact'
    if (args.csv) return 'csv'
    if (args.yaml || args.yml) return 'yaml'
    if (args.xml) return 'xml'
    if (args.md || args.markdown) return 'md'
    if (args.text || args.txt) return 'text'
    return 'json'
}

/** Collapse the results array to a single object when there's exactly one. */
function collapse(rows: Json[]): Json {
    return rows.length === 1 ? rows[0] : rows
}

/**
 * Render the results array in the requested format. Line-oriented formats
 * (ndjson, csv) always operate per-row; object formats collapse a single row.
 * `color` applies only to JSON (the default) — syntax + semantic highlighting.
 */
export function formatOutput(rows: Json[], format: OutputFormat, color = false): string {
    const canon = rows.map(canonicalize)
    switch (format) {
        case 'ndjson': return canon.map((r) => JSON.stringify(r)).join('\n')
        case 'compact': return JSON.stringify(collapse(canon))
        case 'csv': return toCsv(canon)
        case 'yaml': return toYaml(collapse(canon)).trimEnd()
        case 'xml': return toXml(collapse(canon))
        case 'md': return toMarkdown(collapse(canon)).trimEnd()
        case 'text': return toText(collapse(canon)).trimEnd()
        case 'json':
        default: return color ? colorizeJson(collapse(canon)) : JSON.stringify(collapse(canon), null, 2)
    }
}

/* ----------------------------- colored JSON ----------------------------- */

/**
 * Pretty-print JSON with ANSI colour: keys cyan, strings green, numbers yellow,
 * booleans magenta, null grey — plus semantic highlighting for important values
 * (outcome, source, error). Colour is forced on (--color is an explicit opt-in),
 * so it emits ANSI even when piped.
 */
export function colorizeJson(value: Json): string {
    const k = new chalk.Instance({ level: 1 })
    const punc = (s: string) => k.dim(s)
    const outcomeColour: Record<string, (s: string) => string> = {
        registered: (s) => k.green.bold(s),
        free: (s) => k.blueBright.bold(s),
        reserved: (s) => k.yellow.bold(s),
        premium: (s) => k.magentaBright.bold(s),
        invalid: (s) => k.red(s),
        error: (s) => k.red.bold(s),
    }
    const scalar = (v: Json, key?: string): string => {
        if (v === null) return k.gray('null')
        if (typeof v === 'number') return k.yellow(String(v))
        if (typeof v === 'boolean') return k.magenta(String(v))
        const s = JSON.stringify(v)
        if (key === 'outcome' && typeof v === 'string' && outcomeColour[v]) return outcomeColour[v](s)
        if (key === 'source') return (v === 'rdap' ? k.cyan : k.yellow)(s)
        if (key === 'error') return k.red(s)
        return k.green(s)
    }
    const walk = (v: Json, indent: number, key?: string): string => {
        const pad = '  '.repeat(indent)
        const pad1 = '  '.repeat(indent + 1)
        if (Array.isArray(v)) {
            if (v.length === 0) return punc('[]')
            const items = v.map((item) => pad1 + walk(item, indent + 1, key)).join(punc(',') + '\n')
            return punc('[') + '\n' + items + '\n' + pad + punc(']')
        }
        if (isObject(v)) {
            const keys = Object.keys(v)
            if (keys.length === 0) return punc('{}')
            const items = keys
                .map((kk) => pad1 + k.cyan(JSON.stringify(kk)) + punc(': ') + walk(v[kk], indent + 1, kk))
                .join(punc(',') + '\n')
            return punc('{') + '\n' + items + '\n' + pad + punc('}')
        }
        return scalar(v, key)
    }
    return walk(value, 0)
}

/* ----------------------------- YAML ----------------------------- */

function yamlNeedsQuote(s: string): boolean {
    if (s.length === 0) return true
    if (/^\s|\s$/.test(s)) return true
    if (/[:#\[\]{}",&*!|>%@`?]/.test(s)) return true
    if (/^[-]/.test(s)) return true
    if (/[\n\t]/.test(s)) return true
    if (/^(true|false|null|~|yes|no|on|off)$/i.test(s)) return true
    if (s.trim() !== '' && !Number.isNaN(Number(s))) return true
    return false
}
function yamlScalar(v: Json): string {
    if (v === null) return 'null'
    if (typeof v === 'number' || typeof v === 'boolean') return String(v)
    const s = String(v)
    return yamlNeedsQuote(s) ? JSON.stringify(s) : s
}
function toYaml(value: Json, indent = 0): string {
    const pad = '  '.repeat(indent)
    if (Array.isArray(value)) {
        if (value.length === 0) return `${pad}[]\n`
        let out = ''
        for (const item of value) {
            if (isContainer(item) && !isEmptyContainer(item)) {
                const child = toYaml(item, indent + 1)
                const lines = child.replace(/\n$/, '').split('\n')
                out += `${pad}- ${lines[0].slice((indent + 1) * 2)}\n`
                for (const l of lines.slice(1)) out += `${l}\n`
            } else {
                out += `${pad}- ${yamlScalar(item as Json)}\n`
            }
        }
        return out
    }
    if (isObject(value)) {
        const keys = Object.keys(value)
        if (keys.length === 0) return `${pad}{}\n`
        let out = ''
        for (const k of keys) {
            const v = value[k]
            const empty = Array.isArray(v) ? v.length === 0 : isObject(v) && Object.keys(v).length === 0
            if (isContainer(v) && !empty) out += `${pad}${k}:\n${toYaml(v, indent + 1)}`
            else out += `${pad}${k}: ${yamlScalar(v)}\n`
        }
        return out
    }
    return `${pad}${yamlScalar(value)}\n`
}

/* ----------------------------- XML ----------------------------- */

function xmlEsc(s: string): string {
    return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}
function xmlTag(name: string): string {
    // RDAP/our keys are simple identifiers; sanitize anything else just in case.
    return /^[A-Za-z_][\w.-]*$/.test(name) ? name : 'item'
}
function xmlNode(tag: string, value: Json, indent: number): string {
    const pad = '  '.repeat(indent)
    const t = xmlTag(tag)
    if (value === null) return `${pad}<${t}/>`
    if (Array.isArray(value)) {
        if (value.length === 0) return `${pad}<${t}/>`
        return value.map((v) => xmlNode(t, v, indent)).join('\n') // repeat tag per element
    }
    if (isObject(value)) {
        const inner = Object.keys(value).map((k) => xmlNode(k, value[k], indent + 1)).join('\n')
        return `${pad}<${t}>\n${inner}\n${pad}</${t}>`
    }
    return `${pad}<${t}>${xmlEsc(String(value))}</${t}>`
}
function toXml(value: Json): string {
    const head = '<?xml version="1.0" encoding="UTF-8"?>'
    if (Array.isArray(value)) {
        const items = value.map((v) => xmlNode('result', v, 1)).join('\n')
        return `${head}\n<results>\n${items}\n</results>`
    }
    return `${head}\n${xmlNode('result', value, 0)}`
}

/* ----------------------------- Markdown ----------------------------- */

function mdInline(v: Json): string {
    if (v === null) return '`null`'
    return String(v).replace(/\|/g, '\\|')
}
function mdTitle(obj: { [k: string]: Json }): string {
    return String(obj.domain ?? obj.query ?? obj.handle ?? obj.objectType ?? 'result')
}
function mdObject(obj: { [k: string]: Json }, level: number): string {
    const scalars: string[] = []
    const sections: string[] = []
    for (const [k, v] of Object.entries(obj)) {
        if (Array.isArray(v) && v.every((x) => !isContainer(x))) {
            scalars.push(`| ${k} | ${v.map(mdInline).join(', ')} |`)
        } else if (Array.isArray(v)) {
            sections.push(`${'#'.repeat(level + 1)} ${k}\n\n${v.map((x) => isObject(x) ? mdObject(x, level + 1) : mdInline(x as Json)).join('\n\n')}`)
        } else if (isObject(v)) {
            sections.push(`${'#'.repeat(level + 1)} ${k}\n\n${mdObject(v, level + 1)}`)
        } else {
            scalars.push(`| ${k} | ${mdInline(v)} |`)
        }
    }
    const table = scalars.length ? `| field | value |\n| --- | --- |\n${scalars.join('\n')}` : ''
    return [table, ...sections].filter(Boolean).join('\n\n')
}
function toMarkdown(value: Json): string {
    if (Array.isArray(value)) {
        return value.map((v) => isObject(v)
            ? `## ${mdTitle(v)}\n\n${mdObject(v, 2)}`
            : mdInline(v as Json)).join('\n\n---\n\n')
    }
    if (isObject(value)) return `# ${mdTitle(value)}\n\n${mdObject(value, 1)}`
    return mdInline(value)
}

/* ----------------------------- text ----------------------------- */

function toText(value: Json, indent = 0): string {
    const pad = '  '.repeat(indent)
    if (Array.isArray(value)) {
        if (value.length === 0) return `${pad}(none)\n`
        let out = ''
        for (const item of value) {
            if (isContainer(item)) out += `${pad}-\n${toText(item, indent + 1)}`
            else out += `${pad}- ${item === null ? '' : String(item)}\n`
        }
        return out
    }
    if (isObject(value)) {
        let out = ''
        for (const [k, v] of Object.entries(value)) {
            if (isContainer(v) && !isEmptyContainer(v)) {
                out += `${pad}${k}:\n${toText(v, indent + 1)}`
            } else {
                out += `${pad}${k}: ${v === null ? '' : String(v)}\n`
            }
        }
        return out
    }
    return `${pad}${value === null ? '' : String(value)}\n`
}

/* ----------------------------- CSV ----------------------------- */

/** Flatten a result object to dotted keys; scalar arrays join with ';', object arrays → JSON. */
function flatten(obj: { [k: string]: Json }, prefix = '', out: Record<string, string> = {}): Record<string, string> {
    for (const [k, v] of Object.entries(obj)) {
        const key = prefix ? `${prefix}.${k}` : k
        if (Array.isArray(v)) {
            out[key] = v.every((x) => !isContainer(x))
                ? v.map((x) => (x === null ? '' : String(x))).join('; ')
                : JSON.stringify(v)
        } else if (isObject(v)) {
            flatten(v, key, out)
        } else {
            out[key] = v === null ? '' : String(v)
        }
    }
    return out
}
function csvCell(s: string): string {
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
}
function toCsv(rows: Json[]): string {
    const flat = rows.map((r) => (isObject(r) ? flatten(r) : { value: String(r) }))
    // Header = union of keys in first-seen order.
    const cols: string[] = []
    const seen = new Set<string>()
    for (const f of flat) for (const k of Object.keys(f)) if (!seen.has(k)) { seen.add(k); cols.push(k) }
    const header = cols.map(csvCell).join(',')
    const lines = flat.map((f) => cols.map((c) => csvCell(f[c] ?? '')).join(','))
    return [header, ...lines].join('\n')
}
