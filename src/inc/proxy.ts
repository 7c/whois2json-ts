/**
 * Unified native proxy transport for TypeScript (zero extra npm dependencies).
 *
 * Supports:
 *   - socks4://[user@]host[:port]
 *   - socks4a://[user@]host[:port]
 *   - socks5://[user:pass@]host[:port]
 *   - socks5h://[user:pass@]host[:port]
 *   - http://[user:pass@]host[:port]
 *   - https://[user:pass@]host[:port]
 *
 * Used uniformly by BOTH port-43 WHOIS (TCP tunnel) and RDAP (HTTP/HTTPS).
 */
import * as dns from 'dns'
import * as http from 'http'
import * as https from 'https'
import * as net from 'net'
import * as tls from 'tls'

export type ProxyScheme = 'socks4' | 'socks4a' | 'socks5' | 'socks5h' | 'http' | 'https'

export interface ParsedProxy {
    scheme: ProxyScheme
    host: string
    port: number
    username?: string
    password?: string
    url: string
}

const VALID_SCHEMES = new Set<ProxyScheme>(['socks4', 'socks4a', 'socks5', 'socks5h', 'http', 'https'])

function defaultPort(scheme: ProxyScheme): number {
    if (scheme === 'http') return 80
    if (scheme === 'https') return 443
    return 1080
}

/** Parse and strictly validate a proxy URL across all supported schemes. */
export function parseProxy(raw: string): ParsedProxy {
    const trimmed = raw.trim()
    if (!trimmed) throw new Error('Proxy URL cannot be empty')
    if (!trimmed.includes('://')) {
        throw new Error(`Invalid proxy URL "${raw}": missing scheme (expected socks4://, socks4a://, socks5://, socks5h://, http://, or https://)`)
    }
    let u: URL
    try {
        u = new URL(trimmed)
    } catch {
        throw new Error(`Invalid proxy URL "${raw}"`)
    }
    const scheme = u.protocol.replace(/:$/, '').toLowerCase() as ProxyScheme
    if (!VALID_SCHEMES.has(scheme)) {
        throw new Error(`Unsupported proxy scheme "${scheme}" (expected socks4, socks4a, socks5, socks5h, http, https)`)
    }
    const host = u.hostname.replace(/^\[|\]$/g, '')
    if (!host) throw new Error(`Invalid proxy URL "${raw}": missing host`)

    const port = u.port ? Number(u.port) : defaultPort(scheme)
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error(`Invalid proxy port in "${raw}" (must be 1..65535)`)
    }
    const username = u.username ? decodeURIComponent(u.username) : undefined
    const password = u.password ? decodeURIComponent(u.password) : undefined
    return { scheme, host, port, username, password, url: trimmed }
}

/** Format a parsed proxy URL with credentials stripped (safe for logs / --dry output). */
export function redactProxy(p: ParsedProxy): string {
    const host = p.host.includes(':') ? `[${p.host}]` : p.host
    return `${p.scheme}://${host}:${p.port}`
}

let globalProxy: ParsedProxy | null = null

/** Configure a process-wide default proxy URL (pass null/empty to clear). */
export function setProxy(url: string | null): void {
    if (!url || !url.trim()) {
        globalProxy = null
        return
    }
    globalProxy = parseProxy(url)
}

/** Return the active global proxy URL, or null if direct. */
export function getProxy(): string | null {
    return globalProxy ? globalProxy.url : null
}

/** Return the parsed global proxy config, or null if direct. */
export function getParsedProxy(): ParsedProxy | null {
    return globalProxy
}

/** Resolve an explicit proxy override or fall back to the global proxy. */
export function resolveProxy(override?: string | ParsedProxy | null): ParsedProxy | null {
    if (override === null) return null
    if (typeof override === 'string') return override.trim() ? parseProxy(override) : null
    if (override) return override
    return globalProxy
}

/** Split "host" or "host:port" or "[::1]:43" into { host, port } with a default port. */
export function splitHostPort(addr: string, fallbackPort = 43): { host: string; port: number } {
    const s = addr.trim()
    if (s.startsWith('[')) {
        const end = s.indexOf(']')
        if (end > 0) {
            const host = s.slice(1, end)
            const rest = s.slice(end + 1)
            if (rest.startsWith(':')) {
                const port = Number(rest.slice(1))
                if (Number.isInteger(port) && port > 0 && port <= 65535) return { host, port }
            }
            return { host, port: fallbackPort }
        }
    }
    const firstColon = s.indexOf(':')
    const lastColon = s.lastIndexOf(':')
    if (firstColon > 0 && firstColon === lastColon) {
        const port = Number(s.slice(lastColon + 1))
        if (Number.isInteger(port) && port > 0 && port <= 65535) {
            return { host: s.slice(0, lastColon), port }
        }
    }
    return { host: s, port: fallbackPort }
}

// ── Low-level socket reader helper for binary proxy handshakes ───────────────

class BufferedSocketReader {
    private chunks: Buffer[] = []
    private totalLen = 0
    private waiters: Array<() => void> = []
    private ended = false
    private err: Error | null = null
    private onData: (chunk: Buffer) => void
    private onEnd: () => void
    private onError: (e: Error) => void

    constructor(private readonly sock: net.Socket) {
        this.onData = (chunk: Buffer) => {
            this.chunks.push(chunk)
            this.totalLen += chunk.length
            this.flush()
        }
        this.onEnd = () => {
            this.ended = true
            this.flush()
        }
        this.onError = (e: Error) => {
            this.err = e
            this.flush()
        }
        sock.on('data', this.onData)
        sock.on('end', this.onEnd)
        sock.on('close', this.onEnd)
        sock.on('error', this.onError)
    }

    private flush(): void {
        const list = this.waiters.splice(0, this.waiters.length)
        for (const fn of list) fn()
    }

    private waitChunk(): Promise<void> {
        if (this.err) return Promise.reject(this.err)
        if (this.ended) return Promise.reject(new Error('proxy connection closed unexpectedly'))
        return new Promise((resolve) => this.waiters.push(resolve))
    }

    async readExact(n: number): Promise<Buffer> {
        while (this.totalLen < n) {
            await this.waitChunk()
        }
        const merged = Buffer.concat(this.chunks, this.totalLen)
        const out = merged.subarray(0, n)
        const rest = merged.subarray(n)
        this.chunks = rest.length > 0 ? [rest] : []
        this.totalLen = rest.length
        return out
    }

    async readUntil(marker: Buffer, maxBytes = 16384): Promise<Buffer> {
        while (true) {
            if (this.totalLen > 0) {
                const merged = Buffer.concat(this.chunks, this.totalLen)
                const idx = merged.indexOf(marker)
                if (idx >= 0) {
                    const end = idx + marker.length
                    const out = merged.subarray(0, end)
                    const rest = merged.subarray(end)
                    this.chunks = rest.length > 0 ? [rest] : []
                    this.totalLen = rest.length
                    return out
                }
                if (merged.length > maxBytes) {
                    throw new Error('proxy response header too large')
                }
                this.chunks = [merged]
            }
            await this.waitChunk()
        }
    }

    detach(): void {
        this.sock.off('data', this.onData)
        this.sock.off('end', this.onEnd)
        this.sock.off('close', this.onEnd)
        this.sock.off('error', this.onError)
        // Push any unread trailing bytes back onto the socket stream so the caller receives them.
        if (this.totalLen > 0) {
            const leftover = Buffer.concat(this.chunks, this.totalLen)
            this.chunks = []
            this.totalLen = 0
            this.sock.unshift(leftover)
        }
    }
}

function openRawConnection(proxy: ParsedProxy, timeoutMs: number): Promise<net.Socket> {
    return new Promise((resolve, reject) => {
        let settled = false
        const done = (err?: Error, sock?: net.Socket) => {
            if (settled) return
            settled = true
            clearTimeout(timer)
            if (err) {
                sock?.destroy()
                reject(err)
            } else {
                resolve(sock!)
            }
        }
        const sock: net.Socket =
            proxy.scheme === 'https'
                ? tls.connect({
                    host: proxy.host,
                    port: proxy.port,
                    servername: net.isIP(proxy.host) ? undefined : proxy.host,
                })
                : net.createConnection({ host: proxy.host, port: proxy.port })

        const timer = setTimeout(() => done(new Error(`proxy connect timeout after ${timeoutMs}ms`), sock), timeoutMs)
        const readyEvt = proxy.scheme === 'https' ? 'secureConnect' : 'connect'
        sock.once(readyEvt, () => done(undefined, sock))
        sock.once('error', (err) => done(err, sock))
    })
}

async function handshakeSocks4(
    sock: net.Socket,
    reader: BufferedSocketReader,
    proxy: ParsedProxy,
    destHost: string,
    destPort: number,
): Promise<void> {
    let ipv4: number[] | null = null
    let use4a = proxy.scheme === 'socks4a'

    if (net.isIPv4(destHost)) {
        ipv4 = destHost.split('.').map(Number)
        use4a = false
    } else if (!use4a) {
        try {
            const res = await dns.promises.lookup(destHost, { family: 4 })
            ipv4 = res.address.split('.').map(Number)
        } catch {
            // Fall back to SOCKS4a if local IPv4 resolution fails
            use4a = true
        }
    }

    const userBuf = Buffer.from(proxy.username ?? '', 'utf8')
    const portBuf = Buffer.alloc(2)
    portBuf.writeUInt16BE(destPort, 0)
    const ipBuf = use4a || !ipv4 ? Buffer.from([0, 0, 0, 1]) : Buffer.from(ipv4)
    const parts = [Buffer.from([0x04, 0x01]), portBuf, ipBuf, userBuf, Buffer.from([0x00])]
    if (use4a || !ipv4) {
        parts.push(Buffer.from(destHost, 'utf8'), Buffer.from([0x00]))
    }
    sock.write(Buffer.concat(parts))

    const resp = await reader.readExact(8)
    if (resp[0] !== 0x00 || resp[1] !== 0x5a) {
        throw new Error(`SOCKS4 proxy rejected connection (code 0x${resp[1].toString(16)})`)
    }
}

async function handshakeSocks5(
    sock: net.Socket,
    reader: BufferedSocketReader,
    proxy: ParsedProxy,
    destHost: string,
    destPort: number,
): Promise<void> {
    const hasAuth = proxy.username !== undefined || proxy.password !== undefined
    const methods = hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00])
    sock.write(methods)

    const methodResp = await reader.readExact(2)
    if (methodResp[0] !== 0x05) throw new Error(`Invalid SOCKS5 version reply: ${methodResp[0]}`)
    const chosen = methodResp[1]
    if (chosen === 0xff) throw new Error('SOCKS5 proxy rejected authentication methods')

    if (chosen === 0x02) {
        const u = Buffer.from(proxy.username ?? '', 'utf8')
        const p = Buffer.from(proxy.password ?? '', 'utf8')
        if (u.length > 255 || p.length > 255) throw new Error('SOCKS5 credentials exceed 255 bytes')
        sock.write(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]))
        const authResp = await reader.readExact(2)
        if (authResp[1] !== 0x00) throw new Error('SOCKS5 authentication failed')
    } else if (chosen !== 0x00) {
        throw new Error(`Unsupported SOCKS5 auth method: ${chosen}`)
    }

    // Build CONNECT request (ATYP: 0x01 IPv4, 0x04 IPv6, 0x03 domain)
    let addrPart: Buffer
    if (net.isIPv4(destHost)) {
        addrPart = Buffer.from([0x01, ...destHost.split('.').map(Number)])
    } else if (net.isIPv6(destHost)) {
        addrPart = Buffer.concat([Buffer.from([0x04]), ipv6ToBytes(destHost)])
    } else {
        const hostBuf = Buffer.from(destHost, 'utf8')
        if (hostBuf.length > 255) throw new Error('SOCKS5 hostname exceeds 255 bytes')
        addrPart = Buffer.concat([Buffer.from([0x03, hostBuf.length]), hostBuf])
    }
    const portBuf = Buffer.alloc(2)
    portBuf.writeUInt16BE(destPort, 0)
    sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addrPart, portBuf]))

    const head = await reader.readExact(4)
    if (head[0] !== 0x05) throw new Error(`Invalid SOCKS5 reply version: ${head[0]}`)
    if (head[1] !== 0x00) throw new Error(`SOCKS5 CONNECT failed (reply code 0x${head[1].toString(16)})`)

    const atyp = head[3]
    if (atyp === 0x01) await reader.readExact(4 + 2)
    else if (atyp === 0x04) await reader.readExact(16 + 2)
    else if (atyp === 0x03) {
        const len = (await reader.readExact(1))[0]
        await reader.readExact(len + 2)
    } else {
        throw new Error(`Unsupported SOCKS5 reply ATYP: ${atyp}`)
    }
}

function ipv6ToBytes(ip: string): Buffer {
    const [left, right] = ip.split('::')
    const l = left ? left.split(':').filter(Boolean) : []
    const r = right ? right.split(':').filter(Boolean) : []
    const fill = 8 - l.length - r.length
    const groups = [...l, ...Array(Math.max(0, fill)).fill('0'), ...r]
    const buf = Buffer.alloc(16)
    for (let i = 0; i < 8; i++) {
        buf.writeUInt16BE(parseInt(groups[i] || '0', 16), i * 2)
    }
    return buf
}

function proxyAuthHeader(proxy: ParsedProxy): string | null {
    if (proxy.username === undefined && proxy.password === undefined) return null
    const creds = `${proxy.username ?? ''}:${proxy.password ?? ''}`
    return `Basic ${Buffer.from(creds, 'utf8').toString('base64')}`
}

async function handshakeHttpConnect(
    sock: net.Socket,
    reader: BufferedSocketReader,
    proxy: ParsedProxy,
    destHost: string,
    destPort: number,
): Promise<void> {
    const authority = destHost.includes(':') ? `[${destHost}]:${destPort}` : `${destHost}:${destPort}`
    const lines = [
        `CONNECT ${authority} HTTP/1.1`,
        `Host: ${authority}`,
        'Proxy-Connection: Keep-Alive',
    ]
    const auth = proxyAuthHeader(proxy)
    if (auth) lines.push(`Proxy-Authorization: ${auth}`)
    lines.push('', '')
    sock.write(lines.join('\r\n'))

    const rawHead = (await reader.readUntil(Buffer.from('\r\n\r\n'))).toString('latin1')
    const statusLine = rawHead.split('\r\n')[0] || ''
    const m = statusLine.match(/^HTTP\/\d\.\d\s+(\d{3})/)
    const code = m ? Number(m[1]) : 0
    if (code < 200 || code >= 300) {
        throw new Error(`HTTP CONNECT proxy rejected tunnel (${statusLine.trim()})`)
    }
}

/**
 * Establish a tunneled TCP socket to `destHost:destPort` through any supported
 * proxy scheme (socks4, socks4a, socks5, socks5h, http, https).
 */
export async function connectViaProxy(
    proxy: ParsedProxy,
    destHost: string,
    destPort: number,
    timeoutMs = 15000,
): Promise<net.Socket> {
    const sock = await openRawConnection(proxy, timeoutMs)
    const reader = new BufferedSocketReader(sock)
    let timer: NodeJS.Timeout | undefined
    try {
        await new Promise<void>((resolve, reject) => {
            timer = setTimeout(() => reject(new Error(`proxy handshake timeout after ${timeoutMs}ms`)), timeoutMs)
            const run =
                proxy.scheme === 'socks4' || proxy.scheme === 'socks4a'
                    ? handshakeSocks4(sock, reader, proxy, destHost, destPort)
                    : proxy.scheme === 'socks5' || proxy.scheme === 'socks5h'
                        ? handshakeSocks5(sock, reader, proxy, destHost, destPort)
                        : handshakeHttpConnect(sock, reader, proxy, destHost, destPort)
            run.then(resolve, reject)
        })
        reader.detach()
        return sock
    } catch (err) {
        reader.detach()
        sock.destroy()
        throw err
    } finally {
        if (timer) clearTimeout(timer)
    }
}

/**
 * Perform an HTTP/HTTPS GET request routed through `proxy` (supports all 6
 * schemes and follows up to `maxRedirects` 3xx redirects).
 */
export async function proxiedHttpGet(
    targetUrl: string,
    proxy: ParsedProxy,
    timeoutMs = 15000,
    maxRedirects = 5,
): Promise<{ status: number; body: string; retryAfter?: string }> {
    let currentUrl = targetUrl
    for (let hop = 0; hop <= maxRedirects; hop++) {
        const u = new URL(currentUrl)
        const isHttps = u.protocol === 'https:'
        const destHost = u.hostname.replace(/^\[|\]$/g, '')
        const destPort = u.port ? Number(u.port) : isHttps ? 443 : 80

        const res = await singleProxiedGet(u, isHttps, destHost, destPort, proxy, timeoutMs)
        if (res.status >= 300 && res.status < 400 && res.location) {
            currentUrl = new URL(res.location, currentUrl).toString()
            continue
        }
        return { status: res.status, body: res.body, retryAfter: res.retryAfter }
    }
    throw new Error(`Too many redirects while fetching ${targetUrl}`)
}

async function singleProxiedGet(
    u: URL,
    isHttps: boolean,
    destHost: string,
    destPort: number,
    proxy: ParsedProxy,
    timeoutMs: number,
): Promise<{ status: number; location?: string; retryAfter?: string; body: string }> {
    // Plain HTTP target over HTTP/HTTPS proxy: send absolute-URI directly to proxy
    // (works even when proxies forbid CONNECT on port 80).
    if (!isHttps && (proxy.scheme === 'http' || proxy.scheme === 'https')) {
        const mod = proxy.scheme === 'https' ? https : http
        const headers: Record<string, string> = {
            Host: u.host,
            Accept: 'application/rdap+json',
            'User-Agent': 'whois2json/3',
            Connection: 'close',
        }
        const auth = proxyAuthHeader(proxy)
        if (auth) headers['Proxy-Authorization'] = auth

        return new Promise((resolve, reject) => {
            const req = mod.request(
                {
                    host: proxy.host,
                    port: proxy.port,
                    method: 'GET',
                    path: u.toString(),
                    headers,
                    timeout: timeoutMs,
                },
                (resp) => {
                    const chunks: Buffer[] = []
                    resp.on('data', (c: Buffer) => chunks.push(c))
                    resp.on('end', () => {
                        const loc = resp.headers.location
                        const ra = resp.headers['retry-after']
                        resolve({
                            status: resp.statusCode ?? 0,
                            location: Array.isArray(loc) ? loc[0] : loc,
                            retryAfter: Array.isArray(ra) ? ra[0] : ra,
                            body: Buffer.concat(chunks).toString('utf8'),
                        })
                    })
                    resp.on('error', reject)
                },
            )
            req.on('timeout', () => req.destroy(new Error(`proxy HTTP timeout after ${timeoutMs}ms`)))
            req.on('error', reject)
            req.end()
        })
    }

    // Tunnel via SOCKS4/4a/5/5h or HTTP(S) CONNECT, then optionally wrap in TLS.
    const tunnel = await connectViaProxy(proxy, destHost, destPort, timeoutMs)
    const transportSock: net.Socket = isHttps
        ? await new Promise<tls.TLSSocket>((resolve, reject) => {
            const s = tls.connect({
                socket: tunnel,
                servername: net.isIP(destHost) ? undefined : destHost,
            })
            const t = setTimeout(() => {
                s.destroy()
                reject(new Error(`TLS handshake timeout after ${timeoutMs}ms`))
            }, timeoutMs)
            s.once('secureConnect', () => { clearTimeout(t); resolve(s) })
            s.once('error', (e) => { clearTimeout(t); s.destroy(); reject(e) })
        })
        : tunnel

    return new Promise((resolve, reject) => {
        const req = http.request(
            {
                host: destHost,
                port: destPort,
                method: 'GET',
                path: `${u.pathname}${u.search}`,
                headers: {
                    Host: u.host,
                    Accept: 'application/rdap+json',
                    'User-Agent': 'whois2json/3',
                    Connection: 'close',
                },
                createConnection: () => transportSock,
                timeout: timeoutMs,
            },
            (resp) => {
                const chunks: Buffer[] = []
                resp.on('data', (c: Buffer) => chunks.push(c))
                resp.on('end', () => {
                    const loc = resp.headers.location
                    const ra = resp.headers['retry-after']
                    resolve({
                        status: resp.statusCode ?? 0,
                        location: Array.isArray(loc) ? loc[0] : loc,
                        retryAfter: Array.isArray(ra) ? ra[0] : ra,
                        body: Buffer.concat(chunks).toString('utf8'),
                    })
                })
                resp.on('error', reject)
            },
        )
        req.on('timeout', () => req.destroy(new Error(`proxied request timeout after ${timeoutMs}ms`)))
        req.on('error', reject)
        req.end()
    })
}
