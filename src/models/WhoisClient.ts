import debug from 'debug'
import * as net from 'net';
// import punycode from 'punycode';
import { SocksClient, SocksClientOptions } from 'socks';

const dbg = debug('_WhoisClient')
// dbg.enabled = dbg.enabled || typeof jest !== 'undefined'



/** -------------------------------------------------------------------------
 *  Type Definitions
 *  --------------------------------------------------------------------- */
export interface ProxyConfig {
  ipaddress: string;
  port: number;
  /** SOCKS version (4 or 5). Default = 5 */
  type?: 4 | 5;
}

export interface WhoisServer {
  host: string;
  port?: number;           // default 43
  query?: string;          // default "DOMAIN $addr\r\n"
  // punycode?: boolean;      // disable IDN toASCII if false
}

export interface LookupResult {
  server: string;
  data: string;
}

export interface LookupOptions {
  follow: number;          // referral hops (default 2)
  timeout: number;         // ms (default 60000)
  proxy?: string | ProxyConfig;
  encoding?: BufferEncoding;
  // punycode?: boolean;      // default true
  verbose?: boolean;       // include hop trace
  bind?: string;           // localAddress
}

const DEFAULT_OPTS: LookupOptions = {
  follow: 2,
  timeout: 60_000,
  // punycode: true,
};

const clean = (s: string) => s.replace(/^[:\s]+/, '').replace(/^https?:[:\/]+/, '') || s;

/** -------------------------------------------------------------------------
 *  WhoisClient
 *  --------------------------------------------------------------------- */
export class WhoisClient {
  constructor(private defaults: Partial<LookupOptions> = {}) {
    dbg('WhoisClient constructor')
  }

  /**
   * Perform a WHOIS lookup.
   * @param addr   domain name (IDN OK)
   * @param server WHOIS server (host string or full config) — *mandatory*
   * @param opts   optional settings
   */
  async lookup(
    addr: string,
    server: string | WhoisServer,
    opts: Partial<LookupOptions> = {},
  ): Promise<LookupResult[]> {
    dbg(`lookup(${addr}, ${typeof server === 'string' ? server : JSON.stringify(server)}, ${JSON.stringify(opts)})`)
    if (!server) throw new Error('Server parameter is required');
    if (addr === '__proto__') throw new Error('__proto__ is not allowed');

    const options: LookupOptions = { ...DEFAULT_OPTS, ...this.defaults, ...opts } as LookupOptions;
    const srv = this.#buildServer(typeof server === 'string' ? { host: server } : server);
    const proxy = this.#buildProxy(options.proxy);
    dbg(`options: ${JSON.stringify(options)}`)
    if (proxy) dbg(`proxy: ${JSON.stringify(proxy)}`)

    const socket = proxy
      ? await this.#connectViaProxy(srv, proxy, options.timeout)
      : await this.#connectDirect(srv, options);

    try {
      const data = await this.#queryServer(socket, srv, addr, options);
      const referral = options.follow > 0 ? this.#parseReferral(data) : undefined;

      if (referral && referral !== srv.host) {
        const next = await this.lookup(addr, clean(referral), {
          ...options,
          follow: options.follow - 1,
        });
        return options.verbose
          ? [{ server: srv.host, data }, ...(next as LookupResult[])]
          : next;
      }
      dbg(`returning: ${JSON.stringify({ server: srv.host, data })}`)
      return [{ server: srv.host, data }];
    } finally {
      socket.destroy();
    }
  }

  /* --------------------------------------------------------------------- */
  #buildProxy(proxy?: string | ProxyConfig): ProxyConfig | undefined {
    if (!proxy) return undefined;
    if (typeof proxy === 'string') {
      const [ipaddress, port] = proxy.split(':');
      return { ipaddress, port: Number(port), type: 5 };
    }
    return { type: 5, ...proxy };
  }

  #buildServer(s: WhoisServer): WhoisServer {
    return { port: 43, query: '$addr\r\n', ...s };
  }

  #parseReferral(text: string): string | undefined {
    const m = text
      .replace(/\r/g, '')
      .match(
        /(ReferralServer|Registrar Whois|Whois Server|WHOIS Server|Registrar WHOIS Server|refer):[^\S\n]*((?:r?whois|https?):\/\/)?([0-9A-Za-z.\-_]*)/,
      );
    return m?.[3];
  }

  /** direct TCP */
  #connectDirect(server: WhoisServer, opts: LookupOptions): Promise<net.Socket> {
    const netOpts: net.TcpNetConnectOpts = {
      host: server.host,
      port: server.port ?? 43,
      localAddress: opts.bind,
    };
    
    return new Promise((resolve, reject) => {
      dbg(`#connectDirect(${JSON.stringify(netOpts)})`)
      // Store the socket in a variable before using it
      const sock = net.createConnection(netOpts);
      
      // Set up the connection callback
      sock.on('connect', () => resolve(sock));
      
      // Set up the error handler
      sock.on('error', reject);
    });
  }

  /** via SOCKS proxy */
  async #connectViaProxy(server: WhoisServer, proxy: ProxyConfig, timeout: number): Promise<net.Socket> {
    dbg(`#connectViaProxy(${JSON.stringify(server)}, ${JSON.stringify(proxy)}, ${timeout})`)
    const info = await SocksClient.createConnection({
      command: 'connect',
      destination: { host: server.host, port: server.port ?? 43 },
      proxy,
      timeout,
    } as SocksClientOptions);
    dbg(`#connectViaProxy(${JSON.stringify(info)})`)
    return info.socket;
  }

  #queryServer(
    socket: net.Socket,
    server: WhoisServer,
    addr: string,
    opts: LookupOptions,
  ): Promise<string> {
    return new Promise((resolve, reject) => {
      dbg(`#queryServer(${JSON.stringify(socket)}, ${JSON.stringify(server)}, ${addr}, ${JSON.stringify(opts)})`)
      let data = '';
      if (opts.encoding) socket.setEncoding(opts.encoding);
      socket.setTimeout(opts.timeout, () => {
        dbg('timeout')
        socket.destroy();
        reject(new Error('timeout'));
      });

      // const idn = opts.punycode === false ? addr : punycode.toASCII(addr);
      socket.write((server.query ?? '$addr\r\n').replace('$addr', addr));

      socket.on('data', chunk => (data += chunk.toString()));
      socket.once('error', reject);
      socket.once('close', () => resolve(data));
    });
  }
}

export default WhoisClient;
