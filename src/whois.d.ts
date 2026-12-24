declare module 'node-whois' {
    export interface WhoisServer {
      host: string;
      port?: number;
      query?: string;
      punycode?: boolean;
    }
  
    export interface ProxyOptions {
      ipaddress: string;
      port: number;
      type?: number;
    }
  
    export interface LookupOptions {
      server?: string | WhoisServer;
      proxy?: string | ProxyOptions;
      timeout?: number;
      follow?: number;
      bind?: string;
      encoding?: BufferEncoding;
      punycode?: boolean;
      verbose?: boolean;
    }
  
    export interface WhoisVerboseResult {
      server: string;
      data: string;
    }
  
    export type WhoisResult = string | WhoisVerboseResult[];
  
    export type LookupCallback = (error: Error | null, result?: WhoisResult) => void;
  
    export function lookup(addr: string, options: LookupOptions, callback: LookupCallback): void;
    export function lookup(addr: string, callback: LookupCallback): void;
  
    export const SERVERS: Record<string, WhoisServer | string | Record<string, string>>;
  }
  