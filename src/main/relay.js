'use strict';

/**
 * Local loopback relay.
 *
 * Every proxy used by a profile window (and by system settings) is reached
 * through a small HTTP proxy bound to 127.0.0.1 that tunnels to the real
 * upstream proxy. Chromium then talks only to loopback.
 *
 * Why a relay instead of pointing Chromium at the proxy directly:
 *  - Chromium's SOCKS5 client cannot authenticate, so authenticated SOCKS
 *    proxies would otherwise be unusable.
 *  - The relay is a single choke point: if the upstream proxy is down, the
 *    request fails instead of silently going direct.
 *  - It handles both CONNECT (HTTPS) and absolute-form plain HTTP requests.
 */

const net = require('node:net');
const tls = require('node:tls');
const http = require('node:http');
const { EventEmitter } = require('node:events');

const DIAL_TIMEOUT_MS = 20000;
const HANDSHAKE_TIMEOUT_MS = 15000;
const MAX_HEADER_BYTES = 64 * 1024;
const MAX_CONNECTIONS = 64;

// Consecutive upstream failures before a relay is declared dead.
const DEAD_AFTER_FAILURES = 3;

const PLACEHOLDER_BODY = 'ProxMe relay: this port only tunnels traffic through the proxy.';

function withTimeout(promise, ms, message) {
  let timer = null;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

function splitHostPort(value) {
  const text = String(value || '').trim();
  if (!text) return null;
  if (text.startsWith('[')) {
    const end = text.indexOf(']');
    if (end === -1) return null;
    const host = text.slice(1, end);
    const rest = text.slice(end + 1);
    if (!rest.startsWith(':')) return null;
    return { host, port: Number(rest.slice(1)) };
  }
  const index = text.lastIndexOf(':');
  if (index === -1) return null;
  return { host: text.slice(0, index), port: Number(text.slice(index + 1)) };
}

/* -------------------------------------------------------------------- */
/* Upstream dialers                                                      */
/* -------------------------------------------------------------------- */

function isSocks(protocol) {
  return protocol === 'socks4' || protocol === 'socks5';
}

function basicAuthHeader(proxy) {
  if (!proxy.username && !proxy.password) return null;
  const token = Buffer.from(`${proxy.username || ''}:${proxy.password || ''}`, 'utf8').toString('base64');
  return `Basic ${token}`;
}

function createHttpConnectDialer(proxy) {
  const authHeader = basicAuthHeader(proxy);
  return function dialHttpConnect(host, port) {
    return withTimeout(
      new Promise((resolve, reject) => {
        const options = { host: proxy.host, port: proxy.port };
        const useTls = proxy.protocol === 'https';
        const socket = useTls
          ? tls.connect({ ...options, servername: proxy.host })
          : net.connect(options);

        let buffer = '';
        let settled = false;

        const fail = (error) => {
          if (settled) return;
          settled = true;
          socket.removeListener('data', onData);
          socket.destroy();
          reject(error instanceof Error ? error : new Error(String(error)));
        };

        const succeed = () => {
          if (settled) return;
          settled = true;
          socket.removeListener('data', onData);
          socket.setTimeout(0);
          socket.setNoDelay(true);
          resolve(socket);
        };

        const onData = (chunk) => {
          buffer += chunk.toString('latin1');
          if (buffer.length > MAX_HEADER_BYTES) return fail(new Error('proxy response headers too large'));
          const end = buffer.indexOf('\r\n\r\n');
          if (end === -1) return;
          const head = buffer.slice(0, end);
          const statusLine = head.split('\r\n')[0] || '';
          const match = /^HTTP\/1\.[01]\s+(\d{3})/i.exec(statusLine);
          if (!match) return fail(new Error('invalid response from proxy'));
          const status = Number(match[1]);
          if (status !== 200) return fail(new Error(`proxy refused tunnel (HTTP ${status})`));
          succeed();
        };

        socket.setTimeout(HANDSHAKE_TIMEOUT_MS, () => fail(new Error('proxy handshake timed out')));
        socket.once('error', (error) => fail(error));
        socket.once('close', () => fail(new Error('proxy closed the connection')));
        socket.on('data', onData);
        socket.once(useTls ? 'secureConnect' : 'connect', () => {
          const target = `${host.includes(':') ? `[${host}]` : host}:${port}`;
          let request = `CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\nProxy-Connection: keep-alive\r\n`;
          if (authHeader) request += `Proxy-Authorization: ${authHeader}\r\n`;
          socket.write(`${request}\r\n`);
        });
      }),
      DIAL_TIMEOUT_MS,
      'timed out connecting to proxy'
    );
  };
}

/**
 * Minimal buffered reader over a socket, used by the SOCKS handshakes.
 */
class ByteReader {
  constructor(socket) {
    this.socket = socket;
    this.buffer = Buffer.alloc(0);
    this.waiter = null;
    this.error = null;
    this.onData = (chunk) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this.pump();
    };
    this.onError = (error) => this.fail(error);
    this.onClose = () => this.fail(new Error('proxy closed the connection'));
    socket.on('data', this.onData);
    socket.once('error', this.onError);
    socket.once('close', this.onClose);
  }

  fail(error) {
    if (this.error) return;
    this.error = error instanceof Error ? error : new Error(String(error));
    if (this.waiter) {
      const waiter = this.waiter;
      this.waiter = null;
      waiter.reject(this.error);
    }
  }

  pump() {
    if (!this.waiter) return;
    if (this.buffer.length < this.waiter.bytes) return;
    const waiter = this.waiter;
    this.waiter = null;
    const out = this.buffer.subarray(0, waiter.bytes);
    this.buffer = this.buffer.subarray(waiter.bytes);
    waiter.resolve(out);
  }

  read(bytes) {
    if (this.error) return Promise.reject(this.error);
    if (this.buffer.length >= bytes) {
      const out = this.buffer.subarray(0, bytes);
      this.buffer = this.buffer.subarray(bytes);
      return Promise.resolve(out);
    }
    return new Promise((resolve, reject) => {
      this.waiter = { bytes, resolve, reject };
    });
  }

  detach() {
    this.socket.removeListener('data', this.onData);
    this.socket.removeListener('error', this.onError);
    this.socket.removeListener('close', this.onClose);
    return this.buffer;
  }
}

function ipv4Bytes(host) {
  const parts = host.split('.').map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null;
  return Buffer.from(parts);
}

function createSocks5Dialer(proxy) {
  return function dialSocks5(host, port) {
    return withTimeout(
      new Promise((resolve, reject) => {
        const socket = net.connect({ host: proxy.host, port: proxy.port });
        let settled = false;
        const finish = (error, value) => {
          if (settled) return;
          settled = true;
          if (error) {
            socket.destroy();
            reject(error);
          } else {
            resolve(value);
          }
        };

        socket.setTimeout(HANDSHAKE_TIMEOUT_MS, () => finish(new Error('SOCKS5 handshake timed out')));
        socket.once('error', (error) => finish(error));
        socket.once('close', () => finish(new Error('SOCKS5 proxy closed the connection')));

        socket.once('connect', async () => {
          const reader = new ByteReader(socket);
          try {
            const hasAuth = Boolean(proxy.username || proxy.password);
            // Offer no-auth plus username/password when credentials exist.
            const methods = hasAuth ? [0x00, 0x02] : [0x00];
            socket.write(Buffer.from([0x05, methods.length, ...methods]));

            const greeting = await reader.read(2);
            if (greeting[0] !== 0x05) throw new Error('proxy is not a SOCKS5 server');
            const method = greeting[1];
            if (method === 0x02) {
              const username = Buffer.from(proxy.username || '', 'utf8');
              const password = Buffer.from(proxy.password || '', 'utf8');
              const payload = Buffer.concat([
                Buffer.from([0x01, username.length]),
                username,
                Buffer.from([password.length]),
                password,
              ]);
              socket.write(payload);
              const result = await reader.read(2);
              if (result[1] !== 0x00) throw new Error('SOCKS5 authentication rejected');
            } else if (method !== 0x00) {
              throw new Error('proxy requires an unsupported authentication method');
            }

            const address = ipv4Bytes(host);
            const addressPart = address
              ? Buffer.concat([Buffer.from([0x01]), address])
              : Buffer.concat([Buffer.from([0x03, Buffer.byteLength(host)]), Buffer.from(host, 'utf8')]);
            const portPart = Buffer.alloc(2);
            portPart.writeUInt16BE(port, 0);
            socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addressPart, portPart]));

            const replyHead = await reader.read(4);
            if (replyHead[0] !== 0x05) throw new Error('invalid SOCKS5 reply');
            if (replyHead[1] !== 0x00) {
              const messages = {
                0x01: 'general SOCKS5 failure',
                0x02: 'connection not allowed by proxy rules',
                0x03: 'network unreachable',
                0x04: 'host unreachable',
                0x05: 'connection refused',
                0x06: 'TTL expired',
                0x07: 'command not supported',
                0x08: 'address type not supported',
              };
              throw new Error(messages[replyHead[1]] || `SOCKS5 connection failed (${replyHead[1]})`);
            }
            const addressType = replyHead[3];
            if (addressType === 0x01) {
              await reader.read(4 + 2);
            } else if (addressType === 0x03) {
              const length = await reader.read(1);
              await reader.read(length[0] + 2);
            } else if (addressType === 0x04) {
              await reader.read(16 + 2);
            } else {
              throw new Error('invalid SOCKS5 address type in reply');
            }

            const leftover = reader.detach();
            socket.setTimeout(0);
            socket.setNoDelay(true);
            finish(null, leftover.length ? socket : socket);
          } catch (error) {
            finish(error);
          }
        });
      }),
      DIAL_TIMEOUT_MS,
      'timed out connecting to SOCKS5 proxy'
    );
  };
}

function createSocks4Dialer(proxy) {
  const userId = proxy.username || '';
  return function dialSocks4(host, port) {
    return withTimeout(
      new Promise((resolve, reject) => {
        const socket = net.connect({ host: proxy.host, port: proxy.port });
        let settled = false;
        const reader = new ByteReader(socket);

        const finish = (error) => {
          if (settled) return;
          settled = true;
          reader.detach();
          socket.removeAllListeners('data');
          socket.removeAllListeners('error');
          socket.removeAllListeners('close');
          if (error) {
            socket.destroy();
            reject(error);
          } else {
            socket.setTimeout(0);
            socket.setNoDelay(true);
            socket.removeAllListeners('error');
            socket.on('error', () => {});
            socket.on('close', () => {});
            resolve(socket);
          }
        };

        socket.setTimeout(HANDSHAKE_TIMEOUT_MS, () => finish(new Error('SOCKS4 handshake timed out')));
        socket.once('error', (error) => finish(error));
        socket.once('close', () => finish(new Error('SOCKS4 proxy closed the connection')));

        socket.once('connect', async () => {
          try {
            const portPart = Buffer.alloc(2);
            portPart.writeUInt16BE(port, 0);
            const userPart = Buffer.concat([Buffer.from(userId, 'utf8'), Buffer.from([0x00])]);
            const ip = ipv4Bytes(host);
            let payload;
            if (ip) {
              payload = Buffer.concat([
                Buffer.from([0x04, 0x01]),
                portPart,
                ip,
                userPart,
              ]);
            } else {
              payload = Buffer.concat([
                Buffer.from([0x04, 0x01]),
                portPart,
                Buffer.from([0x00, 0x00, 0x00, 0x01]),
                userPart,
                Buffer.from(host, 'utf8'),
                Buffer.from([0x00]),
              ]);
            }
            socket.write(payload);
            const reply = await reader.read(8);
            if (reply[0] !== 0x00 && reply[0] !== 0x04) throw new Error('invalid SOCKS4 reply');
            if (reply[1] !== 0x5a) throw new Error('SOCKS4 proxy rejected the connection');
            finish(null);
          } catch (error) {
            finish(error);
          }
        });
      }),
      DIAL_TIMEOUT_MS,
      'timed out connecting to SOCKS4 proxy'
    );
  };
}

function createDialer(proxy) {
  if (proxy.protocol === 'socks4') return createSocks4Dialer(proxy);
  if (proxy.protocol === 'socks5') return createSocks5Dialer(proxy);
  return createHttpConnectDialer(proxy);
}

/* -------------------------------------------------------------------- */
/* Relay server                                                          */
/* -------------------------------------------------------------------- */

class Relay extends EventEmitter {
  constructor(proxy) {
    super();
    this.proxy = proxy;
    this.server = null;
    this.port = 0;
    this.connections = new Set();
    this.closed = false;
    this.dead = false;
    this.failures = 0;
    this.dial = createDialer(proxy);
  }

  /**
   * A dead relay stops everything: in-flight sockets are destroyed and new
   * requests are refused. A proxy that went away can therefore never leave a
   * window talking to the network some other way.
   */
  markDead() {
    if (this.dead) return;
    this.dead = true;
    for (const socket of this.connections) socket.destroy();
    this.connections.clear();
    this.emit('dead');
  }

  noteDialSuccess() {
    this.failures = 0;
  }

  noteDialFailure() {
    if (this.dead) return;
    this.failures += 1;
    if (this.failures >= DEAD_AFTER_FAILURES) this.markDead();
  }

  static start(proxy) {
    const relay = new Relay(proxy);
    return relay.listen().then(() => relay);
  }

  listen() {
    return new Promise((resolve, reject) => {
      const server = http.createServer((req, res) => this.handleRequest(req, res));
      server.on('connect', (req, socket, head) => this.handleConnect(req, socket, head));
      server.on('clientError', (error, socket) => {
        if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
        socket.destroy();
      });
      server.on('error', (error) => reject(error));
      server.listen(0, '127.0.0.1', () => {
        const address = server.address();
        this.server = server;
        this.port = typeof address === 'object' && address ? address.port : 0;
        resolve();
      });
    });
  }

  track(socket) {
    if (this.connections.size >= MAX_CONNECTIONS) {
      socket.destroy();
      return false;
    }
    this.connections.add(socket);
    socket.once('close', () => this.connections.delete(socket));
    return true;
  }

  reject(clientSocket, status = 502, message = 'Bad Gateway') {
    if (!clientSocket.writable) return;
    clientSocket.end(`HTTP/1.1 ${status} ${message}\r\nContent-Type: text/plain\r\nContent-Length: ${message.length}\r\nConnection: close\r\n\r\n${message}`);
  }

  handleConnect(req, clientSocket, head) {
    if (this.closed || this.dead) return this.reject(clientSocket, 503, 'Service Unavailable');
    if (!this.track(clientSocket)) return;
    const target = splitHostPort(req.url);
    if (!target || !target.host || !Number.isInteger(target.port) || target.port < 1) {
      return this.reject(clientSocket, 400, 'Bad Request');
    }

    clientSocket.setNoDelay(true);
    this.dial(target.host, target.port)
      .then((upstream) => {
        this.noteDialSuccess();
        if (clientSocket.destroyed || this.closed || this.dead) {
          upstream.destroy();
          return;
        }
        if (!clientSocket.writable) {
          upstream.destroy();
          return;
        }
        clientSocket.write('HTTP/1.1 200 Connection Established\r\nProxy-Agent: ProxMe\r\n\r\n');
        if (head && head.length) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
        const cleanup = () => {
          upstream.destroy();
          clientSocket.destroy();
        };
        upstream.once('error', cleanup);
        upstream.once('close', cleanup);
        clientSocket.once('error', cleanup);
        clientSocket.once('close', cleanup);
      })
      .catch(() => {
        this.noteDialFailure();
        this.reject(clientSocket, 502, 'Bad Gateway');
      });
  }

  handleRequest(req, res) {
    // Chrome sends plain HTTP through the proxy in absolute form. Anything else
    // (e.g. a local probe) gets a small informational reply.
    if (!req.url || !/^https?:\/\//i.test(req.url)) {
      res.writeHead(200, { 'content-type': 'text/plain', connection: 'close' });
      res.end(PLACEHOLDER_BODY);
      return;
    }
    if (this.closed || this.dead) {
      res.writeHead(503, { connection: 'close' });
      res.end(PLACEHOLDER_BODY);
      return;
    }

    let target;
    try {
      target = new URL(req.url);
    } catch {
      res.writeHead(400, { connection: 'close' });
      res.end('Bad Request');
      return;
    }
    if (target.protocol !== 'http:') {
      res.writeHead(400, { connection: 'close' });
      res.end('Only HTTP requests and HTTPS tunnels are relayed');
      return;
    }

    const socketBridge = { socket: null };
    const host = target.hostname;
    const port = Number(target.port || 80);

    this.dial(host, port)
      .then((socket) => {
        this.noteDialSuccess();
        socketBridge.socket = socket;
        if (res.socket?.destroyed || this.dead) {
          socket.destroy();
          return;
        }
        const agent = new http.Agent({ keepAlive: false });
        agent.createConnection = () => socket;

        const headers = { ...req.headers, host: target.host };
        delete headers['proxy-connection'];
        delete headers['proxy-authorization'];
        headers.connection = 'close';

        const upstreamRequest = http.request({
          host,
          port,
          method: req.method,
          path: `${target.pathname}${target.search}`,
          headers,
          agent,
        });

        upstreamRequest.on('response', (upstreamResponse) => {
          upstreamResponse.on('error', () => res.destroy());
          if (res.headersSent) {
            upstreamResponse.destroy();
            return;
          }
          const responseHeaders = { ...upstreamResponse.headers, connection: 'close' };
          res.writeHead(upstreamResponse.statusCode || 502, responseHeaders);
          upstreamResponse.pipe(res);
        });
        upstreamRequest.on('error', () => {
          if (!res.headersSent) res.writeHead(502, { connection: 'close' });
          res.end();
        });
        req.on('aborted', () => upstreamRequest.destroy());
        req.pipe(upstreamRequest);
      })
      .catch(() => {
        this.noteDialFailure();
        if (!res.headersSent) {
          res.writeHead(502, { connection: 'close' });
          res.end(PLACEHOLDER_BODY);
        } else {
          res.end();
        }
      });
  }

  close() {
    if (this.closed) return Promise.resolve();
    this.closed = true;
    for (const socket of this.connections) socket.destroy();
    this.connections.clear();
    return new Promise((resolve) => {
      if (!this.server) return resolve();
      this.server.close(() => resolve());
      this.server = null;
    });
  }
}

/**
 * Holds the relays that are currently in use. A relay is kept alive while at
 * least one window (or the system proxy) references it.
 */
class RelayPool {
  constructor() {
    this.entries = new Map();
  }

  async acquire(key, proxy) {
    const identity = `${proxy.protocol}|${proxy.host}|${proxy.port}|${proxy.username || ''}|${proxy.password || ''}`;
    const existing = this.entries.get(key);
    if (existing && existing.identity === identity && !existing.relay.dead) {
      existing.refs += 1;
      return existing.relay;
    }
    if (existing) {
      existing.refs -= 1;
      if (existing.refs <= 0) {
        this.entries.delete(key);
        await existing.relay.close();
      }
    }
    const relay = await Relay.start(proxy);
    // A relay that dies must not be handed out again; the next acquire
    // starts a fresh one, and a profile window is closed when it dies.
    relay.once('dead', () => {
      const entry = this.entries.get(key);
      if (entry && entry.relay === relay) this.entries.delete(key);
    });
    this.entries.set(key, { relay, identity, refs: 1 });
    return relay;
  }

  async release(key) {
    const entry = this.entries.get(key);
    if (!entry) return;
    entry.refs -= 1;
    if (entry.refs > 0) return;
    this.entries.delete(key);
    await entry.relay.close();
  }

  has(key) {
    return this.entries.has(key);
  }

  get(key) {
    return this.entries.get(key)?.relay || null;
  }

  list() {
    return [...this.entries.entries()].map(([key, entry]) => ({
      key,
      proxy: entry.relay.proxy,
      port: entry.relay.port,
      refs: entry.refs,
    }));
  }

  async closeAll() {
    const entries = [...this.entries.values()];
    this.entries.clear();
    await Promise.allSettled(entries.map((entry) => entry.relay.close()));
  }
}

module.exports = { Relay, RelayPool, createDialer, splitHostPort };
