import { describe, it, expect, vi, beforeEach } from 'vitest';
import { GuiClient, connectToGui } from '../src/gui.js';

// Mock the net module so we never actually open a socket
vi.mock('net', () => ({
  default: {
    createConnection: vi.fn(() => {
      const { EventEmitter } = require('events');
      const sock = new EventEmitter();
      (sock as any).write = vi.fn();
      (sock as any).destroy = vi.fn();
      // Simulate a ping response
      process.nextTick(() => {
        sock.emit('data', Buffer.from('{"status":"ok","data":"pong"}\n'));
      });
      return sock;
    }),
  },
  createConnection: vi.fn(() => {
    const { EventEmitter } = require('events');
    const sock = new EventEmitter();
    (sock as any).write = vi.fn();
    (sock as any).destroy = vi.fn();
    process.nextTick(() => {
      sock.emit('data', Buffer.from('{"status":"ok","data":"pong"}\n'));
    });
    return sock;
  }),
}));

// Mock fs for port file reading
vi.mock('fs', async () => {
  const actual = await vi.importActual('fs');
  return {
    ...actual,
    default: {
      ...actual,
      readFileSync: vi.fn((path: string) => {
        if (path.includes('gui.port')) return '18500\n';
        return (actual as any).default.readFileSync(path);
      }),
    },
    readFileSync: vi.fn((path: string) => {
      if (path.includes('gui.port')) return '18500\n';
      throw new Error('not found');
    }),
  };
});

describe('GuiClient', () => {
  it('constructs with default options', () => {
    const client = new GuiClient();
    expect(client).toBeInstanceOf(GuiClient);
    expect(client.isConnected()).toBe(false);
  });

  it('constructs with explicit host and port', () => {
    const client = new GuiClient({ host: '192.168.1.1', port: 9999 });
    expect(client).toBeInstanceOf(GuiClient);
  });

  it('stop() does not throw (no-op disconnect)', async () => {
    const client = new GuiClient({ port: 18500 });
    // Not connected yet, but stop should still be safe
    await expect(client.stop()).resolves.toBeUndefined();
  });

  it('close() does not throw', () => {
    const client = new GuiClient();
    expect(() => client.close()).not.toThrow();
  });
});

describe('connectToGui', () => {
  it('parses host:port string', async () => {
    // This will try to connect, but our mock will handle it
    const client = await connectToGui('127.0.0.1:18500');
    expect(client).toBeInstanceOf(GuiClient);
  });

  it('parses port-only string', async () => {
    const client = await connectToGui('18500');
    expect(client).toBeInstanceOf(GuiClient);
  });
});
