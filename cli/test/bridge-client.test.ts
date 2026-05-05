import { describe, test, expect, beforeEach, afterEach } from 'vitest';
import { MockBridgeClient } from '../src/__mocks__/bridge';

describe('MockBridgeClient', () => {
  let client: MockBridgeClient;

  beforeEach(() => {
    client = new MockBridgeClient();
  });

  afterEach(async () => {
    if (client.isConnected()) {
      await client.stop();
    }
  });

  test('start sets connected state', async () => {
    expect(client.isConnected()).toBe(false);
    await client.start();
    expect(client.isConnected()).toBe(true);
  });

  test('stop clears connected state', async () => {
    await client.start();
    await client.stop();
    expect(client.isConnected()).toBe(false);
  });

  test('sendCommand returns error when not connected', async () => {
    const result = await client.sendCommand({ action: 'summary' });
    expect(result.status).toBe('error');
    expect(result.error).toContain('not connected');
  });

  test('sendCommand returns ok for valid action', async () => {
    await client.start();
    const result = await client.sendCommand({ action: 'summary' });
    expect(result.status).toBe('ok');
    expect(result.data).toBeDefined();
  });

  test('sendCommand returns error for unknown action', async () => {
    await client.start();
    const result = await client.sendCommand({ action: 'invalid-action' });
    expect(result.status).toBe('error');
    expect(result.error).toContain('Unknown action');
  });

  test('sendCommand passes params through', async () => {
    await client.start();
    const result = await client.sendCommand({ action: 'decompile', target: 'main' });
    expect(result.status).toBe('ok');
    expect((result.data as Record<string, unknown>).target).toBe('main');
  });

  test('ping and shutdown are valid actions', async () => {
    await client.start();
    const ping = await client.sendCommand({ action: 'ping' });
    expect(ping.status).toBe('ok');
    const shutdown = await client.sendCommand({ action: 'shutdown' });
    expect(shutdown.status).toBe('ok');
  });
});
