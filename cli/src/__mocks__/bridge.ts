import { EventEmitter } from 'events';

export interface BridgeResponse {
  status: string;
  data?: unknown;
  error?: string;
}

const VALID_ACTIONS = [
  'summary', 'function_list', 'decompile', 'disassemble',
  'strings_list', 'symbol_list', 'xref_to', 'xref_from',
  'memory_map', 'memory_read', 'imports_list', 'exports_list',
  'type_list', 'type_get', 'comment_list',
  'graph_callers', 'graph_callees',
];

export class MockBridgeClient extends EventEmitter {
  private connected = false;

  async start(): Promise<void> {
    this.connected = true;
    this.emit('connected');
  }

  async stop(): Promise<void> {
    this.connected = false;
    this.emit('disconnected');
  }

  async sendCommand(cmd: Record<string, unknown>): Promise<BridgeResponse> {
    if (!this.connected) {
      return { status: 'error', error: 'Bridge not connected' };
    }

    const action = cmd.action as string;
    if (!VALID_ACTIONS.includes(action) && action !== 'ping' && action !== 'shutdown') {
      return { status: 'error', error: `Unknown action: ${action}` };
    }

    return {
      status: 'ok',
      data: { action, ...cmd },
    };
  }

  isConnected(): boolean {
    return this.connected;
  }
}
