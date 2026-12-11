import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import { MockBridgeClient } from '../src/__mocks__/bridge.js';
import * as cmds from '../src/commands.js';

// These tests assert that each P1 command function translates into exactly the
// wire {action, ...} request documented in cli/bridge/README.md. The mock bridge
// echoes the request back as `data`, and we capture the JSON the command prints.

function makeBridge() {
  const bridge = new MockBridgeClient();
  return bridge as unknown as import('../src/bridge.js').BridgeClient & MockBridgeClient;
}

let logSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
});

afterEach(() => {
  logSpy.mockRestore();
});

function lastRequest(): any {
  const lastCall = logSpy.mock.calls.at(-1)?.[0] as string;
  return JSON.parse(lastCall).data;
}

describe('P1 commands wire protocol', () => {
  test('search-functions sends function_search', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFunctionSearch(bridge, 'init', { limit: 50, caseSensitive: true, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('function_search');
    expect(req.query).toBe('init');
    expect(req.limit).toBe(50);
    expect(req.case_sensitive).toBe(true);
  });

  test('variables sends function_variables', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFunctionVariables(bridge, 'main', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('function_variables');
    expect(req.function).toBe('main');
  });

  test('set-prototype sends function_set_prototype', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFunctionSetPrototype(bridge, 'main', 'int main(int argc)', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('function_set_prototype');
    expect(req.target).toBe('main');
    expect(req.prototype).toBe('int main(int argc)');
  });

  test('rename-variable sends variable_rename', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVariableRename(bridge, 'main', 'iVar1', 'count', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('variable_rename');
    expect(req.function).toBe('main');
    expect(req.old_name).toBe('iVar1');
    expect(req.new_name).toBe('count');
  });

  test('create-label sends label_create', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdLabelCreate(bridge, '0x1000', 'entry', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('label_create');
    expect(req.address).toBe('0x1000');
    expect(req.name).toBe('entry');
  });

  test('rename-label sends label_rename', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdLabelRename(bridge, '0x1000', 'old', 'new', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('label_rename');
    expect(req.old_name).toBe('old');
    expect(req.new_name).toBe('new');
  });

  test('delete-label sends label_delete', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdLabelDelete(bridge, '0x1000', 'dead', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('label_delete');
    expect(req.name).toBe('dead');
  });

  test('rename-data sends data_rename', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDataRename(bridge, '0x2000', 'g_config', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('data_rename');
    expect(req.address).toBe('0x2000');
    expect(req.new_name).toBe('g_config');
  });

  test('struct-add-field sends type_struct_add_field with offset omitted', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdStructAddField(bridge, 'MyStruct', 'field0', 'int', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('type_struct_add_field');
    expect(req.name).toBe('MyStruct');
    expect(req.field_name).toBe('field0');
    expect(req.field_type).toBe('int');
    expect(req.offset).toBeUndefined();
  });

  test('struct-add-field includes offset when provided', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdStructAddField(bridge, 'MyStruct', 'field1', 'char', { offset: 8, format: 'json' });
    const req = lastRequest();
    expect(req.offset).toBe(8);
  });
});
