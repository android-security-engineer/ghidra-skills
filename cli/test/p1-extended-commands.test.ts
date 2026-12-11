import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import { MockBridgeClient } from '../src/__mocks__/bridge.js';
import * as cmds from '../src/commands.js';

// Wire-protocol assertions for the extended Phase 1 (cont.) + Phase 2/3/4 commands.
// The mock bridge echoes the request back as `data`; we capture printed JSON.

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

describe('extended enumeration / read commands', () => {
  test('pcode sends function_pcode', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFunctionPcode(bridge, 'main', { limit: 500, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('function_pcode');
    expect(req.function).toBe('main');
    expect(req.limit).toBe(500);
  });

  test('namespaces sends list_namespaces', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdListNamespaces(bridge, { limit: 100, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('list_namespaces');
    expect(req.limit).toBe(100);
  });

  test('classes sends list_classes', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdListClasses(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('list_classes');
  });

  test('globals sends list_globals with filter', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdListGlobals(bridge, { limit: 20, filter: 'g_', format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('list_globals');
    expect(req.filter).toBe('g_');
    expect(req.limit).toBe(20);
  });

  test('data-items sends list_data_items', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdListDataItems(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('list_data_items');
  });

  test('struct-layout sends struct_layout', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdStructLayout(bridge, 'MyStruct', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('struct_layout');
    expect(req.name).toBe('MyStruct');
  });

  test('type-size sends type_size', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdTypeSize(bridge, 'int', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('type_size');
    expect(req.name).toBe('int');
  });

  test('enum-values sends enum_values', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdEnumValues(bridge, 'Color', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('enum_values');
    expect(req.name).toBe('Color');
  });

  test('metadata sends metadata', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdMetadata(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('metadata');
  });

  test('entry-points sends entry_points', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdEntryPoints(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('entry_points');
  });

  test('function-count sends function_count', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFunctionCount(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('function_count');
  });

  test('bookmarks sends bookmark_list', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdBookmarkList(bridge, { limit: 50, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('bookmark_list');
    expect(req.limit).toBe(50);
  });
});

describe('security analysis commands', () => {
  test('detect-crypto sends detect_crypto_constants', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDetectCryptoConstants(bridge, { limit: 200, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('detect_crypto_constants');
    expect(req.limit).toBe(200);
  });

  test('detect-malware sends detect_malware_behaviors', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDetectMalwareBehaviors(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('detect_malware_behaviors');
  });

  test('anti-analysis sends find_anti_analysis_techniques', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindAntiAnalysis(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('find_anti_analysis_techniques');
  });

  test('extract-iocs sends extract_iocs_with_context', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdExtractIocs(bridge, { limit: 500, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('extract_iocs_with_context');
    expect(req.limit).toBe(500);
  });
});

describe('write: variable typing / function attrs / struct & type edits', () => {
  test('set-variable-type sends variable_set_type', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVariableSetType(bridge, 'main', 'iVar1', 'uint', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('variable_set_type');
    expect(req.function).toBe('main');
    expect(req.variable_name).toBe('iVar1');
    expect(req.new_type).toBe('uint');
  });

  test('set-no-return sends function_set_no_return (default true)', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFunctionSetNoReturn(bridge, 'abort', { noReturn: true, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('function_set_no_return');
    expect(req.target).toBe('abort');
    expect(req.no_return).toBe(true);
  });

  test('set-no-return can clear the flag', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFunctionSetNoReturn(bridge, 'abort', { noReturn: false, format: 'json' });
    expect(lastRequest().no_return).toBe(false);
  });

  test('rename-or-label sends rename_or_label', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdRenameOrLabel(bridge, '0x1000', 'handler', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('rename_or_label');
    expect(req.address).toBe('0x1000');
    expect(req.new_name).toBe('handler');
  });

  test('struct-modify-field sends struct_modify_field', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdStructModifyField(bridge, 'S', 'offset:4', { newType: 'char', newName: 'tag', format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('struct_modify_field');
    expect(req.name).toBe('S');
    expect(req.field_name).toBe('offset:4');
    expect(req.new_type).toBe('char');
    expect(req.new_name).toBe('tag');
  });

  test('struct-remove-field sends struct_remove_field', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdStructRemoveField(bridge, 'S', 'field0', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('struct_remove_field');
    expect(req.field_name).toBe('field0');
  });

  test('struct-resize sends struct_resize', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdStructResize(bridge, 'S', 32, { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('struct_resize');
    expect(req.new_size).toBe(32);
  });

  test('define-union sends type_create_union', async () => {
    const bridge = makeBridge();
    await bridge.start();
    const fields = [{ name: 'a', type: 'int' }, { name: 'b', type: 'float' }];
    await cmds.cmdTypeCreateUnion(bridge, 'U', fields, { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('type_create_union');
    expect(req.name).toBe('U');
    expect(req.fields).toEqual(fields);
  });

  test('define-array sends type_create_array', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdTypeCreateArray(bridge, 'int', 16, { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('type_create_array');
    expect(req.base_type).toBe('int');
    expect(req.length).toBe(16);
  });

  test('define-pointer sends type_create_pointer', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdTypeCreatePointer(bridge, 'char', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('type_create_pointer');
    expect(req.base_type).toBe('char');
  });

  test('delete-type sends type_delete', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdTypeDelete(bridge, 'OldType', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('type_delete');
    expect(req.name).toBe('OldType');
  });

  test('apply-type sends type_apply (clear default true)', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdTypeApply(bridge, '0x3000', 'MyStruct', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('type_apply');
    expect(req.address).toBe('0x3000');
    expect(req.type_name).toBe('MyStruct');
    expect(req.clear_existing).toBe(true);
  });

  test('apply-type honors --no-clear', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdTypeApply(bridge, '0x3000', 'MyStruct', { clearExisting: false, format: 'json' });
    expect(lastRequest().clear_existing).toBe(false);
  });

  test('set-bookmark sends bookmark_set', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdBookmarkSet(bridge, '0x4000', { category: 'Analysis', comment: 'check', format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('bookmark_set');
    expect(req.address).toBe('0x4000');
    expect(req.category).toBe('Analysis');
    expect(req.comment).toBe('check');
  });
});

describe('analysis lifecycle', () => {
  test('analyze sends run_analysis (force false)', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdRunAnalysis(bridge, { force: false, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('run_analysis');
    expect(req.force).toBe(false);
  });

  test('analyze honors --force', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdRunAnalysis(bridge, { force: true, format: 'json' });
    expect(lastRequest().force).toBe(true);
  });
});

describe('batch operations', () => {
  test('batch-decompile sends batch_decompile', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdBatchDecompile(bridge, ['main', '0x1000'], { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('batch_decompile');
    expect(req.targets).toEqual(['main', '0x1000']);
  });

  test('batch-set-comments sends batch_set_comments', async () => {
    const bridge = makeBridge();
    await bridge.start();
    const items = [{ address: '0x1000', comment_type: 'eol', text: 'hi' }];
    await cmds.cmdBatchSetComments(bridge, items, { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('batch_set_comments');
    expect(req.items).toEqual(items);
  });

  test('batch-rename-variables sends batch_rename_variables', async () => {
    const bridge = makeBridge();
    await bridge.start();
    const renames = [{ old_name: 'iVar1', new_name: 'count' }];
    await cmds.cmdBatchRenameVariables(bridge, 'main', renames, { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('batch_rename_variables');
    expect(req.function).toBe('main');
    expect(req.renames).toEqual(renames);
  });

  test('batch-create-labels sends batch_create_labels', async () => {
    const bridge = makeBridge();
    await bridge.start();
    const labels = [{ address: '0x1000', name: 'entry' }];
    await cmds.cmdBatchCreateLabels(bridge, labels, { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('batch_create_labels');
    expect(req.labels).toEqual(labels);
  });
});

describe('structural / similarity / emulation / utility', () => {
  test('call-graph sends analyze_call_graph', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdAnalyzeCallGraph(bridge, { limit: 100, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('analyze_call_graph');
    expect(req.limit).toBe(100);
  });

  test('dead-code sends find_dead_code', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindDeadCode(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('find_dead_code');
  });

  test('code-gaps sends find_code_gaps with min_gap', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindCodeGaps(bridge, { minGap: 4, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('find_code_gaps');
    expect(req.min_gap).toBe(4);
  });

  test('next-undefined sends find_next_undefined_function', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindNextUndefinedFunction(bridge, { start: '0x1000', format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('find_next_undefined_function');
    expect(req.start).toBe('0x1000');
  });

  test('diff-functions sends diff_functions', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDiffFunctions(bridge, 'main', 'init', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('diff_functions');
    expect(req.a).toBe('main');
    expect(req.b).toBe('init');
  });

  test('similar-functions sends find_similar_functions', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindSimilarFunctions(bridge, 'main', { threshold: 0.9, limit: 10, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('find_similar_functions');
    expect(req.target).toBe('main');
    expect(req.threshold).toBe(0.9);
    expect(req.limit).toBe(10);
  });

  test('emulate sends emulate_function with setup', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdEmulateFunction(bridge, '0x1000', {
      stop: '0x1010',
      maxSteps: 500,
      registers: { RDI: '0x10' },
      readRegisters: ['RAX'],
      format: 'json',
    });
    const req = lastRequest();
    expect(req.action).toBe('emulate_function');
    expect(req.start).toBe('0x1000');
    expect(req.stop).toBe('0x1010');
    expect(req.max_steps).toBe(500);
    expect(req.registers).toEqual({ RDI: '0x10' });
    expect(req.read_registers).toEqual(['RAX']);
  });

  test('convert-number sends convert_number', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdConvertNumber(bridge, '0xff', { bits: 8, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('convert_number');
    expect(req.value).toBe('0xff');
    expect(req.bits).toBe(8);
  });
});

describe('function tags / bookmark deletion', () => {
  test('function-tags sends function_tags', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdListFunctionTags(bridge, 'main', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('function_tags');
    expect(req.function).toBe('main');
  });

  test('add-function-tag sends add_function_tag', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdAddFunctionTag(bridge, 'main', 'CRYPTO', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('add_function_tag');
    expect(req.function).toBe('main');
    expect(req.tag).toBe('CRYPTO');
  });

  test('remove-function-tag sends remove_function_tag', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdRemoveFunctionTag(bridge, 'main', 'CRYPTO', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('remove_function_tag');
    expect(req.tag).toBe('CRYPTO');
  });

  test('delete-bookmark sends delete_bookmark with category', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDeleteBookmark(bridge, '0x1000', { category: 'Analysis', format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('delete_bookmark');
    expect(req.address).toBe('0x1000');
    expect(req.category).toBe('Analysis');
  });
});

describe('patching / code manipulation', () => {
  test('patch-bytes sends patch_bytes', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdPatchBytes(bridge, '0x1000', '90 90', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('patch_bytes');
    expect(req.address).toBe('0x1000');
    expect(req.bytes).toBe('90 90');
  });

  test('assemble sends assemble', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdAssemble(bridge, '0x1000', 'MOV EAX,0x1', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('assemble');
    expect(req.address).toBe('0x1000');
    expect(req.instruction).toBe('MOV EAX,0x1');
  });

  test('disassemble-at sends disassemble_at', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDisassembleAt(bridge, '0x1000', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('disassemble_at');
    expect(req.address).toBe('0x1000');
  });

  test('clear-code sends clear_code with length', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdClearCode(bridge, '0x1000', { length: 8, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('clear_code');
    expect(req.length).toBe(8);
  });

  test('set-equate sends set_equate', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdSetEquate(bridge, '0x1000', 'O_RDONLY', 0, { opIndex: 1, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('set_equate');
    expect(req.name).toBe('O_RDONLY');
    expect(req.value).toBe(0);
    expect(req.op_index).toBe(1);
  });

  test('get-data sends get_data', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdGetData(bridge, '0x2000', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('get_data');
    expect(req.address).toBe('0x2000');
  });
});

describe('Android / JNI analysis + stack strings', () => {
  test('jni-functions sends find_jni_functions with limit', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindJniFunctions(bridge, { limit: 100, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('find_jni_functions');
    expect(req.limit).toBe(100);
  });

  test('register-natives sends find_register_natives', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindRegisterNatives(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('find_register_natives');
  });

  test('stack-strings sends find_stack_strings with min_length', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindStackStrings(bridge, { limit: 50, minLength: 6, format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('find_stack_strings');
    expect(req.limit).toBe(50);
    expect(req.min_length).toBe(6);
  });
});

describe('Phase 8c — deeper vendor integration commands', () => {
  test('dataflow sends analyze_dataflow', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdAnalyzeDataflow(bridge, 'main', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('analyze_dataflow');
    expect(req.target).toBe('main');
  });

  test('language-metadata sends get_language_metadata', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdGetLanguageMetadata(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('get_language_metadata');
  });

  test('find-by-string sends find_functions_by_string', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindFunctionsByString(bridge, 'password', { format: 'json', limit: 20 });
    const req = lastRequest();
    expect(req.action).toBe('find_functions_by_string');
    expect(req.query).toBe('password');
    expect(req.limit).toBe(20);
  });

  test('search-by-tag sends search_functions_by_tag', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdSearchFunctionsByTag(bridge, 'CRYPTO', { format: 'json', limit: 50 });
    const req = lastRequest();
    expect(req.action).toBe('search_functions_by_tag');
    expect(req.tag).toBe('CRYPTO');
  });

  test('full-call-graph sends get_full_call_graph', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdGetFullCallGraph(bridge, { format: 'json', limit: 200 });
    const req = lastRequest();
    expect(req.action).toBe('get_full_call_graph');
    expect(req.limit).toBe(200);
  });

  test('fn-call-graph sends get_function_call_graph', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdGetFunctionCallGraph(bridge, 'main', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('get_function_call_graph');
    expect(req.target).toBe('main');
  });

  test('api-chains sends analyze_api_call_chains', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdAnalyzeApiCallChains(bridge, 'malloc', { format: 'json', limit: 30 });
    const req = lastRequest();
    expect(req.action).toBe('analyze_api_call_chains');
    expect(req.api).toBe('malloc');
    expect(req.limit).toBe(30);
  });

  test('audit-global sends audit_global', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdAuditGlobal(bridge, '0x402000', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('audit_global');
    expect(req.address).toBe('0x402000');
  });

  test('data-by-xrefs sends list_data_items_by_xrefs', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdListDataItemsByXrefs(bridge, { format: 'json', limit: 25, minRefs: 2 });
    const req = lastRequest();
    expect(req.action).toBe('list_data_items_by_xrefs');
    expect(req.limit).toBe(25);
    expect(req.min_refs).toBe(2);
  });
});

describe('Phase 8d — final vendor integration commands', () => {
  test('analyze-region sends analyze_data_region', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdAnalyzeDataRegion(bridge, '0x402000', { format: 'json', length: 256 });
    const req = lastRequest();
    expect(req.action).toBe('analyze_data_region');
    expect(req.address).toBe('0x402000');
    expect(req.length).toBe(256);
  });

  test('struct-field-usage sends analyze_struct_field_usage', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdAnalyzeStructFieldUsage(bridge, 'MyStruct', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('analyze_struct_field_usage');
    expect(req.name).toBe('MyStruct');
  });

  test('classify-data sends apply_data_classification', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdApplyDataClassification(bridge, '0x403000', { format: 'json', length: 64 });
    const req = lastRequest();
    expect(req.action).toBe('apply_data_classification');
    expect(req.address).toBe('0x403000');
  });

  test('find-undocumented sends find_undocumented_by_string', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindUndocumentedByString(bridge, 'error', { format: 'json', limit: 25 });
    const req = lastRequest();
    expect(req.action).toBe('find_undocumented_by_string');
    expect(req.query).toBe('error');
    expect(req.limit).toBe(25);
  });

  test('bulk-hashes sends get_bulk_function_hashes', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdGetBulkFunctionHashes(bridge, '["main","decrypt"]', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('get_bulk_function_hashes');
    expect(req.targets).toEqual(['main', 'decrypt']);
  });

  test('bulk-xrefs sends get_bulk_xrefs', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdGetBulkXrefs(bridge, '["0x401000"]', { format: 'json', limit: 20 });
    const req = lastRequest();
    expect(req.action).toBe('get_bulk_xrefs');
    expect(req.addresses).toEqual(['0x401000']);
    expect(req.limit).toBe(20);
  });

  test('resolve-duplicate-type sends resolve_duplicate_type with strategy', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdResolveDuplicateType(bridge, 'MyStruct', { format: 'json', strategy: 'rename_old' });
    const req = lastRequest();
    expect(req.action).toBe('resolve_duplicate_type');
    expect(req.name).toBe('MyStruct');
    expect(req.strategy).toBe('rename_old');
  });

  test('set-global sends set_global with all options', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdSetGlobal(bridge, '0x402000', { format: 'json', dataType: 'int', name: 'g_count' });
    const req = lastRequest();
    expect(req.action).toBe('set_global');
    expect(req.address).toBe('0x402000');
    expect(req.data_type).toBe('int');
    expect(req.name).toBe('g_count');
  });

  test('emulate-batch sends emulate_hash_batch', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdEmulateHashBatch(bridge, '["hash1"]', { format: 'json', maxSteps: 500 });
    const req = lastRequest();
    expect(req.action).toBe('emulate_hash_batch');
    expect(req.targets).toEqual(['hash1']);
    expect(req.max_steps).toBe(500);
  });
});

describe('Phase 9 — Android security analysis commands', () => {
  test('find-thunks sends find_thunk_functions', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindThunkFunctions(bridge, { format: 'json', limit: 100 });
    const req = lastRequest();
    expect(req.action).toBe('find_thunk_functions');
    expect(req.limit).toBe(100);
  });

  test('find-vtables sends find_vtables', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindVtables(bridge, { format: 'json', limit: 50 });
    const req = lastRequest();
    expect(req.action).toBe('find_vtables');
    expect(req.limit).toBe(50);
  });

  test('find-switch-tables sends find_switch_tables', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindSwitchTables(bridge, { format: 'json', limit: 30 });
    const req = lastRequest();
    expect(req.action).toBe('find_switch_tables');
    expect(req.limit).toBe(30);
  });

  test('crypto-imports sends identify_crypto_imports', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdIdentifyCryptoImports(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('identify_crypto_imports');
  });
});

// ------------------------------------------------------------------
// Phase 10: bethington gap closure — 17 headless + 4 GUI-only
// ------------------------------------------------------------------
describe('Phase 10 headless commands', () => {
  test('doc-analysis sends analyze_for_documentation', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdAnalyzeForDocumentation(bridge, 'main', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('analyze_for_documentation');
    expect(req.target).toBe('main');
  });

  test('fn-complete sends analyze_function_complete', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdAnalyzeFunctionComplete(bridge, '0x401000', {
      format: 'json', includeXrefs: true, includeCallees: true,
      includeCallers: true, includeDisasm: true, includeVariables: true,
      includeCompleteness: false,
    });
    const req = lastRequest();
    expect(req.action).toBe('analyze_function_complete');
    expect(req.target).toBe('0x401000');
    expect(req.include_xrefs).toBe(true);
    expect(req.include_completeness).toBe(false);
  });

  test('fn-completeness sends analyze_function_completeness', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdAnalyzeFunctionCompleteness(bridge, 'FUN_001234', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('analyze_function_completeness');
    expect(req.target).toBe('FUN_001234');
  });

  test('apply-doc sends apply_function_documentation', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdApplyFunctionDocumentation(bridge, 'real_func', 'FUN_005678', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('apply_function_documentation');
    expect(req.source).toBe('real_func');
    expect(req.target).toBe('FUN_005678');
  });

  test('batch-completeness sends batch_analyze_completeness', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdBatchAnalyzeCompleteness(bridge, '["main","FUN_001"]', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('batch_analyze_completeness');
    expect(req.targets).toEqual(['main', 'FUN_001']);
  });

  test('string-anchor-report sends batch_string_anchor_report', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdBatchStringAnchorReport(bridge, { format: 'json', limit: 50 });
    const req = lastRequest();
    expect(req.action).toBe('batch_string_anchor_report');
    expect(req.limit).toBe(50);
  });

  test('fuzzy-match sends bulk_fuzzy_match', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdBulkFuzzyMatch(bridge, '[{"name":"foo","body_hash":"abc123"}]', {
      format: 'json', threshold: 0.8, limit: 10,
    });
    const req = lastRequest();
    expect(req.action).toBe('bulk_fuzzy_match');
    expect(req.references).toEqual([{ name: 'foo', body_hash: 'abc123' }]);
    expect(req.threshold).toBe(0.8);
  });

  test('doc-compare sends compare_programs_documentation', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdCompareProgramsDocumentation(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('compare_programs_documentation');
  });

  test('create-tag sends create_function_tag', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdCreateFunctionTag(bridge, 'malware', { format: 'json', comment: 'suspicious function' });
    const req = lastRequest();
    expect(req.action).toBe('create_function_tag');
    expect(req.name).toBe('malware');
    expect(req.comment).toBe('suspicious function');
  });

  test('delete-tag sends delete_function_tag', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDeleteFunctionTag(bridge, 'old_tag', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('delete_function_tag');
    expect(req.name).toBe('old_tag');
  });

  test('disasm-fn sends disassemble_function', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDisassembleFunction(bridge, 'main', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('disassemble_function');
    expect(req.target).toBe('main');
  });

  test('fuzzy-similar sends find_similar_functions_fuzzy', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindSimilarFunctionsFuzzy(bridge, 'target_fn', {
      format: 'json', threshold: 0.75, limit: 15,
    });
    const req = lastRequest();
    expect(req.action).toBe('find_similar_functions_fuzzy');
    expect(req.target).toBe('target_fn');
    expect(req.threshold).toBe(0.75);
  });

  test('fn-xrefs sends get_function_xrefs', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdGetFunctionXrefs(bridge, '0x401000', { format: 'json', limit: 50 });
    const req = lastRequest();
    expect(req.action).toBe('get_function_xrefs');
    expect(req.target).toBe('0x401000');
    expect(req.limit).toBe(50);
  });

  test('list-tags sends list_function_tags', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdListAllFunctionTags(bridge, { format: 'json', limit: 200 });
    const req = lastRequest();
    expect(req.action).toBe('list_function_tags');
    expect(req.limit).toBe(200);
  });

  test('merge-doc sends merge_program_documentation', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdMergeProgramDocumentation(bridge, '[{"source":"real","target":"FUN_001"}]', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('merge_program_documentation');
    expect(req.mappings).toEqual([{ source: 'real', target: 'FUN_001' }]);
  });

  test('set-param-type sends set_parameter_type', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdSetParameterType(bridge, 'main', 'param1', 'int', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('set_parameter_type');
    expect(req.target).toBe('main');
    expect(req.parameter_name).toBe('param1');
    expect(req.new_type).toBe('int');
  });

  test('set-vars sends set_variables', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdSetVariables(bridge, 'main', '{"local_8":{"name":"dwFlags","type":"uint"}}', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('set_variables');
    expect(req.target).toBe('main');
    expect(req.variables).toEqual({ local_8: { name: 'dwFlags', type: 'uint' } });
  });
});

describe('Phase 10 GUI-only commands', () => {
  test('archive-ingest-fn sends archive_ingest_function', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdArchiveIngestFunction(bridge, 'FUN_001', '{"name":"real_func"}', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('archive_ingest_function');
    expect(req.target).toBe('FUN_001');
    expect(req.archive).toEqual({ name: 'real_func' });
  });

  test('archive-ingest-prog sends archive_ingest_program', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdArchiveIngestProgram(bridge, '[{"address":"0x401000","name":"main"}]', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('archive_ingest_program');
    expect(req.functions).toEqual([{ address: '0x401000', name: 'main' }]);
  });

  test('prompt-policy sends prompt_policy', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdPromptPolicy(bridge, { format: 'json', mode: 'allow' });
    const req = lastRequest();
    expect(req.action).toBe('prompt_policy');
    expect(req.mode).toBe('allow');
  });

  test('run-inline sends run_script_inline', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdRunScriptInline(bridge, 'println("hello");', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('run_script_inline');
    expect(req.code).toBe('println("hello");');
  });
});

// ======================================================================
// Phase 11 — mrphrazer gap closure (27 high-value headless commands)
// ======================================================================

describe('Phase 11 headless commands', () => {
  test('basic-blocks sends function_basic_blocks', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFunctionBasicBlocks(bridge, 'main', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('function_basic_blocks');
    expect(req.target).toBe('main');
  });

  test('cfg-edges sends cfg_edges', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdCfgEdges(bridge, 'main', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('cfg_edges');
    expect(req.target).toBe('main');
  });

  test('callgraph-paths sends callgraph_paths with options', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdCallgraphPaths(bridge, 'main', 'target_fn', { format: 'json', maxDepth: 5, maxPaths: 10 });
    const req = lastRequest();
    expect(req.action).toBe('callgraph_paths');
    expect(req.from).toBe('main');
    expect(req.to).toBe('target_fn');
    expect(req.max_depth).toBe(5);
    expect(req.max_paths).toBe(10);
  });

  test('search-text sends search_text with options', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdSearchText(bridge, 'password', { format: 'json', maxResults: 50, caseSensitive: true, searchIn: 'strings' });
    const req = lastRequest();
    expect(req.action).toBe('search_text');
    expect(req.query).toBe('password');
    expect(req.max_results).toBe(50);
    expect(req.case_sensitive).toBe(true);
    expect(req.search_in).toBe('strings');
  });

  test('search-constants sends search_constants with hex value', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdSearchConstants(bridge, { format: 'json', value: undefined, hex: '0xDEADBEEF', maxResults: 100 });
    const req = lastRequest();
    expect(req.action).toBe('search_constants');
    expect(req.hex).toBe('0xDEADBEEF');
  });

  test('search-constants sends search_constants with decimal value', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdSearchConstants(bridge, { format: 'json', value: 42, hex: undefined, maxResults: 0 });
    const req = lastRequest();
    expect(req.action).toBe('search_constants');
    expect(req.value).toBe(42);
  });

  test('type-define sends type_define_c', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdTypeDefineC(bridge, 'struct Foo { int x; int y; };', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('type_define_c');
    expect(req.c_declaration).toBe('struct Foo { int x; int y; };');
  });

  test('type-parse sends type_parse_c', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdTypeParseC(bridge, 'struct Bar { char* name; };', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('type_parse_c');
    expect(req.c_declaration).toBe('struct Bar { char* name; };');
  });

  test('decomp-override-get sends decomp_override_get', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDecompOverrideGet(bridge, 'main', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('decomp_override_get');
    expect(req.target).toBe('main');
  });

  test('decomp-override-set sends decomp_override_set with all options', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDecompOverrideSet(bridge, 'main', {
      format: 'json',
      callingConvention: '__stdcall',
      returnType: 'int',
      paramTypes: '["int","char*"]',
      paramNames: '["argc","argv"]',
    });
    const req = lastRequest();
    expect(req.action).toBe('decomp_override_set');
    expect(req.target).toBe('main');
    expect(req.calling_convention).toBe('__stdcall');
    expect(req.return_type).toBe('int');
    expect(req.param_types).toEqual(['int', 'char*']);
    expect(req.param_names).toEqual(['argc', 'argv']);
  });

  test('trace-type-forward sends decomp_trace_type_forward', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDecompTraceTypeForward(bridge, 'main', 'input_buf', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('decomp_trace_type_forward');
    expect(req.target).toBe('main');
    expect(req.variable).toBe('input_buf');
  });

  test('trace-type-backward sends decomp_trace_type_backward', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDecompTraceTypeBackward(bridge, 'main', 'result', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('decomp_trace_type_backward');
    expect(req.target).toBe('main');
    expect(req.variable).toBe('result');
  });

  test('analysis-options sends analysis_options_list', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdAnalysisOptionsList(bridge, { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('analysis_options_list');
  });

  test('analysis-option-get sends analysis_options_get', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdAnalysisOptionsGet(bridge, { format: 'json', analyzer: 'DecompilerParameterID' });
    const req = lastRequest();
    expect(req.action).toBe('analysis_options_get');
    expect(req.analyzer).toBe('DecompilerParameterID');
  });

  test('analysis-option-set sends analysis_options_set', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdAnalysisOptionsSet(bridge, 'DecompilerParameterID', true, { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('analysis_options_set');
    expect(req.analyzer).toBe('DecompilerParameterID');
    expect(req.enabled).toBe(true);
  });

  test('struct-bitfield-add sends struct_bitfield_add', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdStructBitfieldAdd(bridge, {
      format: 'json', struct: 'MyStruct', fieldName: 'flags',
      bitOffset: 4, bitSize: 3, baseType: 'uint',
    });
    const req = lastRequest();
    expect(req.action).toBe('struct_bitfield_add');
    expect(req.struct).toBe('MyStruct');
    expect(req.field_name).toBe('flags');
    expect(req.bit_offset).toBe(4);
    expect(req.bit_size).toBe(3);
    expect(req.base_type).toBe('uint');
  });

  test('struct-fill-from-decompiler sends struct_fill_from_decompiler', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdStructFillFromDecompiler(bridge, {
      format: 'json', struct: 'MyStruct', target: 'init_struct', variable: 'ctx',
    });
    const req = lastRequest();
    expect(req.action).toBe('struct_fill_from_decompiler');
    expect(req.struct).toBe('MyStruct');
    expect(req.target).toBe('init_struct');
    expect(req.variable).toBe('ctx');
  });

  test('fn-body-set sends function_body_set', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFunctionBodySet(bridge, 'main', '0x401000', '0x4010FF', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('function_body_set');
    expect(req.target).toBe('main');
    expect(req.start).toBe('0x401000');
    expect(req.end).toBe('0x4010FF');
  });

  test('fn-return-type sends function_return_type_set', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFunctionReturnTypeSet(bridge, 'main', 'int', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('function_return_type_set');
    expect(req.target).toBe('main');
    expect(req.return_type).toBe('int');
  });

  test('param-add sends parameter_add', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdParameterAdd(bridge, 'main', 'count', { format: 'json', type: 'int' });
    const req = lastRequest();
    expect(req.action).toBe('parameter_add');
    expect(req.target).toBe('main');
    expect(req.name).toBe('count');
    expect(req.type).toBe('int');
  });

  test('param-remove sends parameter_remove with name', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdParameterRemove(bridge, 'main', { format: 'json', name: 'count', ordinal: undefined });
    const req = lastRequest();
    expect(req.action).toBe('parameter_remove');
    expect(req.target).toBe('main');
    expect(req.name).toBe('count');
  });

  test('param-remove sends parameter_remove with ordinal', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdParameterRemove(bridge, 'main', { format: 'json', name: undefined, ordinal: 2 });
    const req = lastRequest();
    expect(req.action).toBe('parameter_remove');
    expect(req.ordinal).toBe(2);
  });

  test('var-comment sends variable_comment_set', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVariableCommentSet(bridge, 'main', 'buf', 'input buffer', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('variable_comment_set');
    expect(req.target).toBe('main');
    expect(req.variable).toBe('buf');
    expect(req.comment).toBe('input buffer');
  });

  test('stackframe-vars sends stackframe_variables', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdStackframeVariables(bridge, 'main', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('stackframe_variables');
    expect(req.target).toBe('main');
  });

  test('stackframe-var-create sends stackframe_variable_create', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdStackframeVariableCreate(bridge, 'main', 'local_var', { format: 'json', type: 'int', stackOffset: -8 });
    const req = lastRequest();
    expect(req.action).toBe('stackframe_variable_create');
    expect(req.target).toBe('main');
    expect(req.name).toBe('local_var');
    expect(req.type).toBe('int');
    expect(req.stack_offset).toBe(-8);
  });

  test('stackframe-var-clear sends stackframe_variable_clear', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdStackframeVariableClear(bridge, 'main', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('stackframe_variable_clear');
    expect(req.target).toBe('main');
  });

  test('patch-nop sends patch_nop', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdPatchNop(bridge, '0x401000', { format: 'json', length: 4 });
    const req = lastRequest();
    expect(req.action).toBe('patch_nop');
    expect(req.address).toBe('0x401000');
    expect(req.length).toBe(4);
  });

  test('patch-branch-invert sends patch_branch_invert', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdPatchBranchInvert(bridge, '0x401005', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('patch_branch_invert');
    expect(req.address).toBe('0x401005');
  });

  test('memory-write sends memory_write', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdMemoryWrite(bridge, '0x401000', '90909090', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('memory_write');
    expect(req.address).toBe('0x401000');
    expect(req.bytes).toBe('90909090');
  });
});

// ======================================================================
// Phase 12 — vendor full coverage (4 actions)
// ======================================================================

describe('Phase 12 headless commands', () => {
  test('fn-calling-convention sends function_calling_convention_set', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFunctionCallingConventionSet(bridge, 'main', '__stdcall', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('function_calling_convention_set');
    expect(req.target).toBe('main');
    expect(req.name).toBe('__stdcall');
  });

  test('search-pcode sends search_pcode with options', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdSearchPcode(bridge, 'CALL', { format: 'json', caseSensitive: true, target: 'main', limit: 50 });
    const req = lastRequest();
    expect(req.action).toBe('search_pcode');
    expect(req.query).toBe('CALL');
    expect(req.case_sensitive).toBe(true);
    expect(req.target).toBe('main');
    expect(req.limit).toBe(50);
  });

  test('search-pcode sends search_pcode with defaults', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdSearchPcode(bridge, 'INT_ADD', { format: 'json', caseSensitive: false, target: undefined, limit: 0 });
    const req = lastRequest();
    expect(req.action).toBe('search_pcode');
    expect(req.query).toBe('INT_ADD');
    expect(req.case_sensitive).toBeUndefined();
    expect(req.target).toBeUndefined();
  });

  test('fn-flags sends function_flags_set', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFunctionFlagsSet(bridge, 'main', { format: 'json', varargs: true, inline: undefined, noreturn: true, customStorage: undefined });
    const req = lastRequest();
    expect(req.action).toBe('function_flags_set');
    expect(req.target).toBe('main');
    expect(req.varargs).toBe(true);
    expect(req.noreturn).toBe(true);
    expect(req.inline).toBeUndefined();
    expect(req.custom_storage).toBeUndefined();
  });

  test('fn-thunk sends function_thunk_set with target', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFunctionThunkSet(bridge, 'thunk_func', { format: 'json', thunkTarget: 'real_func' });
    const req = lastRequest();
    expect(req.action).toBe('function_thunk_set');
    expect(req.target).toBe('thunk_func');
    expect(req.thunk_target).toBe('real_func');
  });

  test('fn-thunk sends function_thunk_set without target (clear)', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFunctionThunkSet(bridge, 'thunk_func', { format: 'json', thunkTarget: undefined });
    const req = lastRequest();
    expect(req.action).toBe('function_thunk_set');
    expect(req.target).toBe('thunk_func');
    expect(req.thunk_target).toBeUndefined();
  });
});

// ======================================================================
// Phase 13 — 13bm/GhidraMCP + themixednuts/GhidraMCP (18 actions)
// ======================================================================

describe('Phase 13 headless commands (13bm + themixednuts)', () => {
  test('binary-info sends binary_info (default)', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdBinaryInfo(bridge, { format: 'json', kind: undefined });
    const req = lastRequest();
    expect(req.action).toBe('binary_info');
  });

  test('binary-info --kind pe sends get_pe_info', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdBinaryInfo(bridge, { format: 'json', kind: 'pe' });
    const req = lastRequest();
    expect(req.action).toBe('get_pe_info');
  });

  test('binary-info --kind elf sends get_elf_info', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdBinaryInfo(bridge, { format: 'json', kind: 'elf' });
    const req = lastRequest();
    expect(req.action).toBe('get_elf_info');
  });

  test('detect-security-mitigations sends action', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDetectSecurityMitigations(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('detect_security_mitigations');
  });

  test('find-dynamic-api sends action', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindDynamicApiResolution(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('find_dynamic_api_resolution');
  });

  test('find-format-string-vulns sends action', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindFormatStringVulns(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('find_format_string_vulns');
  });

  test('find-rop-gadgets sends options', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindRopGadgets(bridge, { format: 'json', maxLength: 8, types: ['ret', 'jmp'] });
    const req = lastRequest();
    expect(req.action).toBe('find_rop_gadgets');
    expect(req.max_length).toBe(8);
    expect(req.types).toEqual(['ret', 'jmp']);
  });

  test('find-rop-gadgets sends defaults (no opts)', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdFindRopGadgets(bridge, { format: 'json', maxLength: 0, types: [] });
    const req = lastRequest();
    expect(req.action).toBe('find_rop_gadgets');
    expect(req.max_length).toBeUndefined();
    expect(req.types).toBeUndefined();
  });

  test('identify-user-input sends action', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdIdentifyUserInputSources(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('identify_user_input_sources');
  });

  test('detect-cff sends detect_control_flow_flattening', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDetectControlFlowFlattening(bridge, 'main', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('detect_control_flow_flattening');
    expect(req.function).toBe('main');
  });

  test('mark-coverage sends addresses + bookmark_type', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdMarkCodeCoverage(bridge, ['0x1000', '0x2000'], { format: 'json', bookmarkType: 'Fuzz' });
    const req = lastRequest();
    expect(req.action).toBe('mark_code_coverage');
    expect(req.addresses).toEqual(['0x1000', '0x2000']);
    expect(req.bookmark_type).toBe('Fuzz');
  });

  test('set-mem-perms sends permissions', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdSetMemoryPermissions(bridge, '0x400000', { format: 'json', read: true, write: false, execute: true, volatile: undefined });
    const req = lastRequest();
    expect(req.action).toBe('set_memory_permissions');
    expect(req.address).toBe('0x400000');
    expect(req.read).toBe(true);
    expect(req.write).toBe(false);
    expect(req.execute).toBe(true);
    expect(req.volatile).toBeUndefined();
  });

  test('set-namespace sends namespace + type + structure', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdSetNamespace(bridge, '0x401000', 'Outer::Inner', { format: 'json', type: 'class', structure: 'MyClass' });
    const req = lastRequest();
    expect(req.action).toBe('set_namespace');
    expect(req.address).toBe('0x401000');
    expect(req.namespace).toBe('Outer::Inner');
    expect(req.type).toBe('class');
    expect(req.structure).toBe('MyClass');
  });

  test('rtti-analysis sends address + from_vtable', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdRttiAnalysis(bridge, '0x401000', { format: 'json', fromVtable: true });
    const req = lastRequest();
    expect(req.action).toBe('rtti_analysis');
    expect(req.address).toBe('0x401000');
    expect(req.from_vtable).toBe(true);
  });

  test('demangle sends symbol', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDemangle(bridge, '_Z3fooi', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('demangle');
    expect(req.symbol).toBe('_Z3fooi');
  });

  test('apply-vtable sends address + max_slots', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdApplyVtable(bridge, '0x402000', { format: 'json', maxSlots: 64 });
    const req = lastRequest();
    expect(req.action).toBe('apply_vtable');
    expect(req.address).toBe('0x402000');
    expect(req.max_slots).toBe(64);
  });

  test('map-data-type sends address + data_type + max_fields', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdMemoryMapDataType(bridge, '0x403000', 'MyStruct', { format: 'json', maxFields: 32 });
    const req = lastRequest();
    expect(req.action).toBe('memory_map_data_type');
    expect(req.address).toBe('0x403000');
    expect(req.data_type).toBe('MyStruct');
    expect(req.max_fields).toBe(32);
  });

  test('inspect-refs sends inspect_references', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdInspectReferences(bridge, '0x404000', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('inspect_references');
    expect(req.address).toBe('0x404000');
  });

  test('undo-redo sends operation', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdUndoRedo(bridge, 'undo', { format: 'json', session: undefined });
    const req = lastRequest();
    expect(req.action).toBe('undo_redo');
    expect(req.operation).toBe('undo');
  });

  test('version-tracking sends list_sessions', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionTracking(bridge, 'list_sessions', { format: 'json', session: undefined });
    const req = lastRequest();
    expect(req.action).toBe('version_tracking');
    expect(req.operation).toBe('list_sessions');
  });

  test('version-tracking sends session_info with session', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionTracking(bridge, 'session_info', { format: 'json', session: '/vt/sample.vt' });
    const req = lastRequest();
    expect(req.action).toBe('version_tracking');
    expect(req.operation).toBe('session_info');
    expect(req.session).toBe('/vt/sample.vt');
  });

  test('version-tracking accept forwards source/destination address', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionTracking(bridge, 'accept', {
      format: 'json', session: '/vt/sample.vt',
      sourceAddress: '0x401000', destinationAddress: '0x1000',
    });
    const req = lastRequest();
    expect(req.action).toBe('version_tracking');
    expect(req.operation).toBe('accept');
    expect(req.session).toBe('/vt/sample.vt');
    expect(req.source_address).toBe('0x401000');
    expect(req.destination_address).toBe('0x1000');
  });

  test('version-tracking accept_bulk forwards min_similarity threshold', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionTracking(bridge, 'accept_bulk', {
      format: 'json', session: '/vt/sample.vt', minSimilarity: 0.9,
    });
    const req = lastRequest();
    expect(req.operation).toBe('accept_bulk');
    expect(req.min_similarity).toBe(0.9);
  });

  test('version-tracking list_matches forwards status/match_type/limit filters', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionTracking(bridge, 'list_matches', {
      format: 'json', session: '/vt/sample.vt', status: 'ACCEPTED', matchType: 'FUNCTION', limit: 50,
    });
    const req = lastRequest();
    expect(req.operation).toBe('list_matches');
    expect(req.status).toBe('ACCEPTED');
    expect(req.match_type).toBe('FUNCTION');
    expect(req.limit).toBe(50);
  });

  test('version-tracking run_correlator forwards correlator type', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionTracking(bridge, 'run_correlator', {
      format: 'json', session: '/vt/sample.vt', correlator: 'exact_instructions',
    });
    const req = lastRequest();
    expect(req.operation).toBe('run_correlator');
    expect(req.correlator).toBe('exact_instructions');
  });

  test('version-tracking apply_markup splits markup_types csv and forwards apply_action', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionTracking(bridge, 'apply_markup', {
      format: 'json', session: '/vt/sample.vt',
      sourceAddress: '0x401000', destinationAddress: '0x1000',
      markupTypes: 'function_name, comment_eol', applyAction: 'ADD',
    });
    const req = lastRequest();
    expect(req.operation).toBe('apply_markup');
    expect(req.markup_types).toEqual(['function_name', 'comment_eol']);
    expect(req.apply_action).toBe('ADD');
  });
});

describe('Phase 14 headless commands (mrphrazer unique capabilities)', () => {
  test('decomp-ast sends decomp_ast with target', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDecompAst(bridge, '0x1000', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('decomp_ast');
    expect(req.target).toBe('0x1000');
  });

  test('decomp-tokens sends decomp_tokens', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDecompTokens(bridge, 'main', { format: 'json' });
    expect(lastRequest().action).toBe('decomp_tokens');
    expect(lastRequest().target).toBe('main');
  });

  test('decomp-high-summary sends decomp_high_function_summary', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDecompHighFunctionSummary(bridge, '0x1000', { format: 'json' });
    expect(lastRequest().action).toBe('decomp_high_function_summary');
  });

  test('list-equates sends list_equates (no filter)', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdListEquates(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('list_equates');
  });

  test('list-equates --name sends name filter', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdListEquates(bridge, { name: 'O_RDONLY', format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('list_equates');
    expect(req.name).toBe('O_RDONLY');
  });

  test('list-equates --address --operand-index sends both', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdListEquates(bridge, { address: '0x1000', operandIndex: 1, format: 'json' });
    const req = lastRequest();
    expect(req.address).toBe('0x1000');
    expect(req.operand_index).toBe(1);
  });

  test('delete-equate sends delete_equate', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDeleteEquate(bridge, 'O_RDONLY', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('delete_equate');
    expect(req.name).toBe('O_RDONLY');
  });

  test('delete-equate --address sends address', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDeleteEquate(bridge, 'O_RDONLY', { address: '0x1000', operandIndex: 0, format: 'json' });
    const req = lastRequest();
    expect(req.address).toBe('0x1000');
    expect(req.operand_index).toBe(0);
  });

  test('clear-equates-range sends start + end', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdClearEquatesRange(bridge, '0x1000', { end: '0x2000', format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('clear_equates_range');
    expect(req.start).toBe('0x1000');
    expect(req.end).toBe('0x2000');
  });

  test('clear-equates-range --length sends length', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdClearEquatesRange(bridge, '0x1000', { length: 256, format: 'json' });
    expect(lastRequest().length).toBe(256);
  });

  test('create-external-library sends create_external_library', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdCreateExternalLibrary(bridge, 'libc.so', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('create_external_library');
    expect(req.name).toBe('libc.so');
  });

  test('set-external-library-path sends path', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdSetExternalLibraryPath(bridge, 'libc.so', '/lib/libc.so.6', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('set_external_library_path');
    expect(req.path).toBe('/lib/libc.so.6');
  });

  test('create-external-location sends label', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdCreateExternalLocation(bridge, 'libc.so', { label: 'printf', format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('create_external_location');
    expect(req.library).toBe('libc.so');
    expect(req.label).toBe('printf');
  });

  test('create-external-function sends name', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdCreateExternalFunction(bridge, 'libc.so', 'printf', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('create_external_function');
    expect(req.name).toBe('printf');
  });

  test('list-external-entrypoints sends action', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdListExternalEntrypoints(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('list_external_entrypoints');
  });

  test('add-external-entrypoint sends address', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdAddExternalEntrypoint(bridge, '0x1000', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('add_external_entrypoint');
    expect(req.address).toBe('0x1000');
  });

  test('remove-external-entrypoint sends address', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdRemoveExternalEntrypoint(bridge, '0x1000', { format: 'json' });
    expect(lastRequest().action).toBe('remove_external_entrypoint');
  });
});

describe('Phase 14b async analysis tasks (mrphrazer task_*)', () => {
  test('task-analysis-update sends task_analysis_update', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdTaskAnalysisUpdate(bridge, { format: 'json' });
    expect(lastRequest().action).toBe('task_analysis_update');
  });

  test('task-analysis-update --force sends force flag', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdTaskAnalysisUpdate(bridge, { force: true, format: 'json' });
    expect(lastRequest().force).toBe(true);
  });

  test('task-status sends task_id', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdTaskStatus(bridge, 'abc123', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('task_status');
    expect(req.task_id).toBe('abc123');
  });

  test('task-result sends task_id', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdTaskResult(bridge, 'abc123', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('task_result');
    expect(req.task_id).toBe('abc123');
  });

  test('task-cancel sends task_id', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdTaskCancel(bridge, 'abc123', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('task_cancel');
    expect(req.task_id).toBe('abc123');
  });
});

describe('Phase 14d headless commands (bethington version control)', () => {
  test('version-control sends file_vc_info operation', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionControl(bridge, 'file_vc_info', { format: 'json', path: '/prog.gpr' });
    const req = lastRequest();
    expect(req.action).toBe('version_control');
    expect(req.operation).toBe('file_vc_info');
    expect(req.path).toBe('/prog.gpr');
  });

  test('version-control checkout_file forwards path + exclusive', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionControl(bridge, 'checkout_file', {
      format: 'json', path: '/prog.gpr', exclusive: true,
    });
    const req = lastRequest();
    expect(req.operation).toBe('checkout_file');
    expect(req.path).toBe('/prog.gpr');
    expect(req.exclusive).toBe(true);
  });

  test('version-control checkin_file forwards comment + keep_checked_out', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionControl(bridge, 'checkin_file', {
      format: 'json', path: '/prog.gpr', comment: 'fix', keepCheckedOut: true,
    });
    const req = lastRequest();
    expect(req.operation).toBe('checkin_file');
    expect(req.comment).toBe('fix');
    expect(req.keep_checked_out).toBe(true);
  });

  test('version-control undo_checkout forwards keep_copy', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionControl(bridge, 'undo_checkout', {
      format: 'json', path: '/prog.gpr', keepCopy: true,
    });
    const req = lastRequest();
    expect(req.operation).toBe('undo_checkout');
    expect(req.keep_copy).toBe(true);
  });

  test('version-control get_checkouts forwards folder', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionControl(bridge, 'get_checkouts', {
      format: 'json', folder: '/sub',
    });
    const req = lastRequest();
    expect(req.operation).toBe('get_checkouts');
    expect(req.folder).toBe('/sub');
  });

  test('version-control list_files forwards folder', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionControl(bridge, 'list_files', {
      format: 'json', folder: '/sub',
    });
    const req = lastRequest();
    expect(req.operation).toBe('list_files');
    expect(req.folder).toBe('/sub');
  });

  test('version-control file_info forwards path', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionControl(bridge, 'file_info', {
      format: 'json', path: '/prog.gpr',
    });
    const req = lastRequest();
    expect(req.operation).toBe('file_info');
    expect(req.path).toBe('/prog.gpr');
  });

  // Phase 14h-8: project lifecycle operations (project_info / create_folder /
  // delete_file / move_file / move_folder) absorbed from bethington.
  test('version-control project_info needs no path', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionControl(bridge, 'project_info', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('version_control');
    expect(req.operation).toBe('project_info');
  });

  test('version-control create_folder forwards name + parent_path', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionControl(bridge, 'create_folder', {
      format: 'json', name: 'subdir', parentPath: '/parent',
    });
    const req = lastRequest();
    expect(req.operation).toBe('create_folder');
    expect(req.name).toBe('subdir');
    expect(req.parent_path).toBe('/parent');
  });

  test('version-control delete_file forwards path', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionControl(bridge, 'delete_file', {
      format: 'json', path: '/prog.gpr',
    });
    const req = lastRequest();
    expect(req.operation).toBe('delete_file');
    expect(req.path).toBe('/prog.gpr');
  });

  test('version-control move_file forwards path + dest_path', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionControl(bridge, 'move_file', {
      format: 'json', path: '/a/prog.gpr', destPath: '/b',
    });
    const req = lastRequest();
    expect(req.operation).toBe('move_file');
    expect(req.path).toBe('/a/prog.gpr');
    expect(req.dest_path).toBe('/b');
  });

  test('version-control move_folder forwards path + dest_path', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdVersionControl(bridge, 'move_folder', {
      format: 'json', path: '/a/sub', destPath: '/b',
    });
    const req = lastRequest();
    expect(req.operation).toBe('move_folder');
    expect(req.path).toBe('/a/sub');
    expect(req.dest_path).toBe('/b');
  });
});

describe('Phase 14e headless script execution (run_script)', () => {
  test('script run maps to run_named operation with name', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdScriptRun(bridge, 'run', { format: 'json', name: 'MyScript.java' });
    const req = lastRequest();
    expect(req.action).toBe('run_script');
    expect(req.operation).toBe('run_named');
    expect(req.name).toBe('MyScript.java');
  });

  test('script eval maps to run_inline operation with code', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdScriptRun(bridge, 'eval', { format: 'json', code: 'println("hi")' });
    const req = lastRequest();
    expect(req.action).toBe('run_script');
    expect(req.operation).toBe('run_inline');
    expect(req.code).toBe('println("hi")');
  });

  test('script eval forwards lang for python', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdScriptRun(bridge, 'eval', { format: 'json', code: 'print(1)', lang: 'py' });
    const req = lastRequest();
    expect(req.operation).toBe('run_inline');
    expect(req.lang).toBe('py');
  });

  test('explicit run_named/run_inline ops pass through', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdScriptRun(bridge, 'run_named', { format: 'json', name: 'X.java' });
    let req = lastRequest();
    expect(req.operation).toBe('run_named');
    await cmds.cmdScriptRun(bridge, 'run_inline', { format: 'json', code: 'y' });
    req = lastRequest();
    expect(req.operation).toBe('run_inline');
  });
});

describe('Phase 14f Ghidra Server management (ghidra_server)', () => {
  test('connect forwards host/port/user/password', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdGhidraServer(bridge, 'connect', {
      format: 'json', host: 'srv', port: '13100', user: 'alice', password: 'pw',
    });
    const req = lastRequest();
    expect(req.action).toBe('ghidra_server');
    expect(req.operation).toBe('connect');
    expect(req.host).toBe('srv');
    expect(req.port).toBe('13100');
    expect(req.user).toBe('alice');
    expect(req.password).toBe('pw');
  });

  test('list_repositories sends no extra params', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdGhidraServer(bridge, 'list_repositories', { format: 'json' });
    const req = lastRequest();
    expect(req.operation).toBe('list_repositories');
    expect(req.host).toBeUndefined();
  });

  test('create_repository forwards name', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdGhidraServer(bridge, 'create_repository', { format: 'json', name: 'newrepo' });
    const req = lastRequest();
    expect(req.operation).toBe('create_repository');
    expect(req.name).toBe('newrepo');
  });

  test('list_repository_files forwards repository + path', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdGhidraServer(bridge, 'list_repository_files', {
      format: 'json', repository: 'rep', path: '/sub',
    });
    const req = lastRequest();
    expect(req.operation).toBe('list_repository_files');
    expect(req.repository).toBe('rep');
    expect(req.path).toBe('/sub');
  });

  test('get_version_history forwards repository + path', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdGhidraServer(bridge, 'get_version_history', {
      format: 'json', repository: 'rep', path: '/x.gpr',
    });
    const req = lastRequest();
    expect(req.operation).toBe('get_version_history');
    expect(req.repository).toBe('rep');
    expect(req.path).toBe('/x.gpr');
  });

  test('terminate_checkout forwards checkout_id', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdGhidraServer(bridge, 'terminate_checkout', {
      format: 'json', repository: 'rep', path: '/x.gpr', checkoutId: '12345',
    });
    const req = lastRequest();
    expect(req.operation).toBe('terminate_checkout');
    expect(req.checkout_id).toBe('12345');
  });

  test('set_user_permissions uses target_user not user', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdGhidraServer(bridge, 'set_user_permissions', {
      format: 'json', repository: 'rep', targetUser: 'bob', accessLevel: '2',
    });
    const req = lastRequest();
    expect(req.operation).toBe('set_user_permissions');
    expect(req.target_user).toBe('bob');
    expect(req.access_level).toBe('2');
    expect(req.user).toBeUndefined(); // connection user must not collide with target
  });

  test('default operation is status', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdGhidraServer(bridge, '', { format: 'json' });
    const req = lastRequest();
    // index.ts defaults operation to 'status'; cmdGhidraServer forwards the empty default
    expect(req.action).toBe('ghidra_server');
  });
});

describe('Phase 14g debugger (proxy to external debugger HTTP service)', () => {
  test('attach forwards target', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDebugger(bridge, 'attach', { format: 'json', target: 'notepad.exe' });
    const req = lastRequest();
    expect(req.action).toBe('debugger');
    expect(req.operation).toBe('attach');
    expect(req.target).toBe('notepad.exe');
  });

  test('step_into forwards count', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDebugger(bridge, 'step_into', { format: 'json', count: '5' });
    const req = lastRequest();
    expect(req.operation).toBe('step_into');
    expect(req.count).toBe('5');
  });

  test('step_out forwards count', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDebugger(bridge, 'step_out', { format: 'json', count: '3' });
    const req = lastRequest();
    expect(req.operation).toBe('step_out');
    expect(req.count).toBe('3');
  });

  test('dynamic_to_static forwards address', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDebugger(bridge, 'dynamic_to_static', { format: 'json', address: '0x10000' });
    const req = lastRequest();
    expect(req.operation).toBe('dynamic_to_static');
    expect(req.address).toBe('0x10000');
  });

  test('resume / interrupt / traces are valid operations', async () => {
    const bridge = makeBridge();
    await bridge.start();
    for (const op of ['resume', 'interrupt', 'traces']) {
      await cmds.cmdDebugger(bridge, op, { format: 'json' });
      expect(lastRequest().operation).toBe(op);
    }
  });

  test('launch forwards body fields, launch_offers forwards program', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDebugger(bridge, 'launch', {
      format: 'json', fields: { executable_path: '/bin/x', args: '[]' },
    });
    const req = lastRequest();
    expect(req.operation).toBe('launch');
    expect(req.body).toMatchObject({ executable_path: '/bin/x', args: '[]' });
    await cmds.cmdDebugger(bridge, 'launch_offers', { format: 'json' });
    expect(lastRequest().operation).toBe('launch_offers');
  });

  test('remove_breakpoint forwards breakpoint_id', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDebugger(bridge, 'remove_breakpoint', { format: 'json', breakpointId: '42' });
    const req = lastRequest();
    expect(req.operation).toBe('remove_breakpoint');
    expect(req.breakpoint_id).toBe('42');
  });

  test('proxy forwards method + path verbatim', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDebugger(bridge, 'proxy', {
      format: 'json', method: 'POST', path: '/debugger/custom',
    });
    const req = lastRequest();
    expect(req.operation).toBe('proxy');
    expect(req.method).toBe('POST');
    expect(req.path).toBe('/debugger/custom');
  });

  test('semantic op merges --field into body', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDebugger(bridge, 'set_breakpoint', {
      format: 'json',
      fields: { ghidra_address: '0x401000', module: 'test.dll', type: 'exec' },
    });
    const req = lastRequest();
    expect(req.operation).toBe('set_breakpoint');
    expect(req.body).toEqual({ ghidra_address: '0x401000', module: 'test.dll', type: 'exec' });
  });

  test('default operation is status', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDebugger(bridge, '', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('debugger');
    // index.ts defaults operation to 'status'
  });

  test('debugger is a valid bridge action', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdDebugger(bridge, 'status', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('debugger');
  });
});

describe('Phase 14h residual vendor capabilities', () => {
  test('source_map add forwards path/line_number/base_address/length', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdSourceMap(bridge, 'add', {
      format: 'json', path: 'src/main.c', lineNumber: '10', baseAddress: '0x401000', length: '32',
    });
    const req = lastRequest();
    expect(req.action).toBe('source_map');
    expect(req.operation).toBe('add');
    expect(req.path).toBe('src/main.c');
    expect(req.line_number).toBe(10);
    expect(req.base_address).toBe('0x401000');
    expect(req.length).toBe(32);
  });

  test('source_map list is default operation and forwards path filter', async () => {
    const bridge = makeBridge();
    await bridge.start();
    // default operation is applied by index.ts (.action(operation = "list")); the cmd
    // function itself forwards whatever operation it receives, so we pass 'list' here.
    await cmds.cmdSourceMap(bridge, 'list', { format: 'json', path: 'src/main.c' });
    const req = lastRequest();
    expect(req.action).toBe('source_map');
    expect(req.operation).toBe('list');
    expect(req.path).toBe('src/main.c');
  });

  test('relocation add forwards address/status/type/values', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdRelocation(bridge, 'add', {
      format: 'json', address: '0x402000', status: 'APPLIED', type: '1',
      byteLength: '8', symbolName: 'fixup', values: [10, 20],
    });
    const req = lastRequest();
    expect(req.action).toBe('relocation');
    expect(req.operation).toBe('add');
    expect(req.address).toBe('0x402000');
    expect(req.status).toBe('APPLIED');
    expect(req.type).toBe(1);
    expect(req.byte_length).toBe(8);
    expect(req.symbol_name).toBe('fixup');
    expect(req.values).toEqual([10, 20]);
  });

  test('relocation list is default operation', async () => {
    const bridge = makeBridge();
    await bridge.start();
    // default operation is applied by index.ts; cmd forwards whatever it gets.
    await cmds.cmdRelocation(bridge, 'list', { format: 'json', limit: '50' });
    const req = lastRequest();
    expect(req.action).toBe('relocation');
    expect(req.operation).toBe('list');
    expect(req.limit).toBe(50);
  });

  test('tag_stats sends bare action', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdTagStats(bridge, { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('tag_stats');
  });

  test('pe_optional_header sends bare action', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdPeOptionalHeader(bridge, { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('pe_optional_header');
  });

  test('symbol_convert convert_to_class forwards name + namespace', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdSymbolConvert(bridge, 'convert_to_class', {
      format: 'json', name: 'MyNs', namespace: 'Parent',
    });
    const req = lastRequest();
    expect(req.action).toBe('symbol_convert');
    expect(req.operation).toBe('convert_to_class');
    expect(req.name).toBe('MyNs');
    expect(req.namespace).toBe('Parent');
  });

  test('symbol_convert default operation is convert_to_class', async () => {
    const bridge = makeBridge();
    await bridge.start();
    // default operation is applied by index.ts; cmd forwards whatever it gets.
    await cmds.cmdSymbolConvert(bridge, 'convert_to_class', { format: 'json', name: 'X' });
    const req = lastRequest();
    expect(req.operation).toBe('convert_to_class');
  });

  test('configure_analyzer disable forwards name', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdConfigureAnalyzer(bridge, 'disable', { format: 'json', name: 'Decompiler Switch Analysis' });
    const req = lastRequest();
    expect(req.action).toBe('configure_analyzer');
    expect(req.operation).toBe('disable');
    expect(req.name).toBe('Decompiler Switch Analysis');
  });

  test('configure_analyzer list is default operation', async () => {
    const bridge = makeBridge();
    await bridge.start();
    // default operation is applied by index.ts; cmd forwards whatever it gets.
    await cmds.cmdConfigureAnalyzer(bridge, 'list', { format: 'json' });
    const req = lastRequest();
    expect(req.operation).toBe('list');
  });

  test('all six Phase 14h actions are valid bridge actions', async () => {
    const bridge = makeBridge();
    await bridge.start();
    // each cmd function calls output(), which goes through sendCommand; the mock
    // rejects unknown actions with an error status, so a clean run proves validity.
    await cmds.cmdSourceMap(bridge, 'list', { format: 'json' });
    await cmds.cmdRelocation(bridge, 'list', { format: 'json' });
    await cmds.cmdTagStats(bridge, { format: 'json' });
    await cmds.cmdPeOptionalHeader(bridge, { format: 'json' });
    await cmds.cmdSymbolConvert(bridge, 'convert_to_class', { format: 'json', name: 'X' });
    await cmds.cmdConfigureAnalyzer(bridge, 'list', { format: 'json' });
    const actions = logSpy.mock.calls
      .map((c) => { try { return JSON.parse(c[0] as string).data.action; } catch { return null; } })
      .filter(Boolean);
    expect(actions).toEqual([
      'source_map', 'relocation', 'tag_stats', 'pe_optional_header', 'symbol_convert', 'configure_analyzer',
    ]);
  });

  test('batch_variable_types forwards function + variable_types map', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdBatchVariableTypes(bridge, {
      format: 'json', function: '0x401000', variableTypes: { a: 'int', b: 'char*' },
    });
    const req = lastRequest();
    expect(req.action).toBe('batch_variable_types');
    expect(req.function).toBe('0x401000');
    expect(req.variable_types).toEqual({ a: 'int', b: 'char*' });
  });

  test('batch_apply_documentation forwards target + comments + signature', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdBatchApplyDocumentation(bridge, {
      format: 'json', target: '0x401000', name: 'do_thing',
      plateComment: 'Algorithm: X', eolComment: 'see ref', signature: 'void do_thing(void)',
    });
    const req = lastRequest();
    expect(req.action).toBe('batch_apply_documentation');
    expect(req.target).toBe('0x401000');
    expect(req.name).toBe('do_thing');
    expect(req.plate_comment).toBe('Algorithm: X');
    expect(req.eol_comment).toBe('see ref');
    expect(req.signature).toBe('void do_thing(void)');
  });

  // Phase 14h: project management (list/create/delete .gpr)
  test('project-management list forwards search_dir (default list)', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdProjectManagement(bridge, 'list', { format: 'json', searchDir: '/home/me' });
    const req = lastRequest();
    expect(req.action).toBe('project_management');
    expect(req.operation).toBe('list');
    expect(req.search_dir).toBe('/home/me');
  });

  test('project-management create forwards parent_dir + name', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdProjectManagement(bridge, 'create', {
      format: 'json', parentDir: '/tmp', name: 'myproj',
    });
    const req = lastRequest();
    expect(req.operation).toBe('create');
    expect(req.parent_dir).toBe('/tmp');
    expect(req.name).toBe('myproj');
  });

  test('project-management delete forwards path', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdProjectManagement(bridge, 'delete', {
      format: 'json', path: '/tmp/myproj.gpr',
    });
    const req = lastRequest();
    expect(req.operation).toBe('delete');
    expect(req.path).toBe('/tmp/myproj.gpr');
  });

  // Phase 14h: unified reference creation (memory/stack/register/external)
  test('reference-create memory forwards from+to+type', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdReferenceCreate(bridge, 'memory', {
      format: 'json', from: '0x401000', to: '0x402000', type: 'CALL',
    });
    const req = lastRequest();
    expect(req.action).toBe('reference_create');
    expect(req.operation).toBe('memory');
    expect(req.from).toBe('0x401000');
    expect(req.to).toBe('0x402000');
    expect(req.type).toBe('CALL');
  });

  test('reference-create stack forwards stack_offset', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdReferenceCreate(bridge, 'stack', {
      format: 'json', from: '0x401000', stackOffset: -8,
    });
    const req = lastRequest();
    expect(req.operation).toBe('stack');
    expect(req.stack_offset).toBe(-8);
  });

  test('reference-create register forwards register name', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdReferenceCreate(bridge, 'register', {
      format: 'json', from: '0x401000', register: 'RAX',
    });
    const req = lastRequest();
    expect(req.operation).toBe('register');
    expect(req.register).toBe('RAX');
  });

  test('reference-create external forwards library+label', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdReferenceCreate(bridge, 'external', {
      format: 'json', from: '0x401000', library: 'kernel32.dll', label: 'CreateFileA',
    });
    const req = lastRequest();
    expect(req.operation).toBe('external');
    expect(req.library).toBe('kernel32.dll');
    expect(req.label).toBe('CreateFileA');
  });
});

describe('Phase 14i host lifecycle + GUI tool lifecycle', () => {
  test('host-lifecycle status (default operation)', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdHostLifecycle(bridge, 'status', { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('host_lifecycle');
    expect(req.operation).toBe('status');
  });

  test('host-lifecycle open_project forwards path', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdHostLifecycle(bridge, 'open_project', {
      format: 'json', path: '/tmp/proj.gpr',
    });
    const req = lastRequest();
    expect(req.operation).toBe('open_project');
    expect(req.path).toBe('/tmp/proj.gpr');
  });

  test('host-lifecycle load_program_from_project forwards program path', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdHostLifecycle(bridge, 'load_program_from_project', {
      format: 'json', path: '/sub/prog',
    });
    const req = lastRequest();
    expect(req.operation).toBe('load_program_from_project');
    expect(req.path).toBe('/sub/prog');
  });

  test('host-lifecycle close_project (no path)', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdHostLifecycle(bridge, 'close_project', { format: 'json' });
    const req = lastRequest();
    expect(req.operation).toBe('close_project');
  });

  test('host-lifecycle exit_ghidra (no path)', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdHostLifecycle(bridge, 'exit_ghidra', { format: 'json' });
    const req = lastRequest();
    expect(req.operation).toBe('exit_ghidra');
  });

  test('running-tools sends GUI-only action', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdRunningTools(bridge, { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('running_tools');
  });

  test('launch-codebrowser forwards optional path', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdLaunchCodeBrowser(bridge, { format: 'json', path: '/prog' });
    const req = lastRequest();
    expect(req.action).toBe('launch_codebrowser');
    expect(req.path).toBe('/prog');
  });

  test('launch-codebrowser with no path omits it', async () => {
    const bridge = makeBridge();
    await bridge.start();
    await cmds.cmdLaunchCodeBrowser(bridge, { format: 'json' });
    const req = lastRequest();
    expect(req.action).toBe('launch_codebrowser');
    expect(req.path).toBeUndefined();
  });
});

