// papAIa startup patch — a streamed answer without a role is the assistant's.
//
// Loaded with `--require` before LibreChat's server (entrypoint.sh). For a request with
// tools some model servers stream a first delta that names no role. The converter of the
// chat's provider library then builds a chunk of no particular kind, every later chunk is
// merged into it, and the tool calls they carry are lost: the chat shows the tool as run,
// but it was called without arguments or not at all, and no log says so.
//
// The role of a streamed answer is always `assistant`, so the converter falls back to it.
// The image holds the library more than once; every copy is changed as it is loaded, and
// no file of the image is touched. A copy without the expected line stays as it is and is
// named in the log: after an update of the image, check whether the patch is still needed.

'use strict';

const { registerHooks } = require('module');

const CONVERTER = /\/@langchain\/[^/]+\/dist\/converters\/completions\.c?js$/;
const LINE = 'const role = delta.role ?? defaultRole;';
const PATCHED = 'const role = delta.role ?? defaultRole ?? "assistant";';

const warn = (msg) => console.warn(`[stream-role] ${msg}`);

function patch(source, url) {
  const text = typeof source === 'string' ? source : Buffer.from(source).toString('utf8');
  if (text.includes(PATCHED)) {
    return source;
  }
  if (!text.includes(LINE)) {
    warn(`${url} has another form than expected, tool calls may get lost in streamed answers`);
    return source;
  }
  return text.replace(LINE, PATCHED);
}

if (typeof registerHooks !== 'function') {
  warn('this node has no module hooks, tool calls may get lost in streamed answers');
} else {
  registerHooks({ load });
}

function load(url, context, nextLoad) {
  const loaded = nextLoad(url, context);
  if (!CONVERTER.test(url) || loaded.source == null) {
    return loaded;
  }
  return { ...loaded, source: patch(loaded.source, url) };
}
