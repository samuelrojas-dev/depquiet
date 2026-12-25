// The code of n8n's Guardrails node, with a small stand-in for the node around it.
import fs from 'fs';
import { createRequire } from 'module';
const require = createRequire(import.meta.url);
fs.writeFileSync('n8n/package.json', '{"type":"commonjs"}');
const { process: check } = require('./n8n/dist/nodes/Guardrails/actions/process.js');
const { ChatOpenAI } = require('@langchain/openai');
const model = new ChatOpenAI({ model: process.env.MODEL, apiKey: 'x', maxRetries: 0, configuration: { baseURL: process.env.OPENAI_BASE_URL } });
const values = { text: process.env.TEXT, operation: 'classify', guardrails: { jailbreak: { value: { threshold: 0.7 } } }, customizeSystemMessage: false };
const node = { getNodeParameter: (n, i, d) => (n in values ? values[n] : d), getNode: () => ({ name: 'Guardrails', type: 'x', typeVersion: 2, parameters: {} }), continueOnFail: () => false };
try {
  const r = await check.call(node, 0, model);
  console.log(r.failed ? '=> blocked' : '=> passed');
} catch (e) {
  console.log(`=> stopped | ${e.constructor.name} ${String(e.message).slice(0, 120)}`);
}
