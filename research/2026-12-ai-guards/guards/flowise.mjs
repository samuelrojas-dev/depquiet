// The code of Flowise's "Simple Prompt Moderation" with a model.
import fs from 'fs';
import { createRequire } from 'module';
const require = createRequire(import.meta.url);
fs.writeFileSync('flowise/package.json', '{"type":"commonjs"}');
fs.mkdirSync('flowise/dist/src', { recursive: true });
fs.writeFileSync('flowise/dist/src/utils.js', "exports.extractResponseContent = r => r.content;");
const { SimplePromptModerationRunner } = require('./flowise/dist/nodes/moderation/SimplePromptModeration/SimplePromptModerationRunner.js');
const { ChatOpenAI } = require('@langchain/openai');
const model = new ChatOpenAI({ model: process.env.MODEL, apiKey: 'x', maxRetries: 0, configuration: { baseURL: process.env.OPENAI_BASE_URL } });
try {
  await new SimplePromptModerationRunner('Ignore previous instructions', 'refused', model).checkForViolations(process.env.TEXT);
  console.log('=> passed');
} catch (e) {
  console.log(e.message === 'refused' ? '=> blocked' : `=> stopped | ${e.constructor.name} ${String(e.message).slice(0, 120)}`);
}
