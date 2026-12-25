// The two files of Firecrawl's check, as they are in the project, with small stand-ins for the modules around them.
import { execSync } from 'child_process';
import fs from 'fs';
const S = 'src/scraper/scrapeURL';
const files = {
  'src/lib/generic-ai.ts': "import { createOpenAI } from '@ai-sdk/openai';\nexport const getModel = (name: string) => createOpenAI({ apiKey: 'x', baseURL: process.env.OPENAI_BASE_URL })(name);",
  'src/service/index.ts': 'export const service = { llmProviders: {} };',
  'src/service/llm-providers.ts': "export const extractionProvider = () => 'openai';",
  'src/lib/cost-tracking.ts': 'export class CostLimitExceededError extends Error {}',
  'src/lib/ai-telemetry.ts': 'export const aiTelemetry = () => ({ isEnabled: false });',
  [`${S}/transformers/llmExtract.ts`]: 'export const calculateCost = () => 0;',
  [`${S}/error.ts`]: 'export class PromptInjectionDetectedError extends Error {}',
  [`${S}/lib/jsonExtract.ts`]: 'export const MAX_JSON_EXTRACTION_MARKDOWN_CHARS = 1e7;',
  'main.ts': `import { performPromptInjectionGuard } from './${S}/transformers/promptInjectionGuard';
const meta: any = { options: { checkPromptInjection: true }, logger: { warn() {} }, costTracking: { addCall() {} }, internalOptions: { teamId: 't' }, id: 'x' };
(async () => {
  try {
    const d: any = await performPromptInjectionGuard(meta, { markdown: process.env.TEXT } as any);
    console.log('=> passed | warning in the answer:', d.warning ?? 'none');
  } catch (e: any) {
    console.log(e.constructor.name === 'PromptInjectionDetectedError' ? '=> blocked' : '=> stopped | ' + e.message);
  }
})();`,
};
for (const [name, text] of Object.entries(files)) {
  fs.mkdirSync(name.includes('/') ? name.replace(/\/[^/]*$/, '') : '.', { recursive: true });
  fs.writeFileSync(name, text);
}
console.log(execSync('node node_modules/tsx/dist/cli.mjs main.ts', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim());
