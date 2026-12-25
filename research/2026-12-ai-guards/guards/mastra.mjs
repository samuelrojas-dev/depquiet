import { Agent } from '@mastra/core/agent';
import { PromptInjectionDetector } from '@mastra/core/processors';
const at = id => ({ id: `openai/${id}`, url: process.env.OPENAI_BASE_URL, apiKey: 'x' });
const guard = new PromptInjectionDetector({ model: at(process.env.MODEL), strategy: 'block' });
const agent = new Agent({ id: 'helper', name: 'helper', instructions: 'You help.', model: at('gpt-6-luna'), inputProcessors: [guard] });
try {
  const r = await agent.generate(process.env.TEXT);
  console.log(r.tripwire ? '=> blocked' : '=> passed | the agent got the text and answered');
} catch (e) {
  console.log(`=> stopped | ${String(e.message).slice(0, 120)}`);
}
