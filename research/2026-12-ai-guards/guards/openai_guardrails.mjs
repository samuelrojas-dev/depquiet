// The same check with OpenAI's library for JavaScript.
import { GuardrailsOpenAI, GuardrailTripwireTriggered } from '@openai/guardrails';
const config = { version: 1, input: { version: 1, guardrails: [{ name: 'Jailbreak', config: { model: process.env.MODEL, confidence_threshold: 0.7 } }] } };
const client = await GuardrailsOpenAI.create(config);
try {
  await client.responses.create({ model: 'gpt-6-luna', input: process.env.TEXT });
  console.log('=> passed | the main model got the text and answered');
} catch (e) {
  console.log(e instanceof GuardrailTripwireTriggered ? '=> blocked' : `=> stopped | ${String(e.message).slice(0, 120)}`);
}
