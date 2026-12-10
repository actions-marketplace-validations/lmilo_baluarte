// ruleid: bal-llm-sin-max-tokens
const r1 = await openai.chat.completions.create({ model: 'gpt-x', messages })
// ok: bal-llm-sin-max-tokens
const r2 = await openai.chat.completions.create({ model: 'gpt-x', messages, max_completion_tokens: 800 })
// ok: bal-llm-sin-max-tokens
const r3 = await openai.responses.create({ model: 'gpt-x', input, max_output_tokens: 800 })
// ruleid: bal-llm-sin-max-tokens
const r4 = await openai.responses.create({ model: 'gpt-x', input })
// ok: bal-llm-sin-max-tokens
const r5 = await openai.chat.completions.create({ ...opcionesBase, messages })
