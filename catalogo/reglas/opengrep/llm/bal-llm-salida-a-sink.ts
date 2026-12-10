export async function responder(pregunta: string) {
  const r = await openai.chat.completions.create({ model: 'gpt-x', messages: [{ role: 'user', content: pregunta }] })
  const texto = r.choices[0].message.content
  // ruleid: bal-llm-salida-a-sink
  const valor = eval(texto)
  // ruleid: bal-llm-salida-a-sink
  await db.execute(sql.raw(texto))
  const { text } = await generateText({ model, prompt: pregunta })
  // ruleid: bal-llm-salida-a-sink
  document.getElementById('salida').innerHTML = text
  // ok: bal-llm-salida-a-sink
  document.getElementById('salida').textContent = text
  const plan = PlanSchema.parse(JSON.parse(texto))
  // ok: bal-llm-salida-a-sink
  await $fetch(plan.url)
  return valor
}
