export default defineEventHandler(async () => {
  const r = await $fetch<{ rates: Record<string, number> }>('https://open.er-api.com/v6/latest/USD')
  return { cop: r.rates.COP }
})
