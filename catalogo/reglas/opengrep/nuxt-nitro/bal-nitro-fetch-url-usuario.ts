export default defineEventHandler(async (event) => {
  const { url } = getQuery(event)
  // ruleid: bal-nitro-fetch-url-usuario
  const r = await $fetch(url as string)
  const body = await readBody(event)
  // ruleid: bal-nitro-fetch-url-usuario
  await fetch(body.webhook, { method: 'POST' })
  // ruleid: bal-nitro-fetch-url-usuario
  await $fetch(`${body.servidor}/api/estado`)
  const id = getRouterParam(event, 'id')
  // ok: bal-nitro-fetch-url-usuario
  await $fetch(`https://api.proveedor.com/items/${id}`)
  // ok: bal-nitro-fetch-url-usuario
  await $fetch(`/api/interno/${id}`)
  // ok: bal-nitro-fetch-url-usuario
  await $fetch(validarUrlPermitida(url as string))
  // ok: bal-nitro-fetch-url-usuario
  await $fetch('https://api.proveedor.com/estado', { query: { id } })
  return r
})
