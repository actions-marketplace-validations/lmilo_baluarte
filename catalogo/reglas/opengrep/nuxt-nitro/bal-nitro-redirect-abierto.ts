export default defineEventHandler(async (event) => {
  const { next } = getQuery(event)
  // ruleid: bal-nitro-redirect-abierto
  return sendRedirect(event, next as string, 302)
})

export default defineEventHandler(async (event) => {
  const destino = getQuery(event).volver
  // ok: bal-nitro-redirect-abierto
  return sendRedirect(event, safeRedirect(destino), 302)
})

export default defineEventHandler(async (event) => {
  // ok: bal-nitro-redirect-abierto
  return sendRedirect(event, '/panel', 302)
})

const route = useRoute()
// ruleid: bal-nitro-redirect-abierto
await navigateTo(route.query.redirect as string, { external: true })
// ok: bal-nitro-redirect-abierto
await navigateTo(route.query.redirect as string)
