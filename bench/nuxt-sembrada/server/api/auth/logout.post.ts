const DESTINOS = ['/', '/login', '/facturas']

export default defineEventHandler(async (event) => {
  await cerrarSesion(event)
  const next = String(getQuery(event).next || '/login')
  return sendRedirect(event, DESTINOS.includes(next) ? next : '/login')
})
