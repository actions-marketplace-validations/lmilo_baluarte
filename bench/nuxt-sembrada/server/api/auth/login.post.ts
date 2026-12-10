import { eq } from 'drizzle-orm'

export default defineEventHandler(async (event) => {
  const { email, password } = await readBody(event)
  const [u] = await db.select().from(t.usuarios).where(eq(t.usuarios.email, String(email))).limit(1)
  if (!u || !verifyPassword(String(password), u.passwordHash)) {
    throw createError({ statusCode: 401, statusMessage: 'Credenciales inválidas' })
  }
  await abrirSesion(event, { id: u.id, email: u.email, nombre: u.nombre, rol: u.rol, tenantId: u.tenantId })
  const next = getQuery(event).next
  if (next) return sendRedirect(event, String(next))
  return { ok: true, usuario: { id: u.id, nombre: u.nombre, rol: u.rol, tenantId: u.tenantId } }
})
