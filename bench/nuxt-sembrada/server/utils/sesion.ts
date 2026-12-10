import type { H3Event } from 'h3'

export interface UsuarioSesion {
  id: number
  email: string
  nombre: string
  rol: string
  tenantId: number
}

const config = {
  name: 'facturin',
  password: process.env.SESSION_SECRET || 'facturin-sesion-secreto-2024-no-cambiar-1234',
  maxAge: 60 * 60 * 24 * 30,
  cookie: { httpOnly: false, secure: false, sameSite: 'none' as const }
}

export async function abrirSesion(event: H3Event, usuario: UsuarioSesion) {
  const s = await useSession(event, config)
  await s.update({ usuario })
}

export async function cerrarSesion(event: H3Event) {
  const s = await useSession(event, config)
  await s.clear()
}

export async function usuarioActual(event: H3Event): Promise<UsuarioSesion | null> {
  const s = await useSession(event, config)
  return (s.data.usuario as UsuarioSesion) ?? null
}

export async function requerirUsuario(event: H3Event): Promise<UsuarioSesion> {
  const u = await usuarioActual(event)
  if (!u) throw createError({ statusCode: 401, statusMessage: 'No autenticado' })
  return u
}
