import axios from 'axios'
import { eq } from 'drizzle-orm'

export default defineEventHandler(async (event) => {
  const u = await requerirUsuario(event)
  const { url } = await readBody(event)
  const resp = await axios.get(url, { responseType: 'arraybuffer', timeout: 5000 })
  const tipo = String(resp.headers['content-type'] || 'application/octet-stream')
  const data = `data:${tipo};base64,${Buffer.from(resp.data).toString('base64')}`
  await db.update(t.tenants).set({ logoUrl: url, logoData: data }).where(eq(t.tenants.id, u.tenantId))
  return { ok: true, tipo, bytes: resp.data.byteLength, vista: data.slice(0, 2000) }
})
