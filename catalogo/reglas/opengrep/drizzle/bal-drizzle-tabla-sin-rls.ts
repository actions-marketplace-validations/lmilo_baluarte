import { pgTable, pgPolicy, integer, text } from 'drizzle-orm/pg-core'

export const glosas = pgTable(
  // ok: bal-drizzle-tabla-sin-rls
  'glosas',
  { id: integer().primaryKey(), tenantId: integer().notNull() },
  (t) => [pgPolicy('glosas_tenant', { for: 'all', using: sql`tenant_id = current_setting('app.tenant')::int` })],
)

export const facturas = pgTable(
  // ruleid: bal-drizzle-tabla-sin-rls
  'facturas',
  { id: integer().primaryKey(), tenantId: integer().notNull() },
)

// ok: bal-drizzle-tabla-sin-rls
export const auditoria = pgTable('auditoria', { id: integer().primaryKey() }).enableRLS()

// ruleid: bal-drizzle-tabla-sin-rls
export const notas = pgTable('notas', { id: integer().primaryKey(), texto: text() })
