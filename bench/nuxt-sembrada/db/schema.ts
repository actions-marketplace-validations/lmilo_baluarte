import { pgTable, serial, integer, text, numeric, timestamp } from 'drizzle-orm/pg-core'

export const tenants = pgTable('tenants', {
  id: serial('id').primaryKey(),
  nombre: text('nombre').notNull(),
  slug: text('slug').notNull().unique(),
  logoUrl: text('logo_url'),
  logoData: text('logo_data')
})

export const usuarios = pgTable('usuarios', {
  id: serial('id').primaryKey(),
  tenantId: integer('tenant_id').notNull().references(() => tenants.id),
  email: text('email').notNull().unique(),
  nombre: text('nombre').notNull(),
  rol: text('rol').notNull().default('usuario'),
  passwordHash: text('password_hash').notNull(),
  creadoEn: timestamp('creado_en').defaultNow().notNull()
})

export const pacientes = pgTable('pacientes', {
  id: serial('id').primaryKey(),
  tenantId: integer('tenant_id').notNull().references(() => tenants.id),
  nombre: text('nombre').notNull(),
  documento: text('documento').notNull(),
  email: text('email')
})

export const facturas = pgTable('facturas', {
  id: serial('id').primaryKey(),
  tenantId: integer('tenant_id').notNull().references(() => tenants.id),
  pacienteId: integer('paciente_id').notNull().references(() => pacientes.id),
  numero: text('numero').notNull(),
  estado: text('estado').notNull().default('borrador'),
  subtotal: numeric('subtotal', { precision: 12, scale: 2 }).notNull().default('0'),
  descuentoPct: integer('descuento_pct').notNull().default(0),
  total: numeric('total', { precision: 12, scale: 2 }).notNull().default('0'),
  notas: text('notas'),
  creadoPor: integer('creado_por').references(() => usuarios.id),
  creadoEn: timestamp('creado_en').defaultNow().notNull()
})

export const facturaItems = pgTable('factura_items', {
  id: serial('id').primaryKey(),
  tenantId: integer('tenant_id').notNull().references(() => tenants.id),
  facturaId: integer('factura_id').notNull().references(() => facturas.id),
  descripcion: text('descripcion').notNull(),
  cantidad: integer('cantidad').notNull(),
  precioUnitario: numeric('precio_unitario', { precision: 12, scale: 2 }).notNull()
})

export const pagos = pgTable('pagos', {
  id: serial('id').primaryKey(),
  tenantId: integer('tenant_id').notNull().references(() => tenants.id),
  facturaId: integer('factura_id').notNull().references(() => facturas.id),
  monto: numeric('monto', { precision: 12, scale: 2 }).notNull(),
  metodo: text('metodo').notNull(),
  creadoEn: timestamp('creado_en').defaultNow().notNull()
})

export const exportaciones = pgTable('exportaciones', {
  token: text('token').primaryKey(),
  tenantId: integer('tenant_id').notNull().references(() => tenants.id),
  creadoEn: timestamp('creado_en').defaultNow().notNull()
})
