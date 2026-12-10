const orden = getQuery(event).orden
// ruleid: bal-drizzle-sql-raw-dinamico
await db.execute(sql`select * from glosas order by ${sql.raw(`${orden} desc`)}`)
// ruleid: bal-drizzle-sql-raw-dinamico
const filtro = sql.raw("estado = '" + estado + "'")
// ruleid: bal-drizzle-sql-raw-dinamico
const where = sql.raw(query.where)
// ok: bal-drizzle-sql-raw-dinamico
const s1 = sql.raw('now()')
// ok: bal-drizzle-sql-raw-dinamico
const s2 = sql.raw(ORDEN_POR_DEFECTO)
// ok: bal-drizzle-sql-raw-dinamico
const s3 = sql`select * from glosas where estado = ${estado}`
