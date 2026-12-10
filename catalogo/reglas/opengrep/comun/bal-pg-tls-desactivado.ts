// ruleid: bal-pg-tls-desactivado
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } })
// ruleid: bal-pg-tls-desactivado
const sql = postgres(url, { ssl: false, max: 10 })
// ruleid: bal-pg-tls-desactivado
const u = 'postgres://app@db.interno:5432/glosas?sslmode=disable'
// ok: bal-pg-tls-desactivado
const pool2 = new Pool({ connectionString: process.env.DATABASE_URL, ssl: true })
// ok: bal-pg-tls-desactivado
const sql2 = postgres(url, { ssl: 'require' })
