// ruleid: bal-sql-string-dinamico
await db.execute(`select * from glosas where id = ${id}`)
// ruleid: bal-sql-string-dinamico
await pool.query("select * from pacientes where documento = '" + doc + "'")
// ruleid: bal-sql-string-dinamico
await sql.unsafe(`delete from notas where id = ${id}`)
// ok: bal-sql-string-dinamico
await pool.query('select * from pacientes where documento = $1', [doc])
// ok: bal-sql-string-dinamico
await db.execute(sql`select * from glosas where id = ${id}`)
// ok: bal-sql-string-dinamico
await db.execute('select 1')
