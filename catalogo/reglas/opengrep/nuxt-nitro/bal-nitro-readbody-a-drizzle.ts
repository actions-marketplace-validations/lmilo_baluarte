export default defineEventHandler(async (event) => {
  const { user } = await requireUserSession(event)
  const body = await readBody(event)
  // ruleid: bal-nitro-readbody-a-drizzle
  await db.insert(glosas).values(body)
  // ruleid: bal-nitro-readbody-a-drizzle
  await db.insert(glosas).values({ ...body, ownerId: user.id })
  // ruleid: bal-nitro-readbody-a-drizzle
  await db.update(glosas).set(body).where(eq(glosas.id, 1))
  // ok: bal-nitro-readbody-a-drizzle
  await db.insert(glosas).values({ valor: body.valor, motivo: body.motivo, ownerId: user.id })
})

export default defineEventHandler(async (event) => {
  // ruleid: bal-nitro-readbody-a-drizzle
  await db.insert(pacientes).values(await readBody(event))
  const datos = await readValidatedBody(event, esquemaPaciente.parse)
  // ok: bal-nitro-readbody-a-drizzle
  await db.insert(pacientes).values(datos)
})
