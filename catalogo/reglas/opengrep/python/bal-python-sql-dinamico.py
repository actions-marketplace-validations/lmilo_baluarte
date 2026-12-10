def buscar(cursor, documento, session, Paciente):
    # ruleid: bal-python-sql-dinamico
    cursor.execute(f"select * from pacientes where documento = '{documento}'")
    # ruleid: bal-python-sql-dinamico
    Paciente.objects.raw("select * from pacientes where id = %s" % documento)
    # ruleid: bal-python-sql-dinamico
    session.execute(text(f"delete from notas where id = {documento}"))
    # ok: bal-python-sql-dinamico
    cursor.execute("select * from pacientes where documento = %s", [documento])
    # ok: bal-python-sql-dinamico
    session.execute(text("select * from notas where id = :id"), {"id": documento})
