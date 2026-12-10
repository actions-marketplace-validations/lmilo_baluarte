import jwt

# ruleid: bal-python-jwt-sin-verificar
datos = jwt.decode(token, options={"verify_signature": False})
# ruleid: bal-python-jwt-sin-verificar
datos2 = jwt.decode(token, llave, algorithms=["HS256", "none"])
# ok: bal-python-jwt-sin-verificar
datos3 = jwt.decode(token, llave, algorithms=["HS256"], audience="api")
