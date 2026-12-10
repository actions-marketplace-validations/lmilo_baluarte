from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
# ruleid: bal-fastapi-cors-comodin-credenciales
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"])
# ok: bal-fastapi-cors-comodin-credenciales
app.add_middleware(CORSMiddleware, allow_origins=["https://app.ejemplo.com"], allow_credentials=True)
# ok: bal-fastapi-cors-comodin-credenciales
app.add_middleware(CORSMiddleware, allow_origins=["*"])
