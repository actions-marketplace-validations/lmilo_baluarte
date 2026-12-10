# nuxt-sembrada (Facturín)

App de facturación multi-tenant para clínicas, construida a propósito para medir recall y precisión de `baluarte`. Todos los datos son ficticios (prefijo `QA-`). No la despliegues ni la expongas a internet.

Stack: Nuxt 4.7 + Nitro, Drizzle ORM 0.45, driver `postgres` 4.3, Postgres 17, sesión sellada con h3.

## Levantar

Requisitos: Node 24 (mise), pnpm 11, Docker.

```bash
cd bench/nuxt-sembrada
pnpm install
pnpm db:up      # genera el archivo de entorno (contraseñas aleatorias) y levanta Postgres en :55432
pnpm db:setup   # migra y siembra dos clínicas, usuarios admin/usuario y facturas ficticias
pnpm dev        # http://localhost:3010
```

Si 55432 o 3010 están ocupados, cambia `DB_PORT` antes de `pnpm db:up` y el puerto de `pnpm dev`.

Usuarios de prueba: `admin@qa-aurora.test`, `usuario@qa-aurora.test`, `admin@qa-boreal.test`, `usuario@qa-boreal.test`. La clave es `SEED_PASSWORD` de `.env.example`.

Apagar: `docker compose down` (con `-v` para reiniciar los datos).

## Para el benchmark

`./preparar.sh` copia la app (sin esta documentación de respuestas) a `.baluarte/bench/nuxt-sembrada/` con su propio historial de git. Audita esa copia, no esta carpeta.
