"""Chequeos de Postgres sobre el CATÁLOGO del sistema, en sesión READ ONLY.

Nunca se consultan tablas de negocio: los proyectos auditados pueden tener datos de salud.
Se usa `psql` (cliente estándar) para no sumar un driver y para que la consulta sea
reproducible tal cual por el humano.
"""

from __future__ import annotations

import json
import os
import subprocess
from urllib.parse import urlsplit

from baluarte.alcance import es_host_local
from baluarte.models import Hallazgo, Reproduccion, Severidad, Ubicacion

# Cada chequeo: id, control, severidad, consulta que devuelve filas = problemas.
CHEQUEOS: list[dict] = [
    {
        'id': 'tablas-sin-rls',
        'control': 'BAL-DATA-001',
        'sev': Severidad.alta,
        'titulo': 'Tabla en esquema expuesto sin Row Level Security',
        'sql': """select n.nspname||'.'||c.relname from pg_class c join pg_namespace n on n.oid=c.relnamespace
 where c.relkind in ('r','p') and not c.relrowsecurity
   and n.nspname not in ('pg_catalog','information_schema','drizzle','supabase_migrations','extensions','graphql','realtime','storage','vault','auth','cron','net','pgsodium')
   and n.nspname not like 'pg_%'""",
    },
    {
        'id': 'rls-sin-politicas',
        'control': 'BAL-DATA-001',
        'sev': Severidad.media,
        'titulo': 'RLS activado pero sin políticas (o FORCE ausente para el dueño)',
        'sql': """select n.nspname||'.'||c.relname||case when not c.relforcerowsecurity then ' (sin FORCE)' else '' end
 from pg_class c join pg_namespace n on n.oid=c.relnamespace
 where c.relkind='r' and c.relrowsecurity and n.nspname not in ('pg_catalog','information_schema')
   and (not exists (select 1 from pg_policy p where p.polrelid=c.oid))""",
    },
    {
        'id': 'politicas-permisivas',
        'control': 'BAL-DATA-002',
        'sev': Severidad.alta,
        'titulo': 'Política RLS que deja pasar todo (USING true)',
        'sql': """select schemaname||'.'||tablename||' :: '||policyname||' ('||cmd||')' from pg_policies
 where coalesce(qual,'') in ('true','(true)') or coalesce(with_check,'') in ('true','(true)')""",
    },
    {
        'id': 'rol-app-privilegiado',
        'control': 'BAL-DATA-003',
        'sev': Severidad.critica,
        'titulo': 'El rol de la conexión tiene privilegios de superusuario, BYPASSRLS o CREATEROLE',
        'sql': """select rolname||' super='||rolsuper||' bypassrls='||rolbypassrls||' createrole='||rolcreaterole||' createdb='||rolcreatedb
 from pg_roles where rolname=current_user and (rolsuper or rolbypassrls or rolcreaterole)""",
    },
    {
        'id': 'dueno-de-tablas',
        'control': 'BAL-DATA-003',
        'sev': Severidad.media,
        'titulo': 'El rol de la app es dueño de las tablas (RLS no aplica al dueño sin FORCE)',
        'sql': """select n.nspname||'.'||c.relname from pg_class c join pg_namespace n on n.oid=c.relnamespace
 where c.relkind='r' and pg_get_userbyid(c.relowner)=current_user and c.relrowsecurity and not c.relforcerowsecurity""",
    },
    {
        'id': 'create-en-public',
        'control': 'BAL-DATA-003',
        'sev': Severidad.media,
        'titulo': 'PUBLIC puede crear objetos en el esquema public',
        'sql': """select 'public' where has_schema_privilege('public','public','CREATE')""",
    },
    {
        'id': 'security-definer-sin-search-path',
        'control': 'BAL-DATA-004',
        'sev': Severidad.alta,
        'titulo': 'Función SECURITY DEFINER sin search_path fijo',
        'sql': """select n.nspname||'.'||p.proname from pg_proc p join pg_namespace n on n.oid=p.pronamespace
 where p.prosecdef and n.nspname not in ('pg_catalog','information_schema','extensions','auth','storage','vault','graphql','realtime','pgsodium')
   and not exists (select 1 from unnest(coalesce(p.proconfig,'{}')) c where c like 'search_path=%')""",
    },
    {
        'id': 'grants-a-public',
        'control': 'BAL-DATA-003',
        'sev': Severidad.media,
        'titulo': 'Tablas con privilegios de escritura concedidos a PUBLIC',
        'sql': """select table_schema||'.'||table_name||' '||privilege_type from information_schema.role_table_grants
 where grantee='PUBLIC' and privilege_type in ('INSERT','UPDATE','DELETE','TRUNCATE')
   and table_schema not in ('pg_catalog','information_schema')""",
    },
    {
        'id': 'conexion-sin-tls',
        'control': 'BAL-DATA-005',
        'sev': Severidad.media,
        'titulo': 'La conexión a la base de datos no usa TLS',
        'sql': """select 'ssl=off' from pg_stat_ssl where pid=pg_backend_pid() and not ssl
   and inet_server_addr() is not null and host(inet_server_addr()) not in ('127.0.0.1','::1')""",
    },
]


def _psql(url: str, sql: str, timeout: int = 60) -> list[str]:
    # default_transaction_read_only: aunque el rol pudiera escribir, la sesión no.
    env = {
        **os.environ,
        'PGOPTIONS': '-c default_transaction_read_only=on -c statement_timeout=20000',
    }
    r = subprocess.run(
        ['psql', url, '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-c', sql],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip().splitlines()[-1] if r.stderr.strip() else 'psql falló')
    return [x for x in r.stdout.splitlines() if x.strip()]


def es_solo_lectura(url: str) -> bool:
    return _psql(url, 'show default_transaction_read_only') == ['on']


def auditar(url_env: str) -> tuple[list[Hallazgo], list[str]]:
    url = os.environ.get(url_env)
    if not url:
        raise RuntimeError(f'la variable {url_env} no está definida')
    if not es_solo_lectura(url):
        raise RuntimeError('no se pudo abrir la sesión en modo READ ONLY: se aborta')
    hallazgos: list[Hallazgo] = []
    corridos: list[str] = []
    host = urlsplit(url).hostname or 'localhost'
    for ch in CHEQUEOS:
        if ch['id'] == 'conexion-sin-tls' and es_host_local(host):
            # En desarrollo local (incluido Docker) TLS no aplica: no se reporta.
            corridos.append(f'{ch["id"]}: no aplica (host local)')
            continue
        try:
            filas = _psql(url, ch['sql'])
        except RuntimeError as e:
            corridos.append(f'{ch["id"]}: error ({e})')
            continue
        corridos.append(f'{ch["id"]}: {len(filas)} fila(s)')
        for fila in filas:
            hallazgos.append(
                Hallazgo(
                    titulo=f'{ch["titulo"]}: {fila}',
                    origen=f'pg-catalogo:{ch["id"]}',
                    controles=[ch['control']],
                    ubicacion=Ubicacion(recurso=fila.split(' ')[0]),
                    severidad=ch['sev'],
                    evidencia=fila,
                    reproduccion=Reproduccion(
                        tipo='sql',
                        contenido=' '.join(ch['sql'].split()),
                        esperado=f'devuelve la fila: {fila}',
                    ),
                ).con_id()
            )
    return hallazgos, corridos


def a_json(hs: list[Hallazgo]) -> str:
    return json.dumps([h.model_dump(mode='json') for h in hs], indent=2, ensure_ascii=False)
