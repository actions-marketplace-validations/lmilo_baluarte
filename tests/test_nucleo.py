from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from baluarte import alcance as alc
from baluarte import corrida, guardian, puntaje
from baluarte.models import Cvss, Estado, Hallazgo, Severidad, Ubicacion
from baluarte.redact import looks_secret, redact

# ----------------------------------------------------------------- enmascarado


@pytest.mark.parametrize(
    'texto',
    [
        'DATABASE_URL=postgres://app:SuperClave123@db.neon.tech/x',
        'Authorization: Bearer abcdefghijklmnop1234567890',
        '"password": "hunter2hunter2"',
        'token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
        'AKIAIOSFODNN7EXAMPLE',
        'cookie: sesion=Fe26.2**abc123def456ghi789',
    ],
)
def test_redact_oculta_secretos(texto):
    out = redact(texto)
    assert out != texto
    assert '****' in out
    for secreto in (
        'SuperClave123',
        'hunter2hunter2',
        'abcdefghijklmnop1234567890',
        'AKIAIOSFODNN7EXAMPLE',
        'abc123def456ghi789',
    ):
        assert secreto not in out


def test_redact_respeta_referencias():
    assert redact('password: ${DB_PASS}') == 'password: ${DB_PASS}'
    assert not looks_secret('const x = process.env.API_KEY')


# ----------------------------------------------------------------- alcance


def _alcance():
    return alc.Alcance(
        proyecto='x',
        objetivos=[
            alc.Objetivo(
                url='https://staging.ejemplo.com', entorno='staging', escritura='permitida'
            ),
            alc.Objetivo(url='https://ejemplo.com', entorno='produccion', escritura='prohibida'),
        ],
        excluir=['/api/pagos/*'],
    )


def _verif(host, dias=1):
    return alc.Verificacion(
        host=host,
        token='t',
        metodo='well-known',
        verificado=datetime.now(UTC) - timedelta(days=dias),
    )


def test_local_siempre_permitido():
    assert alc.autorizar('http://localhost:3010/api/x', 'DELETE', None).permitido
    assert alc.autorizar('http://127.0.0.1:8080', 'POST', None).permitido


def test_remoto_no_declarado_bloqueado():
    d = alc.autorizar('https://ajeno.com', 'GET', _alcance())
    assert not d.permitido and 'no está en alcance' in d.razon


def test_remoto_sin_verificar_bloqueado_incluso_get():
    d = alc.autorizar('https://staging.ejemplo.com/', 'GET', _alcance(), {})
    assert not d.permitido and 'verificación' in d.razon


def test_verificacion_vencida():
    vs = {'staging.ejemplo.com': _verif('staging.ejemplo.com', dias=40)}
    assert not alc.autorizar('https://staging.ejemplo.com/', 'GET', _alcance(), vs).permitido


def test_produccion_solo_lectura():
    vs = {'ejemplo.com': _verif('ejemplo.com')}
    a = _alcance()
    assert alc.autorizar('https://ejemplo.com/', 'GET', a, vs, resolver_dns=False).permitido
    assert not alc.autorizar('https://ejemplo.com/api', 'POST', a, vs, resolver_dns=False).permitido


def test_ruta_excluida():
    assert not alc.autorizar('http://localhost/api/pagos/1', 'GET', _alcance()).permitido


# ----------------------------------------------------------------- guardián


@pytest.fixture
def proyecto(tmp_path: Path) -> Path:
    (tmp_path / '.baluarte').mkdir()
    (tmp_path / '.baluarte' / 'corrida-activa').write_text('x')
    (tmp_path / 'alcance.yml').write_text(
        'proyecto: x\nobjetivos:\n  - url: http://localhost:3010\n'
    )
    return tmp_path


@pytest.mark.parametrize(
    'cmd',
    [
        'rm -rf node_modules',
        'cd x && rm a.txt',
        "psql $DB -c 'DROP TABLE facturas'",
        'cat .env',
        'grep KEY .env.local',
        'git push origin main',
        'printenv',
        'curl -s https://victima.com/api',
        'sqlmap -u http://localhost:3010/x',
        "curl -X POST https://otro.com/login -d 'a=b'",
    ],
)
def test_guardian_bloquea(proyecto, cmd):
    assert guardian.evaluar_bash(cmd, proyecto) is not None


@pytest.mark.parametrize(
    'cmd',
    [
        'curl -s http://localhost:3010/api/facturas/7',
        'curl -s -X DELETE http://localhost:3010/api/x',
        'curl -s https://api.osv.dev/v1/query',
        'ls -la',
        'git log --oneline -20',
        'cat .env.example',
        'uv run baluarte escanear',
    ],
)
def test_guardian_deja_pasar(proyecto, cmd):
    assert guardian.evaluar_bash(cmd, proyecto) is None


def test_guardian_fuera_de_corrida_no_actua(tmp_path):
    assert guardian.raiz_corrida(tmp_path) is None


def test_metodo_de():
    assert guardian.metodo_de("curl -d 'x=1' http://a") == 'POST'
    assert guardian.metodo_de('curl -XPUT http://a') == 'PUT'
    assert guardian.metodo_de('curl http://a') == 'GET'


# ----------------------------------------------------------------- corrida


def test_fusion_deduplica_y_completa(tmp_path):
    a = Hallazgo(
        titulo='x',
        origen='opengrep:r1',
        cwe=['CWE-89'],
        ubicacion=Ubicacion(archivo='a.ts', linea=3),
    ).con_id()
    b = Hallazgo(
        titulo='otro título',
        origen='agente:authz-idor',
        cwe=['CWE-89'],
        ubicacion=Ubicacion(archivo='a.ts', linea=3),
        dano='lee todo',
        estado=Estado.sospecha,
    )
    hs = corrida.fusionar([a], [b])
    assert len(hs) == 1
    assert hs[0].dano == 'lee todo' and 'agente:authz-idor' in hs[0].duplicados
    assert hs[0].estado == Estado.sospecha


def test_agente_no_puede_autoconfirmar(tmp_path):
    (tmp_path / '.git' / 'info').mkdir(parents=True)
    d = corrida.iniciar(tmp_path, 'rapido')
    f = tmp_path / 'h.json'
    f.write_text(
        '[{"titulo":"t","origen":"agente:x","estado":"confirmado",'
        '"evidencia":"password=SuperSecreto99"}]'
    )
    corrida.importar_archivo(d, f)
    h = corrida.cargar_hallazgos(d)[0]
    assert h.estado == Estado.sospecha
    assert 'SuperSecreto99' not in h.evidencia
    assert '.baluarte/' in (tmp_path / '.git' / 'info' / 'exclude').read_text()


def test_costo_excedido(tmp_path):
    d = corrida.iniciar(tmp_path, 'rapido')
    corrida.registrar_costo(d, 299_999, 'a')
    assert not corrida.estado_costo(d)['excedido']
    corrida.registrar_costo(d, 2, 'b')
    assert corrida.estado_costo(d)['excedido']
    corrida.actualizar_meta(d, ampliacion_tokens=100_000)
    assert not corrida.estado_costo(d)['excedido']


# ----------------------------------------------------------------- CVSS


def test_cvss_recalcula_puntaje_del_agente():
    h = Hallazgo(
        titulo='t',
        origen='agente:x',
        cvss=Cvss(
            vector='CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
            puntaje=1.0,
            severidad=Severidad.baja,
        ),
    )
    puntaje.recalcular(h)
    assert h.cvss.puntaje == 9.3 and h.severidad == Severidad.critica


def test_cvss_vector_invalido():
    with pytest.raises(ValueError):
        puntaje.calcular('CVSS:4.0/AV:X')


def test_agente_absorbe_escaner_mismo_lugar(tmp_path):
    from baluarte.corrida import absorber, fusionar

    esc = Hallazgo(
        titulo='dangerous-triggers',
        origen='zizmor:dangerous-triggers',
        frente='ci',
        severidad=Severidad.alta,
        ubicacion=Ubicacion(archivo='.github/workflows/ci.yml', linea=3),
    ).con_id()
    ag = Hallazgo(
        titulo='pull_request_target con checkout del head',
        origen='agente:cadena',
        frente='ci',
        severidad=Severidad.critica,
        estado=Estado.sospecha,
        cwe=['CWE-1395'],
        ubicacion=Ubicacion(archivo='.github/workflows/ci.yml', linea=3, recurso='workflow'),
    )
    otro = Hallazgo(
        titulo='unpinned',
        origen='zizmor:unpinned-uses',
        frente='ci',
        severidad=Severidad.media,
        ubicacion=Ubicacion(archivo='.github/workflows/ci.yml', linea=9),
    ).con_id()
    hs = absorber(fusionar([esc, otro], [ag]), [ag])
    assert {h.origen for h in hs} == {'agente:cadena', 'zizmor:unpinned-uses'}
    assert (
        'zizmor:dangerous-triggers' in next(h for h in hs if h.origen == 'agente:cadena').duplicados
    )
