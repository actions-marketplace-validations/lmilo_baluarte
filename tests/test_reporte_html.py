import importlib.util
import re
from pathlib import Path
from urllib.parse import urlparse

import pytest

from baluarte.catalogo import Catalogo, Control
from baluarte.models import (
    Arreglo,
    CoberturaControl,
    Estado,
    Hallazgo,
    Reproduccion,
    Resultado,
    Severidad,
    Ubicacion,
)
from baluarte.reporte import Datos, escribir
from baluarte.reporte import html as reporte_html

RAIZ = Path(__file__).resolve().parents[1]
MALO = '<script>alert(1)</script>'


def _demo() -> Datos:
    ruta = RAIZ / 'scripts' / 'demo_reporte.py'
    spec = importlib.util.spec_from_file_location('demo_reporte', ruta)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.datos()


def _malicioso() -> Datos:
    ctl = Control(id='BAL-X-001', titulo=f'Control {MALO}', frente='codigo', mapeo={'asvs': ['x']})
    h = Hallazgo(
        titulo=f'Título {MALO}',
        origen='agente:x',
        controles=['BAL-X-001'],
        estado=Estado.confirmado,
        severidad=Severidad.alta,
        ubicacion=Ubicacion(archivo='a"><img src=x onerror=alert(1)>.ts', linea=3),
        dano=MALO,
        evidencia=MALO,
        reproduccion=Reproduccion(tipo='comando', contenido=f'echo {MALO}'),
        arreglo_minimo=Arreglo(descripcion=MALO, parche=f'+ {MALO}\n- </pre>'),
    ).con_id()
    return Datos(
        proyecto=f'Proy</style>{MALO}',
        corrida={'id': 'x', 'modo': 'normal'},
        catalogo=Catalogo(version='0', controles={ctl.id: ctl}),
        hallazgos=[h],
        cobertura=[
            CoberturaControl(
                control='BAL-X-001', resultado=Resultado.falla, evidencia=MALO, hallazgos=[h.id]
            )
        ],
        ejecuciones=[{'herramienta': MALO, 'estado': 'error', 'detalle': MALO}],
        inventario={'stacks': [MALO]},
        fecha_corte=None,
        resumen_ejecutivo=MALO,
        lo_bueno=[MALO],
    )


@pytest.mark.parametrize('lang', ['es', 'en'])
def test_render_demo_no_falla(lang):
    out = reporte_html.render(_demo(), lang)
    assert out.startswith('<!DOCTYPE html>')
    assert f'<html lang="{lang}">' in out
    assert 'Facturín' in out
    assert out.count('class="hz"') == 10  # confirmados + sospechas; sin descartados ni sin triage


def test_render_vacio_no_falla():
    d = Datos(
        proyecto='vacío',
        corrida={},
        catalogo=Catalogo(version='0', controles={}),
        hallazgos=[],
        cobertura=[],
        ejecuciones=[],
        inventario={},
        fecha_corte=None,
    )
    out = reporte_html.render(d)
    assert 'SIN ACTUALIZAR' in out
    assert 'Sin hallazgos confirmados ni sospechas' in out


def test_sin_peticiones_de_red():
    out = reporte_html.render(_demo())
    # Nada que el navegador cargue solo: src, url(), @import, <link href>.
    assert not re.search(r'\bsrc\s*=\s*["\']?\s*(https?:)?//', out, re.I)
    assert not re.search(r'url\(\s*["\']?\s*(https?:)?//', out, re.I)
    assert '@import' not in out
    for link in re.findall(r'<link\b[^>]*>', out, re.I):
        assert 'href="data:' in link
    # Los únicos http(s) permitidos son enlaces de texto (<a href>) a estándares y referencias.
    # El espacio de nombres XML del SVG no es una petición.
    for url in re.findall(r'https?://[^\s"\'<>)%]+', out.replace('http://www.w3.org/2000/svg', '')):
        en_texto = re.search(r'<a\b[^>]*href="' + re.escape(url), out)
        en_codigo = url.startswith(('http://localhost', 'http://127.0.0.1'))  # contenido de pruebas
        assert en_texto or en_codigo, url
        if en_texto:
            assert urlparse(url).hostname in reporte_html.ENLACES_PERMITIDOS, url


def test_escapa_html_malicioso():
    out = reporte_html.render(_malicioso())
    assert MALO not in out
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in out
    assert '<img src=x' not in out
    assert out.count('</style>') == 1  # el nombre del proyecto no cierra el <style> del @page
    assert out.count('<script>') == 2  # solo los dos scripts propios de la plantilla


def test_escribir_pasa_lang(tmp_path):
    (p,) = escribir(_demo(), tmp_path, ['html'], lang='en')
    assert '<html lang="en">' in p.read_text(encoding='utf-8')
