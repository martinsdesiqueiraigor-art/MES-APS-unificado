import pathlib
import pytest
from conftest import logado, ROOT

TELAS_GET = ["/operador", "/pcp", "/supervisor", "/supervisor/consulta", "/supervisor/backup",
             "/supervisor/fila", "/supervisor/saude", "/supervisor/relatorios", "/supervisor/gerenciar",
             "/supervisor/historico", "/supervisor/auditoria", "/supervisor/roteiro/gerenciar",
             "/manual", "/pcp/tv", "/trocar-senha"]


def _primeira_op(mes):
    return mes.query("SELECT num_op FROM ordens_producao ORDER BY num_op LIMIT 1", one=True)["num_op"]


@pytest.mark.parametrize("rota", TELAS_GET)
def test_tela_abre_para_admin(mes, rota):
    c = logado(mes, "admin")
    r = c.get(rota)
    assert r.status_code == 200, rota
    assert "Traceback" not in r.get_data(as_text=True)


@pytest.mark.parametrize("modelo", ["/pcp/imprimir/{}", "/pcp/acompanhar/{}"])
def test_telas_da_op_abrem(mes, modelo):
    c = logado(mes, "admin")
    assert c.get(modelo.format(_primeira_op(mes))).status_code == 200


def test_nenhum_template_embutido(mes):
    src = open(mes.__file__, encoding="utf-8").read()
    assert "render_template_string" not in src
    assert '_TEMPLATE = """' not in src


def test_sem_recurso_externo():
    for raiz in ("templates", "static/css", "static/js", "static/img"):
        for caminho in pathlib.Path(ROOT, raiz).rglob("*.*"):
            txt = caminho.read_text(encoding="utf-8")
            assert "https://" not in txt and "http://" not in txt.replace("http://www.w3.org/2000/svg", ""), caminho


@pytest.mark.parametrize("arq", ["css/app.css", "js/app.js", "img/icons.svg", "img/logo.svg", "vendor/chart.umd.min.js"])
def test_static_servido(mes, arq):
    assert mes.app.test_client().get(f"/static/{arq}").status_code == 200


def test_funcoes_de_modal_disponiveis():
    js = pathlib.Path(ROOT, "static/js/app.js").read_text(encoding="utf-8")
    for f in ("function openM(", "function closeM(", "function fillEdit("):
        assert f in js


CORES_ANTIGAS = ["#0d1b2a", "#111927", "#1a2a3a", "#0a0e17", "#4fc3f7", "#78909c", "#1a3a4a", "#1a237e"]
TELAS_MIGRADAS = [
    "_login_card",
    "login",
    "trocar_senha",
    "operador",
    "supervisor",
    "pcp",
    "consulta",
    "acompanhar",
    "roteiro_gestao",
    "fila",
    "saude",
    "relatorios",
    "gerenciar",
    "historico",
    "auditoria",
    "backup",
    "manual",
]


@pytest.mark.parametrize("tela", TELAS_MIGRADAS)
def test_telas_sem_cor_antiga(tela):
    txt = pathlib.Path(ROOT, "templates/telas", f"{tela}.html").read_text(encoding="utf-8").lower()
    for cor in CORES_ANTIGAS:
        assert cor not in txt, f"{tela}: {cor}"


TELAS_STANDALONE = ["tv", "impressao"]

@pytest.mark.parametrize("tela", TELAS_STANDALONE)
def test_telas_standalone_sem_cor_antiga(tela):
    txt = pathlib.Path(ROOT, "templates", f"{tela}.html").read_text(encoding="utf-8").lower()
    for cor in CORES_ANTIGAS:
        assert cor not in txt, f"{tela}: {cor}"

def test_operador_acao_principal(mes):
    from conftest import csrf
    c = logado(mes, "operador")
    html = c.get("/operador").get_data(as_text=True)
    assert 'class="btn btn-success btn-grande"' in html  # Iniciar
    op = mes.query("SELECT num_op FROM ordens_producao ORDER BY num_op LIMIT 1", one=True)["num_op"]
    maq = mes.query("SELECT codigo_maquina FROM maquinas LIMIT 1", one=True)["codigo_maquina"]
    c.post("/operador/iniciar", data={"op_etapa": f"{op}|10", "codigo_maquina": maq, "_csrf_token": csrf(c, "/operador")})
    html = c.get("/operador").get_data(as_text=True)
    assert 'class="crono' in html
    assert html.count("btn-grande") >= 3  # Iniciar + Fechar + Confirmar fechamento


def test_supervisor_numeros_e_atalhos(mes):
    html = logado(mes, "admin").get("/supervisor").get_data(as_text=True)
    assert html.count('class="stat') >= 4
    assert '<details class="card" id="operador"' in html
    for href in ('href="/pcp"', 'href="/supervisor/consulta"', 'href="/supervisor/fila"'):
        assert href in html.split('<main class="conteudo">')[1].split('id="andon-banner"')[0]
