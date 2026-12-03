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
