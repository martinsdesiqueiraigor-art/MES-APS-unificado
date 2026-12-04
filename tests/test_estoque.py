import sqlite3

def _tabelas(mes):
    rows = mes.query("SELECT name FROM sqlite_master WHERE type='table'")
    return {r["name"] for r in rows}

def _conn(mes):
    c = sqlite3.connect(mes.DB_NAME)
    c.execute("PRAGMA foreign_keys=ON")
    return c

def test_tabelas_existem(mes):
    t = _tabelas(mes)
    assert "categorias_estoque" in t
    assert "itens_estoque" in t
    assert "movimentos_estoque" in t

def test_check_unidade(mes):
    import pytest
    with _conn(mes) as c:
        c.execute("INSERT INTO itens_estoque (codigo, nome, unidade, saldo_atual, estoque_minimo, ativo) "
                  "VALUES ('X1','Teste','un', 0, 0, 1)")
        with pytest.raises(sqlite3.IntegrityError):
            c.execute("INSERT INTO itens_estoque (codigo, nome, unidade, saldo_atual, estoque_minimo, ativo) "
                      "VALUES ('X2','Teste','litro', 0, 0, 1)")

def test_check_tipo_movimento(mes):
    import pytest
    with _conn(mes) as c:
        c.execute("INSERT INTO itens_estoque (codigo, nome, unidade, saldo_atual, estoque_minimo, ativo) "
                  "VALUES ('X3','Teste','un', 5, 0, 1)")
        item_id = c.execute("SELECT id FROM itens_estoque WHERE codigo='X3'").fetchone()[0]
        with pytest.raises(sqlite3.IntegrityError):
            c.execute("INSERT INTO movimentos_estoque (item_id, tipo, quantidade, motivo, usuario) "
                      "VALUES (?, 'transferencia', 1, 'ajuste', 'admin')", (item_id,))

def test_categorias_crud(mes):
    from conftest import logado, csrf
    c = logado(mes, "admin")
    r = c.get("/supervisor/estoque/categorias")
    assert r.status_code == 200
    tok = csrf(c, "/supervisor/estoque/categorias")
    r = c.post("/supervisor/estoque/categorias/nova",
               data={"nome": "Matéria-prima", "_csrf_token": tok})
    assert r.status_code in (200, 302)
    linha = mes.query("SELECT * FROM categorias_estoque WHERE nome = 'Matéria-prima'", one=True)
    assert linha is not None and linha["ativo"] == 1
    cid = linha["id"]
    r = c.post(f"/supervisor/estoque/categorias/renomear/{cid}",
               data={"nome": "Matéria Prima", "_csrf_token": tok})
    assert r.status_code in (200, 302)
    ren = mes.query("SELECT nome FROM categorias_estoque WHERE id = ?", (cid,), one=True)
    assert ren["nome"] == "Matéria Prima"
    r = c.post(f"/supervisor/estoque/categorias/desativar/{cid}",
               data={"_csrf_token": tok})
    assert r.status_code in (200, 302)
    des = mes.query("SELECT ativo FROM categorias_estoque WHERE id = ?", (cid,), one=True)
    assert des["ativo"] == 0

def test_categorias_operador_negado(mes):
    from conftest import logado
    c = logado(mes, "operador")
    r = c.get("/supervisor/estoque/categorias", follow_redirects=False)
    assert r.status_code in (302, 403)

def _cria_categoria(mes, nome="Matéria-prima"):
    mes.query("INSERT INTO categorias_estoque (nome, ativo) VALUES (?, 1)", (nome,), commit=True)
    return mes.query("SELECT id FROM categorias_estoque WHERE nome = ?", (nome,), one=True)["id"]

def test_item_crud(mes):
    from conftest import logado, csrf
    c = logado(mes, "admin")
    cid = _cria_categoria(mes)
    tok = csrf(c, "/supervisor/estoque/categorias")
    r = c.get("/supervisor/estoque/item/novo")
    assert r.status_code == 200
    r = c.post("/supervisor/estoque/item/novo", data={
        "_csrf_token": tok, "codigo": "CH-01", "nome": "Chapa 3mm",
        "categoria_id": str(cid), "unidade": "m", "estoque_minimo": "10",
        "localizacao": "Rua A", "ativo": "1"}, follow_redirects=False)
    assert r.status_code in (200, 302)
    it = mes.query("SELECT * FROM itens_estoque WHERE codigo = 'CH-01'", one=True)
    assert it is not None and float(it["estoque_minimo"]) == 10.0
    iid = it["id"]
    r = c.get(f"/supervisor/estoque/item/editar/{iid}")
    assert r.status_code == 200
    r = c.post(f"/supervisor/estoque/item/editar/{iid}", data={
        "_csrf_token": tok, "codigo": "CH-01", "nome": "Chapa 3mm Polida",
        "categoria_id": str(cid), "unidade": "m", "estoque_minimo": "12",
        "localizacao": "Rua B", "ativo": "1"}, follow_redirects=False)
    assert r.status_code in (200, 302)
    up = mes.query("SELECT * FROM itens_estoque WHERE id = ?", (iid,), one=True)
    assert up["nome"] == "Chapa 3mm Polida"
    assert float(up["estoque_minimo"]) == 12.0

def test_item_operador_negado(mes):
    from conftest import logado
    c = logado(mes, "operador")
    r = c.get("/supervisor/estoque/item/novo", follow_redirects=False)
    assert r.status_code in (302, 403)

def _cria_item(mes, codigo="IT-1", saldo=0.0, minimo=0.0):
    mes.query("INSERT INTO itens_estoque (codigo, nome, unidade, saldo_atual, estoque_minimo, ativo) "
              "VALUES (?, 'Item teste', 'un', ?, ?, 1)", (codigo, saldo, minimo), commit=True)
    return mes.query("SELECT id FROM itens_estoque WHERE codigo = ?", (codigo,), one=True)["id"]

def test_entrada(mes):
    from conftest import logado, csrf
    iid = _cria_item(mes, "E1", saldo=5.0)
    c = logado(mes, "operador")
    tok = csrf(c, "/operador")
    r = c.post("/estoque/movimentar", data={
        "_csrf_token": tok, "item_id": str(iid), "tipo": "entrada",
        "quantidade": "10", "motivo": "compra", "observacao": "NF 123"},
        follow_redirects=False)
    assert r.status_code in (200, 302)
    it = mes.query("SELECT saldo_atual FROM itens_estoque WHERE id = ?", (iid,), one=True)
    assert float(it["saldo_atual"]) == 15.0
    mov = mes.query("SELECT * FROM movimentos_estoque WHERE item_id = ?", (iid,), one=True)
    assert mov and mov["tipo"] == "entrada" and float(mov["quantidade"]) == 10.0

def test_saida(mes):
    from conftest import logado, csrf
    iid = _cria_item(mes, "S1", saldo=10.0)
    c = logado(mes, "operador")
    tok = csrf(c, "/operador")
    r = c.post("/estoque/movimentar", data={
        "_csrf_token": tok, "item_id": str(iid), "tipo": "saida",
        "quantidade": "4", "motivo": "consumo", "observacao": ""},
        follow_redirects=False)
    assert r.status_code in (200, 302)
    it = mes.query("SELECT saldo_atual FROM itens_estoque WHERE id = ?", (iid,), one=True)
    assert float(it["saldo_atual"]) == 6.0

def test_saida_maior_que_saldo(mes):
    from conftest import logado, csrf
    iid = _cria_item(mes, "S2", saldo=3.0)
    c = logado(mes, "operador")
    tok = csrf(c, "/operador")
    r = c.post("/estoque/movimentar", data={
        "_csrf_token": tok, "item_id": str(iid), "tipo": "saida",
        "quantidade": "99", "motivo": "consumo", "observacao": ""},
        follow_redirects=False)
    assert r.status_code == 400
    it = mes.query("SELECT saldo_atual FROM itens_estoque WHERE id = ?", (iid,), one=True)
    assert float(it["saldo_atual"]) == 3.0
    assert mes.query("SELECT COUNT(*) AS n FROM movimentos_estoque WHERE item_id = ?", (iid,), one=True)["n"] == 0

def test_estoque_abre_para_operador(mes):
    from conftest import logado
    c = logado(mes, "operador")
    r = c.get("/estoque")
    assert r.status_code == 200
    assert "Traceback" not in r.get_data(as_text=True)

def test_estoque_sem_cor_antiga(mes):
    import pathlib
    from conftest import ROOT
    txt = pathlib.Path(ROOT, "templates/telas", "estoque.html").read_text(encoding="utf-8").lower()
    for cor in ["#0d1b2a","#111927","#1a2a3a","#0a0e17","#4fc3f7","#78909c"]:
        assert cor not in txt, cor

def test_estoque_mostra_cards_e_linha(mes):
    from conftest import logado
    _cria_item(mes, "VIS1", saldo=7.0, minimo=2.0)
    c = logado(mes, "supervisor")
    html = c.get("/estoque").get_data(as_text=True)
    assert 'data-testid="estoque-cards"' in html
    assert 'data-testid="estoque-tabela"' in html
    assert "VIS1" in html

def test_historico_filtra(mes):
    from conftest import logado, csrf
    iid = _cria_item(mes, "H1", saldo=10.0)
    c = logado(mes, "operador")
    tok = csrf(c, "/operador")
    c.post("/estoque/movimentar", data={"_csrf_token": tok, "item_id": str(iid),
        "tipo": "entrada", "quantidade": "2", "motivo": "compra"}, follow_redirects=False)
    c.post("/estoque/movimentar", data={"_csrf_token": tok, "item_id": str(iid),
        "tipo": "saida", "quantidade": "1", "motivo": "consumo"}, follow_redirects=False)
    html = c.get(f"/estoque/historico?item_id={iid}").get_data(as_text=True)
    assert "H1" in html
    html_ent = c.get(f"/estoque/historico?item_id={iid}&tipo=entrada").get_data(as_text=True)
    assert "H1" in html_ent
    html_sem = c.get("/estoque/historico?item_id=" + str(iid) + "&tipo=saida").get_data(as_text=True)
    assert "H1" in html_sem

def test_alerta_estoque_no_menu(mes):
    from conftest import logado
    _cria_item(mes, "BAIXO1", saldo=1.0, minimo=5.0)
    _cria_item(mes, "OK1", saldo=10.0, minimo=2.0)
    c = logado(mes, "operador")
    r = c.get("/estoque/alertas/count")
    assert r.status_code == 200
    j = r.get_json()
    assert j["alertas"] == 1

def test_csv_estoque(mes):
    from conftest import logado
    _cria_item(mes, "CSV1", saldo=3.0, minimo=1.0)
    c = logado(mes, "operador")
    r = c.get("/estoque/csv")
    assert r.status_code == 200
    assert r.mimetype == "text/csv"
    txt = r.get_data(as_text=True)
    assert "CSV1" in txt
    assert "codigo" in txt.lower()
