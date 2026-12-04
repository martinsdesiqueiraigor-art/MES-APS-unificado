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
