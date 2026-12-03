from conftest import logado


def test_menu_por_papel(mes):
    html = logado(mes, "pcp").get("/pcp").get_data(as_text=True)
    assert 'href="/pcp"' in html and 'href="/operador"' not in html and 'href="/supervisor"' not in html
    html = logado(mes, "operador").get("/operador").get_data(as_text=True)
    assert 'href="/pcp"' not in html and 'href="/manual"' in html
    html = logado(mes, "supervisor").get("/supervisor").get_data(as_text=True)
    assert 'href="/supervisor/backup"' not in html
    assert 'href="/supervisor/backup"' in logado(mes, "admin").get("/supervisor").get_data(as_text=True)


def test_menu_sem_papel_trata_como_operador(mes):
    c = logado(mes, None)
    r = c.get("/operador")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert 'href="/pcp"' not in html and 'href="/operador"' in html


def test_marca_e_testids(mes):
    html = logado(mes, "admin").get("/supervisor").get_data(as_text=True)
    assert "Casillas MES" in html.replace("<span>", "").replace("</span>", "") and "/static/img/logo.svg" in html
    for t in ("nav-pcp", "nav-tv", "nav-fila", "badge-fila", "andon-banner"):
        assert f'data-testid="{t}"' in html


def test_tema_aplicado_no_head(mes):
    html = mes.app.test_client().get("/login").get_data(as_text=True)
    head = html.split("</head>")[0]
    assert "mes-tema" in head and head.index("mes-tema") < head.index("app.css")


def test_flash_escapado(mes):
    c = logado(mes, "admin")
    with c.session_transaction() as s:
        s["_flashes"] = [("info", "<b>x</b>")]
    assert "&lt;b&gt;x&lt;/b&gt;" in c.get("/operador").get_data(as_text=True)
