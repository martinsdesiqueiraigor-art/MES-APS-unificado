import re
from conftest import csrf, entrar

def _rotas(mes, metodo):
    for r in mes.app.url_map.iter_rules():
        if r.rule.startswith(mes.AREAS_SUPERVISOR) and metodo in r.methods:
            yield re.sub(r"<[^>]+>", "x", r.rule)

def test_areas_de_gestao_fechadas_sem_login(mes):
    c = mes.app.test_client()
    for p in _rotas(mes, "GET"):
        r = c.get(p)
        assert r.status_code in (302, 401, 403), p
        if r.status_code == 302:
            assert "/login" in r.headers["Location"], p
    t = csrf(c)
    for p in _rotas(mes, "POST"):
        assert c.post(p, data={"_csrf_token": t}).status_code in (401, 403), p

def test_login_com_mensagem_generica(mes):
    c = mes.app.test_client()
    a = c.post("/login", data={"matricula": "9999", "senha": "x", "_csrf_token": csrf(c)}, follow_redirects=True).get_data(as_text=True)
    b = c.post("/login", data={"matricula": "1024", "senha": "x", "_csrf_token": csrf(c)}, follow_redirects=True).get_data(as_text=True)
    assert "Matrícula ou senha inválida" in a and "Matrícula ou senha inválida" in b

def test_bloqueio_apos_tentativas(mes):
    c = mes.app.test_client()
    for _ in range(mes.MAX_TENTATIVAS_LOGIN):
        c.post("/login", data={"matricula": "1024", "senha": "errada", "_csrf_token": csrf(c)})
    r = c.post("/login", data={"matricula": "1024", "senha": "demo123", "_csrf_token": csrf(c)}, follow_redirects=True)
    assert "Muitas tentativas" in r.get_data(as_text=True)

def test_admin_inicial_exige_troca_de_senha(mes):
    c = entrar(mes, "admin", "SenhaForte9")
    r = c.get("/supervisor")
    assert r.status_code == 302 and "/trocar-senha" in r.headers["Location"]
    c.post("/trocar-senha", data={"atual": "SenhaForte9", "nova": "NovaSenha77", "nova2": "NovaSenha77", "_csrf_token": csrf(c, "/trocar-senha")})
    assert c.get("/supervisor").status_code == 200

def test_senha_fraca_rejeitada(mes):
    assert mes.senha_aceitavel("123456")
    assert mes.senha_aceitavel("abc")
    assert mes.senha_aceitavel("UmaSenhaBoa1") is None

def test_papeis_e_backup(mes):
    mes.query("UPDATE operadores SET must_change_password=0, papel='supervisor' WHERE matricula='1026'", commit=True)
    mes.query("UPDATE operadores SET must_change_password=0, papel='admin' WHERE matricula='admin'", commit=True)
    mes.query("UPDATE operadores SET senha=? WHERE matricula='admin'", (mes.gerar_hash_senha("SenhaForte9"),), commit=True)
    op = entrar(mes, "1025", "demo123")
    assert op.get("/supervisor").status_code == 302          # operador não entra
    sup = entrar(mes, "1026", "demo123")
    assert sup.get("/supervisor").status_code == 200
    assert sup.post("/supervisor/backup/criar", data={"_csrf_token": csrf(sup, "/supervisor")}).status_code == 403
    adm = entrar(mes, "admin", "SenhaForte9")
    assert adm.post("/supervisor/backup/criar", data={"_csrf_token": csrf(adm, "/supervisor")}).status_code == 302

def test_post_sem_csrf_recusado(mes):
    c = entrar(mes, "1024", "demo123")
    assert c.post("/operador/parada", data={"motivo": "x"}).status_code == 400

def test_sem_dependencia_externa(mes):
    src = open(mes.__file__, encoding="utf-8").read().lower()
    for termo in ("emergent", "import requests", "google"):
        assert termo not in src

def test_anexo_em_disco_local(mes, tmp_path):
    import io, os
    mes.query("UPDATE operadores SET must_change_password=0, papel='supervisor' WHERE matricula='1026'", commit=True)
    sup = entrar(mes, "1026", "demo123")
    r = sup.post("/supervisor/op/OP-001/anexo", data={"_csrf_token": csrf(sup, "/supervisor"),
                 "arquivo": (io.BytesIO(b"%PDF-1.4 teste"), "desenho.pdf")}, content_type="multipart/form-data")
    assert r.status_code == 302
    assert len(os.listdir(mes.UPLOAD_DIR)) == 1
    assert sup.get("/anexo/OP-001").status_code == 200
    r = sup.post("/supervisor/op/OP-001/anexo", data={"_csrf_token": csrf(sup, "/supervisor"),
                 "arquivo": (io.BytesIO(b"x"), "mal.exe")}, content_type="multipart/form-data")
    assert len(os.listdir(mes.UPLOAD_DIR)) == 1
