import importlib, os, re, sys, tempfile
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

@pytest.fixture()
def mes(monkeypatch):
    d = tempfile.mkdtemp()
    monkeypatch.setenv("MES_DATA_DIR", d)
    monkeypatch.setenv("DB_PATH", os.path.join(d, "producao.db"))
    monkeypatch.setenv("BACKUP_DIR", os.path.join(d, "backups"))
    monkeypatch.setenv("UPLOAD_DIR", os.path.join(d, "uploads"))
    monkeypatch.setenv("MES_ADMIN_PASSWORD", "SenhaForte9")
    monkeypatch.setenv("MES_DEMO_DATA", "true")
    monkeypatch.delenv("SECRET_KEY", raising=False)
    sys.path.insert(0, ROOT)
    sys.modules.pop("mes_aps", None)
    mod = importlib.import_module("mes_aps")
    mod.app.config["TESTING"] = True
    yield mod
    sys.modules.pop("mes_aps", None)

def csrf(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'csrf-token" content="([^"]+)"', html).group(1)

def entrar(mes, matricula, senha):
    c = mes.app.test_client()
    c.post("/login", data={"matricula": matricula, "senha": senha, "_csrf_token": csrf(c)})
    return c

def logado(mes, papel):
    """Cliente logado com o papel pedido e sem troca de senha pendente."""
    if papel == "admin":
        mes.query("UPDATE operadores SET must_change_password = 0 WHERE matricula = 'admin'", commit=True)
        return entrar(mes, "admin", "SenhaForte9")
    mat = f"t_{papel or 'nulo'}"
    if not mes.query("SELECT 1 FROM operadores WHERE matricula = ?", (mat,), one=True):
        mes.query("INSERT INTO operadores (matricula, nome, turno, senha, papel, must_change_password, ativo) "
                  "VALUES (?, ?, 'Turno A', ?, ?, 0, 1)",
                  (mat, f"Teste {papel}", mes.gerar_hash_senha("SenhaTeste9"), papel), commit=True)
    return entrar(mes, mat, "SenhaTeste9")
