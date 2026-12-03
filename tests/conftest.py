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
