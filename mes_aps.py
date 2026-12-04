# ============================================
# 🏭 MES/APS - Sistema de Apontamento de Produção
# Base unificada: independente de serviços externos
# ============================================

import sqlite3
import os
import secrets
import hashlib
import hmac
import csv
import io
import json
import bcrypt
import time
import re
import mimetypes
from contextlib import closing
from datetime import datetime, timezone, timedelta
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, send_file, abort

# --- CONFIGURAÇÕES ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("MES_DATA_DIR", os.path.join(BASE_DIR, "data"))
os.makedirs(DATA_DIR, exist_ok=True)
DB_NAME = os.environ.get("DB_PATH", os.path.join(DATA_DIR, "producao.db"))
BACKUP_DIR = os.environ.get("BACKUP_DIR", os.path.join(DATA_DIR, "backups"))
UPLOAD_DIR = os.environ.get("UPLOAD_DIR", os.path.join(DATA_DIR, "uploads"))
DEBUG = os.environ.get("FLASK_DEBUG", "False").lower() == "true"
MAX_BACKUPS = int(os.environ.get("MAX_BACKUPS", "30"))
SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() in ("1", "true", "yes")
SESSAO_HORAS = int(os.environ.get("SESSAO_HORAS", "12"))
MAX_TENTATIVAS_LOGIN = int(os.environ.get("MAX_TENTATIVAS_LOGIN", "5"))
BLOQUEIO_LOGIN_MINUTOS = int(os.environ.get("BLOQUEIO_LOGIN_MINUTOS", "15"))
DEMO_DATA = os.environ.get("MES_DEMO_DATA", "false").lower() in ("1", "true", "yes")
PAPEIS_VALIDOS = ("operador", "pcp", "supervisor", "admin")
SENHAS_FRACAS = {"123456", "1234567", "12345678", "000000", "111111", "senha", "password", "admin", "admin123"}


def _carregar_secret_key():
    """SECRET_KEY do ambiente; senão gera uma vez e guarda em DATA_DIR/.secret_key
    (assim as sessões sobrevivem a reinícios do servidor)."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    caminho = os.path.join(DATA_DIR, ".secret_key")
    try:
        with open(caminho, "r") as fh:
            chave = fh.read().strip()
            if chave:
                return chave
    except FileNotFoundError:
        pass
    chave = secrets.token_hex(32)
    fd = os.open(caminho, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(chave)
    return chave


SECRET_KEY = _carregar_secret_key()

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=SESSION_COOKIE_SECURE,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=SESSAO_HORAS),
    MAX_CONTENT_LENGTH=25 * 1024 * 1024,
)
if os.environ.get("TRUST_PROXY", "false").lower() in ("1", "true", "yes"):
    # Só ative atrás de um proxy confiável (Caddy/Nginx): faz o sistema enxergar o IP real.
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# ============================================
# FUNÇÕES DE SEGURANÇA
# ============================================

def gerar_hash_senha(senha):
    """Gera hash bcrypt (novo padrão)."""
    return bcrypt.hashpw(senha.encode(), bcrypt.gensalt()).decode()

def _is_bcrypt(h):
    return isinstance(h, str) and h.startswith(("$2a$", "$2b$", "$2y$"))

_HASH_FALSO = gerar_hash_senha("senha-inexistente")

def verificar_senha(senha_digitada, senha_hash):
    """Verifica bcrypt; aceita SHA256 legado (bancos antigos) e pede upgrade no login."""
    if not senha_hash:
        return False
    if _is_bcrypt(senha_hash):
        try:
            return bcrypt.checkpw(senha_digitada.encode(), senha_hash.encode())
        except Exception:
            return False
    return hmac.compare_digest(hashlib.sha256(senha_digitada.encode()).hexdigest(), senha_hash)

def upgrade_senha_se_legado(matricula, senha_digitada, senha_hash_atual):
    """Se a senha estiver em SHA256 e for validada, converte para bcrypt."""
    if not _is_bcrypt(senha_hash_atual):
        novo_hash = gerar_hash_senha(senha_digitada)
        query("UPDATE operadores SET senha = ? WHERE matricula = ?",
              (novo_hash, matricula), commit=True)

def senha_aceitavel(senha, atual=None):
    """Regras mínimas de senha. Devolve mensagem de erro ou None."""
    if len(senha) < 6:
        return "A senha deve ter no mínimo 6 caracteres."
    if senha.lower() in SENHAS_FRACAS:
        return "Escolha uma senha menos óbvia."
    if atual is not None and senha == atual:
        return "A nova senha deve ser diferente da atual."
    return None


def pagina(tela, aba, **ctx):
    """Renderiza templates/telas/<tela>.html (que estende base.html)."""
    return render_template(f"telas/{tela}.html", aba=aba, **ctx)

def e_supervisor(papel):
    """Supervisor e Admin têm acesso às áreas de gestão."""
    return papel in ("supervisor", "admin")

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('matricula'):
            flash('Por favor, faça login primeiro.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get('papel') != 'admin':
            log_audit('acesso_negado', 'rota', request.path, f"{session.get('matricula')} tentou {request.method} (exige admin)")
            if request.method != 'GET':
                return ('Acesso restrito ao administrador', 403)
            flash('Acesso restrito ao administrador', 'danger')
            return redirect(url_for('supervisor'))
        return f(*args, **kwargs)
    return decorated_function

# --- bloqueio de login por tentativas (persistido no banco; vale para vários workers) ---

def login_bloqueado(matricula):
    janela = f"-{BLOQUEIO_LOGIN_MINUTOS} minutes"
    por_matricula = query(
        "SELECT COUNT(*) AS c FROM login_tentativas WHERE matricula = ? AND sucesso = 0 AND criado_em >= datetime('now', ?)",
        (matricula, janela), one=True)
    por_ip = query(
        "SELECT COUNT(*) AS c FROM login_tentativas WHERE ip = ? AND sucesso = 0 AND criado_em >= datetime('now', ?)",
        (request.remote_addr or '-', janela), one=True)
    return bool((por_matricula and por_matricula['c'] >= MAX_TENTATIVAS_LOGIN) or
                (por_ip and por_ip['c'] >= MAX_TENTATIVAS_LOGIN * 4))

def registrar_tentativa_login(matricula, sucesso):
    query("INSERT INTO login_tentativas (matricula, ip, sucesso) VALUES (?, ?, ?)",
          (matricula, request.remote_addr or '-', 1 if sucesso else 0), commit=True)
    if sucesso:
        query("DELETE FROM login_tentativas WHERE matricula = ? AND sucesso = 0", (matricula,), commit=True)
    query("DELETE FROM login_tentativas WHERE criado_em < datetime('now', '-2 days')", commit=True)

ROTAS_LIVRES_TROCA_SENHA = ('trocar_senha', 'logout', 'login', 'static')

@app.before_request
def validar_sessao_usuario():
    matricula = session.get('matricula')
    if not matricula:
        return

    try:
        with closing(sqlite3.connect(DB_NAME, timeout=15)) as conn:
            conn.row_factory = sqlite3.Row
            operador = conn.execute(
                "SELECT nome, turno, papel, ativo, must_change_password FROM operadores WHERE matricula = ?",
                (matricula,),
            ).fetchone()
    except sqlite3.Error:
        app.logger.exception("Falha ao validar sessão do usuário")
        return "Não foi possível validar sua sessão no momento", 503

    if not operador or not operador['ativo']:
        session.clear()
        return redirect(url_for('login'))

    session['nome'] = operador['nome']
    session['turno'] = operador['turno']
    session['papel'] = operador['papel'] or 'operador'

    if operador['must_change_password'] and request.endpoint not in ROTAS_LIVRES_TROCA_SENHA:
        if request.method != 'GET':
            return ('Troque sua senha antes de continuar', 403)
        return redirect(url_for('trocar_senha'))


@app.after_request
def cabecalhos_de_seguranca(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'same-origin')
    return response


AREAS_SUPERVISOR = ('/pcp', '/supervisor', '/relatorio')


@app.before_request
def exigir_supervisor():
    if not request.path.startswith(AREAS_SUPERVISOR):
        return
    if not session.get('matricula'):  # falha fechada: sem login nunca entra nas áreas de gestão
        if request.method != 'GET':
            return ('Faça login primeiro', 401)
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    op = query("SELECT papel, ativo FROM operadores WHERE matricula = ?", (session['matricula'],), one=True)
    papel = (op['papel'] if op else None) or 'operador'
    session['papel'] = papel
    if op and op['ativo'] and (e_supervisor(papel) or (papel == 'pcp' and request.path.startswith('/pcp'))):
        return
    log_audit('acesso_negado', 'rota', request.path, f"{session['matricula']} tentou {request.method}")
    if request.method != 'GET':
        return ('Acesso restrito ao supervisor', 403)
    flash('Acesso restrito ao supervisor', 'danger')
    return redirect(url_for('operador'))


@app.before_request
def validar_csrf():
    if request.method not in ('POST', 'PUT', 'PATCH', 'DELETE'):
        return
    esperado = session.get('_csrf_token')
    recebido = request.form.get('_csrf_token') or request.headers.get('X-CSRF-Token')
    if not esperado or not recebido or not secrets.compare_digest(esperado, recebido):
        return 'Token CSRF ausente ou inválido', 400


@app.after_request
def incluir_csrf_em_html(response):
    if response.mimetype != 'text/html' or response.is_streamed:
        return response

    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token

    html = response.get_data(as_text=True)
    if not re.search(r'<meta\s+name=["\']csrf-token["\']', html, re.IGNORECASE):
        meta = f'<meta name="csrf-token" content="{token}">'
        html = re.sub(r'</head>', f'{meta}</head>', html, count=1, flags=re.IGNORECASE)

    def add_form_token(match):
        opening_tag = match.group(0)
        if not re.search(r'\bmethod\s*=\s*(["\']?post\b)', opening_tag, re.IGNORECASE):
            return opening_tag
        if re.search(r'\bname=["\']_csrf_token["\']', opening_tag, re.IGNORECASE):
            return opening_tag
        return opening_tag + f'<input type="hidden" name="_csrf_token" value="{token}">'

    response.set_data(re.sub(r'<form\b[^>]*>', add_form_token, html, flags=re.IGNORECASE))
    return response


# ============================================
# FUNÇÕES DE BACKUP
# ============================================

def _validate_backup(caminho):
    with closing(sqlite3.connect(caminho, timeout=15)) as check:
        result = check.execute("PRAGMA integrity_check").fetchone()
        if not result or result[0] != "ok":
            raise sqlite3.DatabaseError(
                f"Backup inválido: {result[0] if result else 'sem resultado'}"
            )
        tables = {
            row[0] for row in check.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        required = {"operadores", "ordens_producao", "apontamentos"}
        missing = required - tables
        if missing:
            raise sqlite3.DatabaseError(
                f"Backup sem tabelas essenciais: {', '.join(sorted(missing))}"
            )


def criar_backup(preservar=None):
    """Cria um snapshot consistente do banco e remove os backups mais antigos."""
    if not os.path.exists(DB_NAME):
        raise FileNotFoundError(f"Banco de dados não encontrado: {DB_NAME}")

    os.makedirs(BACKUP_DIR, exist_ok=True)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
    backup_file = os.path.join(BACKUP_DIR, f"producao_{timestamp}.db")
    temp_file = f"{backup_file}.tmp"
    try:
        with closing(sqlite3.connect(DB_NAME, timeout=15)) as source:
            with closing(sqlite3.connect(temp_file, timeout=15)) as destination:
                source.backup(destination)
        _validate_backup(temp_file)
        os.replace(temp_file, backup_file)
    finally:
        if os.path.exists(temp_file):
            os.remove(temp_file)

    backups = sorted(
        name for name in os.listdir(BACKUP_DIR)
        if _is_backup_name(name)
    )
    retained = set(sorted(backups, reverse=True)[:max(1, MAX_BACKUPS)])
    if preservar:
        retained.add(preservar)
    for old_file in backups:
        if old_file not in retained:
            os.remove(os.path.join(BACKUP_DIR, old_file))
    return backup_file


def _is_backup_name(nome_arquivo):
    return bool(re.fullmatch(r'producao_\d{8}_\d{6}(?:_\d{6})?\.db', nome_arquivo))

def listar_backups():
    """Lista todos os backups disponíveis"""
    if not os.path.exists(BACKUP_DIR):
        return []
    backups = [f for f in os.listdir(BACKUP_DIR) if _is_backup_name(f)]
    backups.sort(reverse=True)
    return backups

def restaurar_backup(nome_arquivo):
    """Valida e restaura um backup do diretório permitido."""
    if not _is_backup_name(nome_arquivo):
        raise ValueError("Nome de backup inválido")

    backup_path = os.path.join(BACKUP_DIR, nome_arquivo)
    if not os.path.exists(backup_path):
        raise FileNotFoundError("Backup não encontrado")

    _validate_backup(backup_path)

    if os.path.abspath(backup_path) == os.path.abspath(DB_NAME):
        raise ValueError("O arquivo selecionado é o banco de dados ativo")

    criar_backup(preservar=nome_arquivo)

    with closing(sqlite3.connect(backup_path, timeout=15)) as source:
        with closing(sqlite3.connect(DB_NAME, timeout=15)) as destination:
            source.backup(destination)
    return True

# ============================================
# FUNÇÕES DE BANCO DE DADOS
# ============================================

def query(sql, params=(), commit=False, one=False):
    try:
        with sqlite3.connect(DB_NAME, timeout=15) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            cursor = conn.cursor()
            cursor.execute(sql, params)
            if commit:
                conn.commit()
                return cursor.lastrowid
            result = cursor.fetchall()
            return result[0] if one and result else result
    except Exception as e:
        print(f"Erro: {e}")
        return None

def log_audit(acao, entidade, entidade_id="", detalhes=""):
    """Registra ação no log de auditoria."""
    try:
        query("""INSERT INTO audit_log (usuario, acao, entidade, entidade_id, detalhes)
                 VALUES (?, ?, ?, ?, ?)""",
              (session.get('matricula', 'system'), acao, entidade, str(entidade_id), detalhes),
              commit=True)
    except Exception as e:
        print(f"[audit] erro: {e}")

# ============================================
# INICIALIZAÇÃO DO BANCO (COM PERSISTÊNCIA)
# ============================================

def _ensure_upgrades():
    """Aplica upgrades idempotentes ao banco: WAL + auditoria + Fase 2/3/4."""
    try:
        with sqlite3.connect(DB_NAME, timeout=15) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario TEXT, acao TEXT, entidade TEXT, entidade_id TEXT,
                detalhes TEXT, data_hora TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS configuracoes (
                chave TEXT PRIMARY KEY, valor TEXT
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS login_tentativas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                matricula TEXT,
                ip TEXT,
                sucesso INTEGER DEFAULT 0,
                criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_login_tentativas ON login_tentativas (matricula, criado_em)")
            conn.execute("""CREATE TABLE IF NOT EXISTS op_anexos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                num_op TEXT,
                nome_arquivo TEXT,
                storage_path TEXT,
                content_type TEXT,
                enviado_por TEXT,
                criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )""")
            # defaults
            for k, v in [("shift_end_time", "22:00"),
                         ("min_stoppage_comment_min", "15"),
                         ("oee_target_default", "0.75"),
                         ("backup_retention_days", "30")]:
                conn.execute("INSERT OR IGNORE INTO configuracoes (chave, valor) VALUES (?, ?)", (k, v))
            # colunas novas em apontamentos
            for coldef in [
                ("justificativa_sucata", "TEXT"),
                ("status_aprovacao", "TEXT DEFAULT 'ok'"),
                ("auto_fechado", "INTEGER DEFAULT 0"),
                ("aprovador", "TEXT"),
                ("data_hora_aprovacao", "TIMESTAMP"),
                ("nota_aprovacao", "TEXT"),
            ]:
                try:
                    conn.execute(f"ALTER TABLE apontamentos ADD COLUMN {coldef[0]} {coldef[1]}")
                except sqlite3.OperationalError:
                    pass
            # colunas novas em operadores (papel, troca obrigatória de senha)
            try:
                conn.execute("ALTER TABLE operadores ADD COLUMN papel TEXT DEFAULT 'operador'")
            except sqlite3.OperationalError:
                pass
            try:
                conn.execute("ALTER TABLE operadores ADD COLUMN must_change_password INTEGER DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            # comentario em paradas
            for tbl, col in [("paradas_maquina", "comentario TEXT"),
                             ("paradas_maquina", "codigo_maquina TEXT"),
                             ("ordens_producao", "data_prometida TEXT")]:
                try:
                    conn.execute(f"ALTER TABLE {tbl} ADD COLUMN {col}")
                except sqlite3.OperationalError:
                    pass
            # Etapa 3a: estoque
        conn.execute("""CREATE TABLE IF NOT EXISTS categorias_estoque (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nome TEXT UNIQUE NOT NULL,
            ativo INTEGER DEFAULT 1
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS itens_estoque (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            codigo TEXT UNIQUE NOT NULL,
            nome TEXT NOT NULL,
            categoria_id INTEGER,
            unidade TEXT NOT NULL CHECK (unidade IN ('un','m','kg','L','jogo','pç')),
            saldo_atual REAL NOT NULL DEFAULT 0 CHECK (saldo_atual >= 0),
            estoque_minimo REAL NOT NULL DEFAULT 0,
            localizacao TEXT,
            ativo INTEGER DEFAULT 1,
            FOREIGN KEY(categoria_id) REFERENCES categorias_estoque(id)
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS movimentos_estoque (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            item_id INTEGER NOT NULL,
            tipo TEXT NOT NULL CHECK (tipo IN ('entrada','saida')),
            quantidade REAL NOT NULL CHECK (quantidade > 0),
            motivo TEXT,
            observacao TEXT,
            usuario TEXT,
            data_hora TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(item_id) REFERENCES itens_estoque(id)
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_mov_estoque_item ON movimentos_estoque (item_id, data_hora)")

        conn.commit()
    except Exception as e:
        print(f"[upgrade] {e}")

# --- Estoque: itens (Etapa 3a) ---
UNIDADES_ESTOQUE = ('un','m','kg','L','jogo','pç')

def _estoque_categorias_ativas():
    return query("SELECT * FROM categorias_estoque WHERE ativo = 1 ORDER BY nome") or []

@app.route('/supervisor/estoque/item/novo', methods=['GET','POST'])
def estoque_item_novo():
    if request.method == 'GET':
        return render_template('telas/estoque_item_form.html', item=None,
                               categorias=_estoque_categorias_ativas(), unidades=UNIDADES_ESTOQUE)
    dados = {
        'codigo': (request.form.get('codigo') or '').strip(),
        'nome': (request.form.get('nome') or '').strip(),
        'categoria_id': request.form.get('categoria_id') or None,
        'unidade': request.form.get('unidade') or 'un',
        'estoque_minimo': float(request.form.get('estoque_minimo') or 0),
        'localizacao': (request.form.get('localizacao') or '').strip(),
        'ativo': 1 if request.form.get('ativo') else 0,
    }
    if not dados['codigo'] or not dados['nome'] or dados['unidade'] not in UNIDADES_ESTOQUE:
        flash('Preencha código, nome e unidade válida', 'warning')
        return redirect(url_for('estoque_item_novo'))
    try:
        query("INSERT INTO itens_estoque (codigo, nome, categoria_id, unidade, estoque_minimo, localizacao, ativo) "
              "VALUES (?, ?, ?, ?, ?, ?, ?)",
              (dados['codigo'], dados['nome'], dados['categoria_id'], dados['unidade'],
               dados['estoque_minimo'], dados['localizacao'], dados['ativo']), commit=True)
    except Exception:
        flash('Código já cadastrado', 'danger')
        return redirect(url_for('estoque_item_novo'))
    log_audit('criar', 'item_estoque', dados['codigo'])
    flash('Item criado', 'success')
    return redirect(url_for('estoque_item_novo'))

@app.route('/supervisor/estoque/item/editar/<int:iid>', methods=['GET','POST'])
def estoque_item_editar(iid):
    item = query("SELECT * FROM itens_estoque WHERE id = ?", (iid,), one=True)
    if not item:
        abort(404)
    if request.method == 'GET':
        return render_template('telas/estoque_item_form.html', item=item,
                               categorias=_estoque_categorias_ativas(), unidades=UNIDADES_ESTOQUE)
    dados = {
        'codigo': (request.form.get('codigo') or '').strip(),
        'nome': (request.form.get('nome') or '').strip(),
        'categoria_id': request.form.get('categoria_id') or None,
        'unidade': request.form.get('unidade') or 'un',
        'estoque_minimo': float(request.form.get('estoque_minimo') or 0),
        'localizacao': (request.form.get('localizacao') or '').strip(),
        'ativo': 1 if request.form.get('ativo') else 0,
    }
    if not dados['codigo'] or not dados['nome'] or dados['unidade'] not in UNIDADES_ESTOQUE:
        flash('Preencha código, nome e unidade válida', 'warning')
        return redirect(url_for('estoque_item_editar', iid=iid))
    query("UPDATE itens_estoque SET codigo=?, nome=?, categoria_id=?, unidade=?, estoque_minimo=?, localizacao=?, ativo=? WHERE id=?",
          (dados['codigo'], dados['nome'], dados['categoria_id'], dados['unidade'],
           dados['estoque_minimo'], dados['localizacao'], dados['ativo'], iid), commit=True)
    log_audit('editar', 'item_estoque', str(iid))
    flash('Item atualizado', 'success')
    return redirect(url_for('estoque_item_editar', iid=iid))

# --- Estoque: categorias (Etapa 3a) ---
@app.route('/supervisor/estoque/categorias')
def estoque_categorias():
    cats = query("SELECT * FROM categorias_estoque ORDER BY nome") or []
    return render_template('telas/estoque_categorias.html', categorias=cats)

@app.route('/supervisor/estoque/categorias/nova', methods=['POST'])
def estoque_categoria_nova():
    nome = (request.form.get('nome') or '').strip()
    if not nome:
        flash('Informe o nome da categoria', 'warning')
        return redirect(url_for('estoque_categorias'))
    query("INSERT OR IGNORE INTO categorias_estoque (nome, ativo) VALUES (?, 1)", (nome,), commit=True)
    log_audit('criar', 'categoria_estoque', nome)
    flash('Categoria criada', 'success')
    return redirect(url_for('estoque_categorias'))

@app.route('/supervisor/estoque/categorias/renomear/<int:cid>', methods=['POST'])
def estoque_categoria_renomear(cid):
    nome = (request.form.get('nome') or '').strip()
    if not nome:
        flash('Informe o nome', 'warning')
        return redirect(url_for('estoque_categorias'))
    query("UPDATE categorias_estoque SET nome = ? WHERE id = ?", (nome, cid), commit=True)
    log_audit('editar', 'categoria_estoque', str(cid), nome)
    flash('Categoria atualizada', 'success')
    return redirect(url_for('estoque_categorias'))

@app.route('/supervisor/estoque/categorias/desativar/<int:cid>', methods=['POST'])
def estoque_categoria_desativar(cid):
    query("UPDATE categorias_estoque SET ativo = 0 WHERE id = ?", (cid,), commit=True)
    log_audit('desativar', 'categoria_estoque', str(cid))
    flash('Categoria desativada', 'success')
    return redirect(url_for('estoque_categorias'))

# --- Estoque: alertas e CSV (Etapa 3a) ---
@app.route('/estoque/alertas/count')
@login_required
def estoque_alertas_count():
    r = query("SELECT COUNT(*) AS n FROM itens_estoque "
              "WHERE ativo = 1 AND saldo_atual < estoque_minimo", one=True)
    return jsonify({'alertas': r['n'] if r else 0})

@app.route('/estoque/csv')
@login_required
def estoque_csv():
    import csv, io
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=';')
    w.writerow(['codigo','nome','categoria','unidade','saldo_atual','estoque_minimo','localizacao','status'])
    rows = query("""SELECT i.*, c.nome AS categoria_nome FROM itens_estoque i
                    LEFT JOIN categorias_estoque c ON c.id = i.categoria_id
                    WHERE i.ativo = 1 ORDER BY i.codigo""") or []
    for i in rows:
        status = 'EM FALTA' if float(i['saldo_atual']) < float(i['estoque_minimo']) else 'OK'
        w.writerow([i['codigo'], i['nome'], i['categoria_nome'] or '',
                    i['unidade'], f"{float(i['saldo_atual']):.2f}",
                    f"{float(i['estoque_minimo']):.2f}",
                    i['localizacao'] or '', status])
    from flask import Response
    return Response(buf.getvalue(), mimetype='text/csv',
                    headers={'Content-Disposition': 'attachment; filename=estoque.csv'})

# --- Estoque: histórico (Etapa 3a) ---
@app.route('/estoque/historico')
@login_required
def estoque_historico():
    item_id = request.args.get('item_id') or ''
    tipo = request.args.get('tipo') or ''
    de = request.args.get('de') or ''
    ate = request.args.get('ate') or ''
    sql = """SELECT m.*, i.codigo AS item_codigo, i.nome AS item_nome
             FROM movimentos_estoque m
             JOIN itens_estoque i ON i.id = m.item_id
             WHERE 1=1"""
    params = []
    if item_id:
        sql += " AND m.item_id = ?"; params.append(item_id)
    if tipo in ('entrada','saida'):
        sql += " AND m.tipo = ?"; params.append(tipo)
    if de:
        sql += " AND date(m.data_hora) >= ?"; params.append(de)
    if ate:
        sql += " AND date(m.data_hora) <= ?"; params.append(ate)
    sql += " ORDER BY m.data_hora DESC, m.id DESC LIMIT 500"
    movs = query(sql, tuple(params)) or []
    itens = query("SELECT id, codigo, nome FROM itens_estoque ORDER BY codigo") or []
    return render_template('telas/estoque_historico.html', movimentos=movs, itens=itens,
                           item_id=item_id, tipo=tipo, de=de, ate=ate)

# --- Estoque: tela principal (Etapa 3a) ---
@app.route('/estoque')
@login_required
def estoque():
    q = (request.args.get('q') or '').strip()
    cat = request.args.get('cat') or ''
    sql = """SELECT i.*, c.nome AS categoria_nome
             FROM itens_estoque i
             LEFT JOIN categorias_estoque c ON c.id = i.categoria_id
             WHERE i.ativo = 1"""
    params = []
    if q:
        sql += " AND (i.codigo LIKE ? OR i.nome LIKE ?)"
        params += [f"%{q}%", f"%{q}%"]
    if cat:
        sql += " AND i.categoria_id = ?"
        params.append(cat)
    sql += " ORDER BY i.codigo"
    itens = query(sql, tuple(params)) or []
    categorias = query("SELECT * FROM categorias_estoque WHERE ativo = 1 ORDER BY nome") or []
    total_skus = len(itens)
    saldo_total = sum(float(i['saldo_atual']) for i in itens)
    alertas = sum(1 for i in itens if float(i['saldo_atual']) < float(i['estoque_minimo']))
    return render_template('telas/estoque.html', itens=itens, categorias=categorias,
                           total_skus=total_skus, saldo_total=saldo_total,
                           alertas=alertas, q=q, cat=cat)

# --- Estoque: movimentações (Etapa 3a) ---
MOTIVOS_ESTOQUE = ('compra','consumo','ajuste','perda','devolucao')

@app.route('/estoque/movimentar', methods=['POST'])
@login_required
def estoque_movimentar():
    try:
        item_id = int(request.form.get('item_id') or 0)
    except ValueError:
        abort(400)
    tipo = request.form.get('tipo')
    if tipo not in ('entrada','saida'):
        abort(400)
    try:
        qtd = float(request.form.get('quantidade') or 0)
    except ValueError:
        abort(400)
    if qtd <= 0:
        abort(400)
    motivo = request.form.get('motivo') or 'ajuste'
    observacao = (request.form.get('observacao') or '').strip()

    with closing(sqlite3.connect(DB_NAME, timeout=15)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("BEGIN IMMEDIATE")
        item = conn.execute("SELECT id, saldo_atual, ativo FROM itens_estoque WHERE id = ?", (item_id,)).fetchone()
        if not item or not item['ativo']:
            conn.rollback()
            abort(400)
        saldo = float(item['saldo_atual'])
        if tipo == 'saida' and qtd > saldo:
            conn.rollback()
            abort(400)
        novo = saldo + qtd if tipo == 'entrada' else saldo - qtd
        conn.execute("UPDATE itens_estoque SET saldo_atual = ? WHERE id = ?", (novo, item_id))
        conn.execute("INSERT INTO movimentos_estoque (item_id, tipo, quantidade, motivo, observacao, usuario) "
                     "VALUES (?, ?, ?, ?, ?, ?)",
                     (item_id, tipo, qtd, motivo, observacao, session.get('matricula','')))
        conn.commit()
    log_audit('movimentar_estoque', 'item_estoque', str(item_id), f"{tipo} {qtd}")
    flash(f"{'Entrada' if tipo=='entrada' else 'Saída'} registrada", 'success')
    return redirect(request.referrer or '/estoque')

def get_config(chave, default=None):
    r = query("SELECT valor FROM configuracoes WHERE chave = ?", (chave,), one=True)
    return r['valor'] if r else default

def set_config(chave, valor):
    query("INSERT INTO configuracoes (chave, valor) VALUES (?, ?) ON CONFLICT(chave) DO UPDATE SET valor=excluded.valor",
          (chave, str(valor)), commit=True)

def init_db():
    """Inicializa o banco de dados apenas se não existir"""
    
    # Sempre garante tabelas novas (WAL, audit_log) mesmo em DB existente
    _ensure_upgrades()

    core_tables = {
        "operadores", "maquinas", "desenhos", "roteiros_padrao",
        "ordens_producao", "op_etapas_execucao", "apontamentos",
        "paradas_maquina",
    }
    with closing(sqlite3.connect(DB_NAME, timeout=15)) as conn:
        existing_tables = {
            row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }

    if core_tables.issubset(existing_tables):
        print("📂 Banco de dados existente encontrado. Carregando dados...")
        return
    
    print("🚀 Criando banco de dados pela primeira vez...")
    
    # Criar diretório de backups
    if not os.path.exists(BACKUP_DIR):
        os.makedirs(BACKUP_DIR)
    
    # Criar tabelas
    query("""CREATE TABLE IF NOT EXISTS operadores (
        matricula TEXT PRIMARY KEY,
        nome TEXT,
        turno TEXT,
        senha TEXT,
        ativo INTEGER DEFAULT 1
    )""", commit=True)
    
    query("""CREATE TABLE IF NOT EXISTS maquinas (
        codigo_maquina TEXT PRIMARY KEY,
        descricao TEXT,
        status_operacional TEXT DEFAULT 'Ativa'
    )""", commit=True)
    
    query("""CREATE TABLE IF NOT EXISTS desenhos (
        numero_desenho TEXT PRIMARY KEY,
        nome_peca TEXT
    )""", commit=True)
    
    query("""CREATE TABLE IF NOT EXISTS roteiros_padrao (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        numero_desenho TEXT,
        numero_etapa INTEGER,
        descricao_etapa TEXT,
        codigo_maquina_padrao TEXT,
        tempo_ciclo_minutos REAL,
        FOREIGN KEY(numero_desenho) REFERENCES desenhos(numero_desenho)
    )""", commit=True)
    
    query("""CREATE TABLE IF NOT EXISTS ordens_producao (
        num_op TEXT PRIMARY KEY,
        numero_desenho TEXT,
        meta_total INTEGER,
        status_geral TEXT DEFAULT 'Planejada',
        data_criacao DATE DEFAULT CURRENT_DATE
    )""", commit=True)
    
    query("""CREATE TABLE IF NOT EXISTS op_etapas_execucao (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        num_op TEXT,
        numero_etapa INTEGER,
        descricao_etapa TEXT,
        saldo_residual INTEGER,
        status_execucao TEXT DEFAULT 'Pendente',
        FOREIGN KEY(num_op) REFERENCES ordens_producao(num_op)
    )""", commit=True)
    
    query("""CREATE TABLE IF NOT EXISTS apontamentos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        num_op TEXT,
        numero_etapa INTEGER,
        operador TEXT,
        codigo_maquina TEXT,
        qtd_boas INTEGER,
        refugo INTEGER DEFAULT 0,
        data_hora_inicio TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        data_hora_fim TIMESTAMP,
        status TEXT DEFAULT 'Ativo',
        FOREIGN KEY(num_op) REFERENCES ordens_producao(num_op),
        FOREIGN KEY(operador) REFERENCES operadores(matricula)
    )""", commit=True)
    
    query("""CREATE TABLE IF NOT EXISTS paradas_maquina (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        operador TEXT,
        motivo TEXT,
        status TEXT DEFAULT 'Ativa',
        data_hora_inicio TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        data_hora_fim TIMESTAMP,
        FOREIGN KEY(operador) REFERENCES operadores(matricula)
    )""", commit=True)
    
    if DEMO_DATA:
        _carregar_dados_demo()
    _ensure_upgrades()
    _garantir_admin_inicial()
    criar_backup()
    print("✅ Banco de dados inicializado com sucesso!")


def _garantir_admin_inicial():
    """Cria o primeiro administrador se ainda não existir nenhum (senha vinda do ambiente ou gerada)."""
    if query("SELECT 1 FROM operadores WHERE papel = 'admin' AND ativo = 1", one=True):
        return
    matricula = os.environ.get("MES_ADMIN_MATRICULA", "admin").strip() or "admin"
    senha = os.environ.get("MES_ADMIN_PASSWORD", "")
    gerada = not senha
    if gerada:
        senha = secrets.token_urlsafe(9)
    query("""INSERT OR REPLACE INTO operadores (matricula, nome, turno, senha, ativo, papel, must_change_password)
             VALUES (?, 'Administrador', '-', ?, 1, 'admin', 1)""",
          (matricula, gerar_hash_senha(senha)), commit=True)
    print("=" * 60)
    print("👤 PRIMEIRO ACESSO — administrador criado")
    print(f"   Matrícula: {matricula}")
    if gerada:
        print(f"   Senha provisória: {senha}   (anote agora; será exigida a troca no 1º login)")
    else:
        print("   Senha: a definida em MES_ADMIN_PASSWORD (troca exigida no 1º login)")
    print("=" * 60)


def _carregar_dados_demo():
    print("📦 Carregando dados de demonstração (MES_DEMO_DATA=true)...")
    senha_hash = gerar_hash_senha("demo123")

    # Operadores
    operadores = [
        ('1024', 'Carlos Silva', 'Turno A', senha_hash, 1),
        ('1025', 'Maria Santos', 'Turno A', senha_hash, 1),
        ('1026', 'João Pereira', 'Turno B', senha_hash, 1),
    ]
    for mat, nome, turno, senha, ativo in operadores:
        query("INSERT OR IGNORE INTO operadores VALUES (?, ?, ?, ?, ?)", 
              (mat, nome, turno, senha, ativo), commit=True)
    
    # Máquinas
    maquinas = [
        ('SR-01', 'Serra Fita', 'Ativa'),
        ('TR-01', 'Torno Mecânico', 'Ativa'),
        ('AC-01', 'Acabamento', 'Ativa'),
        ('CNC-01', 'Centro de Usinagem', 'Ativa'),
        ('SOL-01', 'Solda Robotizada', 'Ativa'),
    ]
    for cod, desc, status in maquinas:
        query("INSERT OR IGNORE INTO maquinas VALUES (?, ?, ?)", 
              (cod, desc, status), commit=True)
    
    # Desenhos
    desenhos = [
        ('001', 'Eixo Motor'),
        ('002', 'Engrenagem'),
        ('003', 'Carcaça Alumínio'),
        ('004', 'Suporte'),
        ('005', 'Parafuso'),
    ]
    for num, nome in desenhos:
        query("INSERT OR IGNORE INTO desenhos VALUES (?, ?)", 
              (num, nome), commit=True)
    
    # Roteiros
    roteiros = [
        ('001', 10, 'Corte', 'SR-01', 1.5),
        ('001', 20, 'Torneamento', 'TR-01', 4.0),
        ('001', 30, 'Acabamento', 'AC-01', 2.5),
        ('002', 10, 'Corte', 'SR-01', 2.0),
        ('002', 20, 'Usinagem CNC', 'CNC-01', 3.5),
        ('003', 10, 'Corte', 'SR-01', 1.0),
        ('003', 20, 'Solda', 'SOL-01', 5.0),
        ('004', 10, 'Corte', 'SR-01', 1.5),
        ('004', 20, 'Acabamento', 'AC-01', 2.0),
        ('005', 10, 'Corte', 'SR-01', 0.5),
    ]
    for ds, et, desc, maq, tempo in roteiros:
        query("""INSERT OR IGNORE INTO roteiros_padrao 
            (numero_desenho, numero_etapa, descricao_etapa, codigo_maquina_padrao, tempo_ciclo_minutos)
            VALUES (?, ?, ?, ?, ?)""", (ds, et, desc, maq, tempo), commit=True)
    
    # Ordens de Produção
    ops = [
        ('OP-001', '001', 100, 'Em Andamento', '2026-08-27'),
        ('OP-002', '002', 50, 'Em Andamento', '2026-08-27'),
        ('OP-003', '003', 200, 'Em Andamento', '2026-08-27'),
    ]
    for op, ds, meta, status, data in ops:
        query("""INSERT OR IGNORE INTO ordens_producao 
            (num_op, numero_desenho, meta_total, status_geral, data_criacao)
            VALUES (?, ?, ?, ?, ?)""", (op, ds, meta, status, data), commit=True)
    
    # Etapas
    etapas = [
        ('OP-001', 10, 'Corte', 100, 'Pendente'),
        ('OP-001', 20, 'Torneamento', 100, 'Pendente'),
        ('OP-001', 30, 'Acabamento', 100, 'Pendente'),
        ('OP-002', 10, 'Corte', 50, 'Pendente'),
        ('OP-002', 20, 'Usinagem CNC', 50, 'Pendente'),
        ('OP-003', 10, 'Corte', 200, 'Pendente'),
        ('OP-003', 20, 'Solda', 200, 'Pendente'),
    ]
    for op, et, desc, saldo, status in etapas:
        query("""INSERT OR IGNORE INTO op_etapas_execucao 
            (num_op, numero_etapa, descricao_etapa, saldo_residual, status_execucao)
            VALUES (?, ?, ?, ?, ?)""", (op, et, desc, saldo, status), commit=True)

    print("👤 Demo: operadores 1024, 1025, 1026 — senha demo123")

# ============================================
# TEMPLATES (VERSÃO COMPLETA ATUALIZADA)
# ============================================


# ============================================
# ROTAS - AUTENTICAÇÃO
# ============================================

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        matricula = (request.form.get('matricula') or '').strip()[:40]
        senha = request.form.get('senha') or ''

        if login_bloqueado(matricula):
            log_audit('login_bloqueado', 'sessao', matricula)
            flash(f'Muitas tentativas. Aguarde {BLOQUEIO_LOGIN_MINUTOS} minutos e tente novamente.', 'danger')
            return redirect(url_for('login'))

        operador = query("SELECT * FROM operadores WHERE matricula = ? AND ativo = 1", (matricula,), one=True)
        # compara sempre com um hash (real ou falso): tempo igual e mensagem igual para matrícula/senha errada
        ok = verificar_senha(senha, operador['senha'] if operador else _HASH_FALSO)
        if operador and ok:
            registrar_tentativa_login(matricula, True)
            session.clear()
            session.permanent = True
            session['matricula'] = operador['matricula']
            session['nome'] = operador['nome']
            session['turno'] = operador['turno']
            session['papel'] = operador['papel'] or 'operador'
            # upgrade transparente para bcrypt em contas legadas SHA256
            upgrade_senha_se_legado(operador['matricula'], senha, operador['senha'])
            log_audit('login', 'sessao', operador['matricula'])
            if operador['must_change_password']:
                flash('Defina uma nova senha para continuar.', 'warning')
                return redirect(url_for('trocar_senha'))
            flash(f'Bem-vindo, {operador["nome"]}!', 'success')
            return redirect(url_for('operador'))
        registrar_tentativa_login(matricula, False)
        flash('Matrícula ou senha inválida.', 'danger')
        return redirect(url_for('login'))

    return pagina('login', aba='operador', session=session)

@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    flash('Logout realizado', 'info')
    return redirect(url_for('login'))


@app.route('/trocar-senha', methods=['GET', 'POST'])
@login_required
def trocar_senha():
    if request.method == 'POST':
        atual = request.form.get('atual') or ''
        nova = request.form.get('nova') or ''
        nova2 = request.form.get('nova2') or ''
        op = query("SELECT senha FROM operadores WHERE matricula = ?", (session['matricula'],), one=True)
        if not op or not verificar_senha(atual, op['senha']):
            flash('Senha atual incorreta.', 'danger')
        elif nova != nova2:
            flash('As senhas novas não conferem.', 'danger')
        else:
            erro = senha_aceitavel(nova, atual)
            if erro:
                flash(erro, 'danger')
            else:
                query("UPDATE operadores SET senha = ?, must_change_password = 0 WHERE matricula = ?",
                      (gerar_hash_senha(nova), session['matricula']), commit=True)
                log_audit('trocar_senha', 'operador', session['matricula'])
                flash('✅ Senha alterada.', 'success')
                return redirect(url_for('operador'))
        return redirect(url_for('trocar_senha'))
    return pagina('trocar_senha', aba='operador', session=session)

@app.route('/')
def home():
    if session.get('matricula'):
        return redirect(url_for('operador'))
    return redirect(url_for('login'))

# ============================================
# ROTAS - OPERADOR
# ============================================

@app.route('/operador')
def operador():
    if not session.get('matricula'):
        return redirect(url_for('login'))
    if session.get('papel') == 'pcp':
        return redirect(url_for('pcp'))
    
    matricula = session['matricula']
    r = query("""SELECT COALESCE(SUM(qtd_boas),0) as boas, COALESCE(SUM(refugo),0) as refugo FROM apontamentos
        WHERE operador = ? AND DATE(data_hora_inicio) = DATE('now') AND qtd_boas IS NOT NULL""", (matricula,), one=True)
    total = (r['boas'] or 0) + (r['refugo'] or 0)
    meu = {'boas': r['boas'] or 0, 'refugo': r['refugo'] or 0,
           'qualidade': round((r['boas'] or 0) / total * 100, 1) if total else 100}
    
    ativas = query("""SELECT * FROM apontamentos 
        WHERE operador = ? AND qtd_boas IS NULL AND status = 'Ativo' 
        ORDER BY data_hora_inicio DESC""", (matricula,))
    
    historico = query("""SELECT * FROM apontamentos 
        WHERE operador = ? AND DATE(data_hora_inicio) = DATE('now') 
        AND qtd_boas IS NOT NULL AND status = 'Ativo' 
        ORDER BY data_hora_inicio DESC LIMIT 10""", (matricula,))
    
    ops_disponiveis = query("""SELECT e.num_op, e.numero_etapa, e.descricao_etapa, e.saldo_residual 
        FROM op_etapas_execucao e 
        WHERE e.saldo_residual > 0 AND e.status_execucao != 'Concluída'""")
    
    maquinas_disponiveis = query("""SELECT * FROM maquinas WHERE status_operacional = 'Ativa'""")
    
    paradas_ativas = query("""SELECT * FROM paradas_maquina 
        WHERE operador = ? AND status = 'Ativa' 
        ORDER BY data_hora_inicio DESC""", (matricula,))
    
    anexos = query("""SELECT DISTINCT a.num_op, a.nome_arquivo, a.content_type FROM op_anexos a
        JOIN ordens_producao o ON o.num_op = a.num_op
        WHERE o.status_geral NOT IN ('Concluída','Cancelada')""") or []

    return pagina('operador', ativas=ativas, historico=historico, ops_disponiveis=ops_disponiveis,
            maquinas_disponiveis=maquinas_disponiveis, paradas_ativas=paradas_ativas,
            anexos=anexos, meu=meu, maquina_atual=(ativas[0]['codigo_maquina'] if ativas else None),
            aba='operador', session=session)

@app.route('/operador/iniciar', methods=['POST'])
def operador_iniciar():
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    
    op_etapa = request.form.get('op_etapa')
    codigo_maquina = request.form.get('codigo_maquina')
    
    if not op_etapa or '|' not in op_etapa:
        flash('Dados inválidos', 'danger')
        return redirect(url_for('operador'))
    
    num_op, numero_etapa = op_etapa.split('|')
    matricula = session['matricula']
    
    etapa = query("SELECT * FROM op_etapas_execucao WHERE num_op = ? AND numero_etapa = ?", 
                  (num_op, int(numero_etapa)), one=True)
    if not etapa or etapa['saldo_residual'] <= 0:
        flash('Etapa não disponível', 'warning')
        return redirect(url_for('operador'))
    
    query("INSERT INTO apontamentos (num_op, numero_etapa, operador, codigo_maquina) VALUES (?, ?, ?, ?)", 
          (num_op, int(numero_etapa), matricula, codigo_maquina), commit=True)
    query("UPDATE op_etapas_execucao SET status_execucao = 'Em Execução' WHERE num_op = ? AND numero_etapa = ?", 
          (num_op, int(numero_etapa)), commit=True)
    
    flash(f'✅ Operação iniciada em {codigo_maquina}', 'success')
    return redirect(url_for('operador'))

@app.route('/operador/fechar', methods=['POST'])
def operador_fechar():
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    
    id_apontamento = request.form.get('id')
    qtd_boas = request.form.get('qtd_boas', type=int, default=0)
    refugo = request.form.get('refugo', type=int, default=0)
    
    if qtd_boas <= 0:
        flash('❌ Informe uma quantidade válida de peças!', 'danger')
        return redirect(url_for('operador'))
    
    apont = query("SELECT * FROM apontamentos WHERE id = ?", (id_apontamento,), one=True)
    if not apont:
        flash('Apontamento não encontrado', 'danger')
        return redirect(url_for('operador'))
    
    saldo = query("SELECT saldo_residual FROM op_etapas_execucao WHERE num_op = ? AND numero_etapa = ?", (apont['num_op'], apont['numero_etapa']), one=True)
    
    if not saldo:
        flash('Etapa não encontrada', 'danger')
        return redirect(url_for('operador'))
    
    if saldo['saldo_residual'] <= 0:
        flash('⚠️ Saldo já zerado! Não é possível produzir mais.', 'warning')
        return redirect(url_for('operador'))
    
    if qtd_boas > saldo['saldo_residual']:
        qtd_boas = saldo['saldo_residual']
        flash(f'⚠️ Quantidade ajustada para o saldo disponível: {qtd_boas} peças', 'warning')

    # Fase 2: sucata > saldo residual exige justificativa e vai para aprovação
    justificativa = request.form.get('justificativa_sucata', '').strip()
    aprovacao = 'ok'
    if refugo > saldo['saldo_residual']:
        if not justificativa:
            flash('⚠️ Refugo acima do saldo residual: justificativa obrigatória.', 'danger')
            return redirect(url_for('operador'))
        aprovacao = 'pendente'
        flash('⏳ Refugo enviado para aprovação do supervisor.', 'warning')
    
    query("""UPDATE apontamentos SET qtd_boas = ?, refugo = ?, data_hora_fim = CURRENT_TIMESTAMP,
             justificativa_sucata = ?, status_aprovacao = ? WHERE id = ?""",
          (qtd_boas, refugo, justificativa or None, aprovacao, id_apontamento), commit=True)
    log_audit('fechar', 'apontamento', id_apontamento, f'boas={qtd_boas} refugo={refugo} aprov={aprovacao}')
    # Só desconta saldo se não estiver pendente de aprovação
    if aprovacao == 'ok':
        query("UPDATE op_etapas_execucao SET saldo_residual = saldo_residual - ? WHERE num_op = ? AND numero_etapa = ?", (qtd_boas, apont['num_op'], apont['numero_etapa']), commit=True)
    
    saldo_novo = query("SELECT saldo_residual FROM op_etapas_execucao WHERE num_op = ? AND numero_etapa = ?", (apont['num_op'], apont['numero_etapa']), one=True)
    if saldo_novo and saldo_novo['saldo_residual'] <= 0:
        query("UPDATE op_etapas_execucao SET status_execucao = 'Concluída', saldo_residual = 0 WHERE num_op = ? AND numero_etapa = ?", (apont['num_op'], apont['numero_etapa']), commit=True)
        
        pendentes = query("SELECT COUNT(*) as total FROM op_etapas_execucao WHERE num_op = ? AND status_execucao != 'Concluída'", (apont['num_op'],), one=True)
        if pendentes and pendentes['total'] == 0:
            query("UPDATE ordens_producao SET status_geral = 'Concluída' WHERE num_op = ?", (apont['num_op'],), commit=True)
            flash(f'🎉 OP {apont["num_op"]} concluída!', 'success')
    
    flash(f'✅ Operação fechada! {qtd_boas} peças', 'success')
    return redirect(url_for('operador'))
@app.route('/operador/parada', methods=['POST'])
def operador_parada():
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    
    motivo = request.form.get('motivo')
    codigo_maquina = request.form.get('codigo_maquina') or None
    query("INSERT INTO paradas_maquina (operador, motivo, status, codigo_maquina) VALUES (?, ?, 'Ativa', ?)", 
          (session['matricula'], motivo, codigo_maquina), commit=True)
    flash('🔴 Parada registrada — supervisor alertado (Andon)', 'warning')
    return redirect(url_for('operador'))

@app.route('/operador/retomar_parada/<int:id>', methods=['POST'])
def operador_retomar_parada(id):
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    
    query("UPDATE paradas_maquina SET status = 'Encerrada', data_hora_fim = CURRENT_TIMESTAMP WHERE id = ?", 
          (id,), commit=True)
    flash('🔄 Produção retomada', 'success')
    return redirect(url_for('operador'))

# ============================================
# ROTAS - PCP
# ============================================

@app.route('/pcp')
def pcp():
    if not session.get('matricula'):
        return redirect(url_for('login'))
    
    desenhos = query("SELECT * FROM desenhos ORDER BY numero_desenho")
    ops = query("""SELECT o.*, COALESCE(SUM(e.saldo_residual), 0) as saldo_total 
        FROM ordens_producao o 
        LEFT JOIN op_etapas_execucao e ON o.num_op = e.num_op 
        WHERE o.status_geral != 'Concluída' 
        GROUP BY o.num_op 
        ORDER BY o.data_criacao""")
    analise_por_op = {op['num_op']: _analise_op(op) for op in (ops or [])}
    
    return pagina('pcp', desenhos=desenhos, ops=ops, analise_por_op=analise_por_op,
            limite_parada=LIMITE_FASE_PARADA_H, carga=_carga_maquinas(), dias_semana=DIAS_UTEIS_SEMANA,
            horas_dia=HORAS_PRODUTIVAS_DIA, capacidade=HORAS_PRODUTIVAS_DIA * DIAS_UTEIS_SEMANA, aba='pcp', session=session)

@app.route('/pcp/nova', methods=['POST'])
def pcp_nova():
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    
    num_op = request.form.get('num_op')
    numero_desenho = request.form.get('numero_desenho')
    meta_total = request.form.get('meta_total', type=int)
    data_prometida = request.form.get('data_prometida') or None
    
    if not all([num_op, numero_desenho, meta_total]):
        flash('Preencha todos os campos', 'danger')
        return redirect(url_for('pcp'))
    
    if query("SELECT num_op FROM ordens_producao WHERE num_op = ?", (num_op,), one=True):
        flash(f'OP {num_op} já existe', 'danger')
        return redirect(url_for('pcp'))
    
    query("""INSERT INTO ordens_producao (num_op, numero_desenho, meta_total, data_prometida) VALUES (?, ?, ?, ?)""", 
          (num_op, numero_desenho, meta_total, data_prometida), commit=True)
    
    roteiro = query("""SELECT numero_etapa, descricao_etapa FROM roteiros_padrao 
                        WHERE numero_desenho = ? ORDER BY numero_etapa""", 
                    (numero_desenho,))
    
    if roteiro:
        for etapa in roteiro:
            query("""INSERT OR IGNORE INTO op_etapas_execucao 
                (num_op, numero_etapa, descricao_etapa, saldo_residual) 
                VALUES (?, ?, ?, ?)""", 
                (num_op, etapa['numero_etapa'], etapa['descricao_etapa'], meta_total), commit=True)
        flash(f'✅ OP {num_op} criada com {len(roteiro)} etapas', 'success')
    else:
        flash(f'⚠️ OP {num_op} criada sem roteiro', 'warning')
    
    return redirect(url_for('pcp'))

@app.route('/pcp/imprimir/<num_op>')
def pcp_imprimir(num_op):
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    
    # Buscar OP
    op = query("""SELECT o.*, d.nome_peca 
        FROM ordens_producao o 
        LEFT JOIN desenhos d ON o.numero_desenho = d.numero_desenho 
        WHERE o.num_op = ?""", (num_op,), one=True)
    
    if not op:
        flash('OP não encontrada', 'danger')
        return redirect(url_for('pcp'))
    
    # Buscar etapas
    etapas = query("""SELECT e.*, r.codigo_maquina_padrao, r.tempo_ciclo_minutos
        FROM op_etapas_execucao e
        LEFT JOIN roteiros_padrao r ON e.num_op = r.numero_desenho AND e.numero_etapa = r.numero_etapa
        WHERE e.num_op = ?
        ORDER BY e.numero_etapa""", (num_op,))
    
    # Calcular progresso
    meta = op['meta_total']
    saldo_total = query("SELECT SUM(saldo_residual) as total, COUNT(*) as nf FROM op_etapas_execucao WHERE num_op = ?", (num_op,), one=True)
    saldo = saldo_total['total'] if saldo_total and saldo_total['total'] else 0
    trabalho = meta * (saldo_total['nf'] or 1) if saldo_total else meta
    progresso = round(((trabalho - saldo) / trabalho * 100), 1) if trabalho > 0 else 0
    progresso = max(0, progresso)
    
    # Calcular tempo total
    tempo_total = sum(e['tempo_ciclo_minutos'] or 0 for e in etapas)
    
    return render_template('impressao.html', 
        op=op, etapas=etapas, progresso=progresso, 
        tempo_total=tempo_total, data_atual=datetime.now().strftime('%d/%m/%Y %H:%M'))

# ============================================
# ROTAS - SUPERVISOR
# ============================================

@app.route('/supervisor')
def supervisor():
    if not session.get('matricula'):
        return redirect(url_for('login'))
    
    total_operadores = query("SELECT COUNT(*) as total FROM operadores WHERE ativo = 1", one=True)['total']
    total_maquinas = query("SELECT COUNT(*) as total FROM maquinas", one=True)['total']
    total_ops = query("SELECT COUNT(*) as total FROM ordens_producao WHERE status_geral != 'Concluída'", one=True)['total']
    total_apontamentos = query("SELECT COUNT(*) as total FROM apontamentos WHERE DATE(data_hora_inicio) = DATE('now')", one=True)['total']
    
    operadores = query("SELECT * FROM operadores WHERE ativo = 1 ORDER BY nome")
    maquinas = query("SELECT * FROM maquinas ORDER BY codigo_maquina")
    desenhos = query("SELECT * FROM desenhos ORDER BY numero_desenho")
    
    relatorio_dados = query("""
        SELECT 
            a.operador,
            o.nome as operador_nome,
            SUM(a.qtd_boas) as total_produzido,
            SUM(a.refugo) as total_refugo
        FROM apontamentos a
        LEFT JOIN operadores o ON a.operador = o.matricula
        WHERE a.qtd_boas IS NOT NULL AND a.status = 'Ativo'
        GROUP BY a.operador, o.nome
        ORDER BY total_produzido DESC
        LIMIT 10
    """)
    
    return pagina('supervisor', total_operadores=total_operadores, total_maquinas=total_maquinas,
            total_ops=total_ops, total_apontamentos=total_apontamentos,
            operadores=operadores, maquinas=maquinas, desenhos=desenhos,
            relatorio_dados=relatorio_dados, aba='supervisor', session=session)

@app.route('/supervisor/operador', methods=['POST'])
def supervisor_operador():
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    
    matricula = request.form.get('matricula')
    nome = request.form.get('nome')
    turno = request.form.get('turno')
    senha = request.form.get('senha') or ''
    matricula = (matricula or '').strip()
    nome = (nome or '').strip()

    if not matricula or not nome:
        flash('Preencha todos os campos', 'danger')
        return redirect(url_for('supervisor'))
    erro = senha_aceitavel(senha)
    if erro:
        flash(erro, 'danger')
        return redirect(url_for('supervisor'))
    if query("SELECT 1 FROM operadores WHERE matricula = ?", (matricula,), one=True):
        flash('Já existe um usuário com essa matrícula.', 'danger')
        return redirect(url_for('supervisor'))

    query("INSERT INTO operadores (matricula, nome, turno, senha, must_change_password) VALUES (?, ?, ?, ?, 1)",
          (matricula, nome, turno, gerar_hash_senha(senha)), commit=True)
    log_audit('criar', 'operador', matricula, nome)
    flash(f'✅ Operador {nome} cadastrado (troca de senha no primeiro acesso)', 'success')
    return redirect(url_for('supervisor'))

@app.route('/supervisor/maquina', methods=['POST'])
def supervisor_maquina():
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    
    codigo_maquina = request.form.get('codigo_maquina')
    descricao = request.form.get('descricao')
    
    if not codigo_maquina or not descricao:
        flash('Preencha todos os campos', 'danger')
        return redirect(url_for('supervisor'))
    
    query("INSERT OR IGNORE INTO maquinas (codigo_maquina, descricao) VALUES (?, ?)", 
          (codigo_maquina, descricao), commit=True)
    flash(f'✅ Máquina {codigo_maquina} cadastrada', 'success')
    return redirect(url_for('supervisor'))

@app.route('/supervisor/desenho', methods=['POST'])
def supervisor_desenho():
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    
    numero_desenho = request.form.get('numero_desenho')
    nome_peca = request.form.get('nome_peca')
    
    if not numero_desenho or not nome_peca:
        flash('Preencha todos os campos', 'danger')
        return redirect(url_for('supervisor'))
    
    existe = query("SELECT numero_desenho FROM desenhos WHERE numero_desenho = ?", (numero_desenho,), one=True)
    if existe:
        flash(f'❌ Desenho {numero_desenho} já existe!', 'danger')
        return redirect(url_for('supervisor'))
    
    query("INSERT INTO desenhos (numero_desenho, nome_peca) VALUES (?, ?)", 
          (numero_desenho, nome_peca), commit=True)
    flash(f'✅ Desenho {numero_desenho} cadastrado com sucesso!', 'success')
    return redirect(url_for('supervisor'))

@app.route('/supervisor/roteiro/adicionar', methods=['POST'])
def supervisor_roteiro_adicionar():
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    
    numero_desenho = request.form.get('numero_desenho')
    numero_etapa = request.form.get('numero_etapa', type=int)
    descricao_etapa = request.form.get('descricao_etapa')
    codigo_maquina_padrao = request.form.get('codigo_maquina_padrao')
    tempo_ciclo_minutos = request.form.get('tempo_ciclo_minutos', type=float)
    
    if not all([numero_desenho, numero_etapa, descricao_etapa, codigo_maquina_padrao, tempo_ciclo_minutos]):
        flash('Preencha todos os campos', 'danger')
        return redirect(url_for('supervisor'))
    
    desenho = query("SELECT numero_desenho FROM desenhos WHERE numero_desenho = ?", (numero_desenho,), one=True)
    if not desenho:
        flash(f'❌ Desenho {numero_desenho} não encontrado!', 'danger')
        return redirect(url_for('supervisor'))
    
    existe = query("""SELECT id FROM roteiros_padrao 
        WHERE numero_desenho = ? AND numero_etapa = ?""", 
        (numero_desenho, numero_etapa), one=True)
    if existe:
        flash(f'⚠️ Etapa {numero_etapa} já existe para este desenho!', 'warning')
        return redirect(url_for('supervisor'))
    
    query("""INSERT INTO roteiros_padrao 
        (numero_desenho, numero_etapa, descricao_etapa, codigo_maquina_padrao, tempo_ciclo_minutos)
        VALUES (?, ?, ?, ?, ?)""", 
        (numero_desenho, numero_etapa, descricao_etapa, codigo_maquina_padrao, tempo_ciclo_minutos), commit=True)
    
    flash(f'✅ Etapa {numero_etapa} - {descricao_etapa} adicionada!', 'success')
    return redirect(url_for('supervisor'))

@app.route('/supervisor/roteiro/gerenciar')
def supervisor_roteiro_gerenciar():
    if not session.get('matricula'):
        return redirect(url_for('login'))
    
    filtro = request.args.get('numero_desenho', '')
    desenhos = query("SELECT * FROM desenhos ORDER BY numero_desenho")
    
    if filtro:
        roteiros_filtrados = query("""SELECT * FROM roteiros_padrao 
            WHERE numero_desenho = ? ORDER BY numero_etapa""", (filtro,))
    else:
        roteiros_filtrados = query("SELECT * FROM roteiros_padrao ORDER BY numero_desenho, numero_etapa")
    
    return pagina('roteiro_gestao', desenhos=desenhos, roteiros_filtrados=roteiros_filtrados, filtro=filtro, aba='supervisor', session=session)

@app.route('/supervisor/roteiro/editar/<int:id>', methods=['POST'])
def supervisor_roteiro_editar(id):
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    
    descricao_etapa = request.form.get('descricao_etapa')
    codigo_maquina_padrao = request.form.get('codigo_maquina_padrao')
    tempo_ciclo_minutos = request.form.get('tempo_ciclo_minutos', type=float)
    
    if not all([descricao_etapa, codigo_maquina_padrao, tempo_ciclo_minutos]):
        flash('Preencha todos os campos', 'danger')
        return redirect(url_for('supervisor'))
    
    query("""UPDATE roteiros_padrao 
        SET descricao_etapa = ?, codigo_maquina_padrao = ?, tempo_ciclo_minutos = ?
        WHERE id = ?""", 
        (descricao_etapa, codigo_maquina_padrao, tempo_ciclo_minutos, id), commit=True)
    
    flash('✅ Etapa atualizada com sucesso!', 'success')
    return redirect(url_for('supervisor_roteiro_gerenciar'))

@app.route('/supervisor/roteiro/excluir/<int:id>', methods=['POST'])
def supervisor_roteiro_excluir(id):
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    
    query("DELETE FROM roteiros_padrao WHERE id = ?", (id,), commit=True)
    flash('🗑️ Etapa excluída', 'info')
    return redirect(url_for('supervisor_roteiro_gerenciar'))

@app.route('/supervisor/api/roteiro/<int:id>')
def api_roteiro(id):
    if not session.get('matricula'):
        return jsonify({'erro': 'Não logado'}), 401
    
    roteiro = query("SELECT * FROM roteiros_padrao WHERE id = ?", (id,), one=True)
    if not roteiro:
        return jsonify({'erro': 'Não encontrado'}), 404
    
    return jsonify(dict(roteiro))

# ============================================
# ROTAS - CONSULTA DE OP
# ============================================

@app.route('/supervisor/consulta')
def supervisor_consulta():
    if not session.get('matricula'):
        return redirect(url_for('login'))
    
    ops = query("SELECT num_op FROM ordens_producao ORDER BY data_criacao DESC")
    
    return pagina('consulta', ops=ops, aba='supervisor', session=session)

@app.route('/supervisor/consulta/buscar', methods=['POST'])
def supervisor_consulta_buscar():
    if not session.get('matricula'):
        return redirect(url_for('login'))
    
    num_op = request.form.get('num_op')
    
    if not num_op:
        flash('Selecione uma OP', 'warning')
        return redirect(url_for('supervisor_consulta'))
    
    # Buscar OP
    op_detalhes = query("""SELECT o.*, d.nome_peca 
        FROM ordens_producao o 
        LEFT JOIN desenhos d ON o.numero_desenho = d.numero_desenho 
        WHERE o.num_op = ?""", (num_op,), one=True)
    
    if not op_detalhes:
        flash('OP não encontrada', 'danger')
        return redirect(url_for('supervisor_consulta'))
    
    # Buscar apontamentos
    apontamentos = query("""SELECT a.*, op.nome as operador_nome 
        FROM apontamentos a
        LEFT JOIN operadores op ON a.operador = op.matricula
        WHERE a.num_op = ? AND a.qtd_boas IS NOT NULL AND a.status = 'Ativo'
        ORDER BY a.data_hora_inicio DESC""", (num_op,))
    
    # Calcular progresso
    meta = op_detalhes['meta_total']
    saldo_total = query("SELECT SUM(saldo_residual) as total, COUNT(*) as nf FROM op_etapas_execucao WHERE num_op = ?", (num_op,), one=True)
    saldo = saldo_total['total'] if saldo_total and saldo_total['total'] else 0
    trabalho = meta * (saldo_total['nf'] or 1) if saldo_total else meta
    progresso = round(((trabalho - saldo) / trabalho * 100), 1) if trabalho > 0 else 0
    progresso = max(0, progresso)
    
    ops = query("SELECT num_op FROM ordens_producao ORDER BY data_criacao DESC")
    
    return pagina('consulta', ops=ops, op_detalhes=op_detalhes, apontamentos=apontamentos, 
            progresso=progresso, total_apontamentos=apontamentos, aba='supervisor', session=session)

# ============================================
# ROTAS - BACKUP
# ============================================

@app.route('/supervisor/backup')
def supervisor_backup():
    if not session.get('matricula'):
        return redirect(url_for('login'))
    
    backups = listar_backups()
    
    return pagina('backup', backups=backups, aba='supervisor', session=session)

@app.route('/supervisor/backup/criar', methods=['POST'])
@login_required
@admin_required
def supervisor_backup_criar():
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))

    try:
        criar_backup()
    except (OSError, sqlite3.Error):
        app.logger.exception("Falha ao criar backup")
        flash('❌ Não foi possível criar o backup. Consulte os logs do sistema.', 'danger')
        return redirect(url_for('supervisor_backup'))
    flash('✅ Backup criado com sucesso!', 'success')
    return redirect(url_for('supervisor_backup'))

@app.route('/supervisor/backup/restaurar/<nome_arquivo>', methods=['POST'])
@login_required
@admin_required
def supervisor_backup_restaurar(nome_arquivo):
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    
    try:
        restaurar_backup(nome_arquivo)
    except (OSError, sqlite3.Error, ValueError):
        app.logger.exception("Falha ao restaurar backup %s", nome_arquivo)
        flash('❌ Não foi possível restaurar o backup. Os dados atuais foram preservados.', 'danger')
    else:
        flash(f'✅ Backup {nome_arquivo} restaurado com sucesso!', 'success')

    return redirect(url_for('supervisor_backup'))

# ============================================
# ROTAS - RELATÓRIOS
# ============================================

@app.route('/relatorio/csv/<periodo>')
def relatorio_csv(periodo):
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    
    if periodo == 'dia':
        filtro = "DATE(data_hora_inicio) = DATE('now')"
    elif periodo == 'semana':
        filtro = "DATE(data_hora_inicio) >= DATE('now', '-7 days')"
    else:
        filtro = "DATE(data_hora_inicio) >= DATE('now', '-30 days')"
    
    dados = query(f"""
        SELECT 
            a.num_op, a.numero_etapa, a.operador, a.codigo_maquina,
            a.qtd_boas, a.refugo, a.data_hora_inicio, a.data_hora_fim,
            o.nome as operador_nome
        FROM apontamentos a
        LEFT JOIN operadores o ON a.operador = o.matricula
        WHERE {filtro} AND a.qtd_boas IS NOT NULL AND a.status = 'Ativo'
        ORDER BY a.data_hora_inicio DESC
    """)
    
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['OP', 'Etapa', 'Operador', 'Máquina', 'Peças Boas', 'Refugo', 'Início', 'Fim'])
    
    for row in dados:
        writer.writerow([row['num_op'], row['numero_etapa'], 
                         row['operador_nome'] or row['operador'],
                         row['codigo_maquina'], row['qtd_boas'], row['refugo'],
                         row['data_hora_inicio'], row['data_hora_fim']])
    
    output.seek(0)
    nome_arquivo = f"relatorio_{periodo}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    
    return send_file(
        io.BytesIO(output.getvalue().encode('utf-8-sig')),
        mimetype='text/csv',
        as_attachment=True,
        download_name=nome_arquivo
    )

@app.route('/relatorio/csv/op/<num_op>')
def relatorio_csv_op(num_op):
    if not session.get('matricula'):
        flash('Faça login primeiro', 'warning')
        return redirect(url_for('login'))
    
    dados = query("""
        SELECT 
            a.num_op, a.numero_etapa, a.operador, a.codigo_maquina,
            a.qtd_boas, a.refugo, a.data_hora_inicio, a.data_hora_fim,
            o.nome as operador_nome
        FROM apontamentos a
        LEFT JOIN operadores o ON a.operador = o.matricula
        WHERE a.num_op = ? AND a.qtd_boas IS NOT NULL AND a.status = 'Ativo'
        ORDER BY a.data_hora_inicio DESC
    """, (num_op,))
    
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['OP', 'Etapa', 'Operador', 'Máquina', 'Peças Boas', 'Refugo', 'Início', 'Fim'])
    
    for row in dados:
        writer.writerow([row['num_op'], row['numero_etapa'], 
                         row['operador_nome'] or row['operador'],
                         row['codigo_maquina'], row['qtd_boas'], row['refugo'],
                         row['data_hora_inicio'], row['data_hora_fim']])
    
    output.seek(0)
    nome_arquivo = f"op_{num_op}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    
    return send_file(
        io.BytesIO(output.getvalue().encode('utf-8-sig')),
        mimetype='text/csv',
        as_attachment=True,
        download_name=nome_arquivo
    )

# ============================================
# MAIN
# ============================================

# ============================================
# FASE 2/3/4 — NOVAS ROTAS (fila validação, painel saúde, relatórios, modais)
# ============================================

def _supervisor_only():
    return session.get('matricula') and query(
        "SELECT papel FROM operadores WHERE matricula = ?", (session['matricula'],), one=True
    )


@app.route('/supervisor/fila')
@login_required
def supervisor_fila():
    pendentes = query("""SELECT * FROM apontamentos
        WHERE status_aprovacao = 'pendente' OR auto_fechado = 1
        ORDER BY data_hora_fim DESC LIMIT 200""") or []
    return pagina('fila', pendentes=pendentes, aba='fila', session=session)

@app.route('/supervisor/aprovar/<int:aid>', methods=['POST'])
@login_required
def supervisor_aprovar(aid):
    decisao = request.form.get('decisao', 'aprovar')
    apont = query("SELECT * FROM apontamentos WHERE id = ?", (aid,), one=True)
    if not apont:
        flash('Apontamento não encontrado', 'danger'); return redirect(url_for('supervisor_fila'))
    novo_status = 'aprovado' if decisao == 'aprovar' else 'rejeitado'
    query("""UPDATE apontamentos SET status_aprovacao = ?, aprovador = ?, data_hora_aprovacao = CURRENT_TIMESTAMP
             WHERE id = ?""", (novo_status, session.get('matricula'), aid), commit=True)
    # Se aprovou, aplica o desconto no saldo residual
    if decisao == 'aprovar' and apont['qtd_boas']:
        query("UPDATE op_etapas_execucao SET saldo_residual = MAX(0, saldo_residual - ?) WHERE num_op = ? AND numero_etapa = ?",
              (apont['qtd_boas'], apont['num_op'], apont['numero_etapa']), commit=True)
    log_audit(f'aprovacao_{decisao}', 'apontamento', aid)
    flash(f'✅ Apontamento {decisao}do.', 'success')
    return redirect(url_for('supervisor_fila'))

@app.route('/supervisor/auto-close', methods=['POST'])
@login_required
def supervisor_auto_close():
    abertos = query("SELECT id FROM apontamentos WHERE qtd_boas IS NULL AND status = 'Ativo'") or []
    for a in abertos:
        query("""UPDATE apontamentos SET data_hora_fim = CURRENT_TIMESTAMP, status_aprovacao = 'pendente',
                 auto_fechado = 1, qtd_boas = 0, refugo = 0 WHERE id = ?""", (a['id'],), commit=True)
        log_audit('auto_close', 'apontamento', a['id'])
    flash(f'🌙 {len(abertos)} apontamento(s) fechados automaticamente.', 'success')
    return redirect(url_for('supervisor_fila'))

@app.route('/supervisor/saude')
@login_required
def supervisor_saude():
    tam = os.path.getsize(DB_NAME) if os.path.exists(DB_NAME) else 0
    backups = listar_backups()
    ultimo = backups[0] if backups else None
    # Calcula idade do último backup em horas
    backup_atrasado = False
    if ultimo:
        bpath = os.path.join(BACKUP_DIR, ultimo if isinstance(ultimo, str) else ultimo.get('arquivo',''))
        if os.path.exists(bpath):
            backup_atrasado = ((time.time() - os.path.getmtime(bpath)) / 3600) > 24
    abertos = query("SELECT COUNT(*) as c FROM apontamentos WHERE qtd_boas IS NULL AND status='Ativo'", one=True)
    pend = query("SELECT COUNT(*) as c FROM apontamentos WHERE status_aprovacao='pendente'", one=True)
    return pagina('saude', tam_db_mb=round(tam/1024/1024, 2),
            ultimo_backup=ultimo, qtd_backups=len(backups),
            apontamentos_abertos=abertos['c'] if abertos else 0,
            pendentes_aprov=pend['c'] if pend else 0,
            shift_end_time=get_config('shift_end_time','22:00'),
            min_stop_min=get_config('min_stoppage_comment_min','15'),
            oee_target=get_config('oee_target_default','0.75'),
            retencao=get_config('backup_retention_days','30'),
            backup_atrasado=backup_atrasado, aba='saude', session=session)

@app.route('/supervisor/saude/config', methods=['POST'])
@login_required
def supervisor_saude_config():
    for k in ['shift_end_time','min_stoppage_comment_min','oee_target_default','backup_retention_days']:
        v = request.form.get(k)
        if v is not None: set_config(k, v)
    log_audit('update_config', 'configuracoes', 'global')
    flash('💾 Configurações salvas.', 'success')
    return redirect(url_for('supervisor_saude'))

@app.route('/supervisor/relatorios')
@login_required
def supervisor_relatorios():
    date_from = request.args.get('date_from', '')
    date_to = request.args.get('date_to', '')
    machine = request.args.get('machine', '')
    where = ["a.qtd_boas IS NOT NULL", "a.status='Ativo'"]
    params = []
    if date_from: where.append("DATE(a.data_hora_inicio) >= ?"); params.append(date_from)
    if date_to: where.append("DATE(a.data_hora_inicio) <= ?"); params.append(date_to)
    if machine: where.append("a.codigo_maquina = ?"); params.append(machine)
    where_sql = " AND ".join(where)

    # OEE por máquina — perf via ciclo padrão dos roteiros
    oee_rows = query(f"""
        SELECT a.codigo_maquina as maquina,
               SUM(a.qtd_boas) as boas, SUM(a.refugo) as refugo,
               SUM((julianday(a.data_hora_fim)-julianday(a.data_hora_inicio))*86400) as run_s,
               AVG(COALESCE(r.tempo_ciclo_minutos,1)*60) as ciclo_s
        FROM apontamentos a
        LEFT JOIN op_etapas_execucao e ON e.num_op=a.num_op AND e.numero_etapa=a.numero_etapa
        LEFT JOIN roteiros_padrao r ON r.numero_desenho=(SELECT numero_desenho FROM ordens_producao WHERE num_op=a.num_op)
             AND r.numero_etapa=a.numero_etapa
        WHERE {where_sql}
        GROUP BY a.codigo_maquina""", tuple(params)) or []
    oee_list = []
    for r in oee_rows:
        run_s = r['run_s'] or 0; boas = r['boas'] or 0; refugo = r['refugo'] or 0
        ciclo = r['ciclo_s'] or 60
        ideal = (boas + refugo) * ciclo
        # Paradas do periodo (todos operadores)
        par = query("SELECT SUM((julianday(COALESCE(data_hora_fim,datetime('now')))-julianday(data_hora_inicio))*86400) as s FROM paradas_maquina WHERE 1=1"
                    + (" AND DATE(data_hora_inicio) >= ?" if date_from else "")
                    + (" AND DATE(data_hora_inicio) <= ?" if date_to else ""), tuple([p for p in [date_from, date_to] if p]), one=True)
        stop_s = par['s'] if par and par['s'] else 0
        total = run_s + stop_s or 1
        availability = run_s/total
        performance = min(1.0, ideal/run_s) if run_s>0 else 0
        quality = boas/((boas+refugo) or 1)
        oee_list.append({'maquina': r['maquina'],
            'availability': round(availability*100,1),
            'performance': round(performance*100,1),
            'quality': round(quality*100,1),
            'oee': round(availability*performance*quality*100,1)})

    # Pareto paradas
    par_rows = query("""SELECT motivo,
        SUM((julianday(COALESCE(data_hora_fim,datetime('now')))-julianday(data_hora_inicio))*1440) as min
        FROM paradas_maquina GROUP BY motivo ORDER BY min DESC""") or []
    total_p = sum(r['min'] or 0 for r in par_rows) or 1
    pareto = []; acc = 0
    for r in par_rows:
        m = round(r['min'] or 0, 1); acc += m
        pareto.append({'motivo': r['motivo'] or 'Sem motivo', 'minutos': m,
                       'pct': round(m/total_p*100,1), 'cumulativa': round(acc/total_p*100,1)})

    # Aging OPs
    aging_rows = query("""SELECT o.*, COALESCE(SUM(e.saldo_residual),0) as saldo
        FROM ordens_producao o LEFT JOIN op_etapas_execucao e ON o.num_op=e.num_op
        WHERE o.status_geral != 'Concluída' GROUP BY o.num_op ORDER BY o.data_criacao""") or []
    aging = []
    for o in aging_rows:
        try: age = (datetime.now().date() - datetime.strptime(o['data_criacao'],'%Y-%m-%d').date()).days
        except Exception: age = 0
        pct = 100 - (o['saldo']*100/o['meta_total']) if o['meta_total'] else 0
        aging.append({'num_op': o['num_op'], 'numero_desenho': o['numero_desenho'],
                      'status_geral': o['status_geral'], 'age': age, 'meta_total': o['meta_total'],
                      'saldo': o['saldo'], 'pct': round(pct,1), 'overdue': age > 7})

    # Produtividade por operador
    prod_rows = query(f"""SELECT a.operador, o.nome,
        SUM(a.qtd_boas) as boas, SUM(a.refugo) as refugo,
        SUM((julianday(a.data_hora_fim)-julianday(a.data_hora_inicio))*24) as horas
        FROM apontamentos a LEFT JOIN operadores o ON o.matricula=a.operador
        WHERE {where_sql} GROUP BY a.operador""", tuple(params)) or []
    produtividade = []
    for r in prod_rows:
        boas = r['boas'] or 0; refugo = r['refugo'] or 0; horas = r['horas'] or 0.01
        produtividade.append({'nome': r['nome'] or r['operador'], 'boas': boas, 'refugo': refugo,
            'pct_refugo': round(refugo/((boas+refugo) or 1)*100,1),
            'pph': round((boas+refugo)/horas, 1)})

    maquinas = query("SELECT * FROM maquinas ORDER BY codigo_maquina") or []
    return pagina('relatorios', oee=oee_list, pareto=pareto, aging=aging, produtividade=produtividade,
            maquinas=maquinas, date_from=date_from, date_to=date_to, machine=machine, aba='rel', session=session)

@app.route('/supervisor/operador/reset/<matricula>', methods=['POST'])
@login_required
def supervisor_reset_senha(matricula):
    nova = request.form.get('nova_senha', '').strip()
    erro = senha_aceitavel(nova)
    if erro:
        flash('❌ ' + erro, 'danger')
        return redirect(url_for('supervisor'))
    alvo = query("SELECT papel FROM operadores WHERE matricula = ?", (matricula,), one=True)
    if alvo and alvo['papel'] == 'admin' and session.get('papel') != 'admin':
        return ('Somente um admin pode redefinir a senha de outro admin', 403)
    query("UPDATE operadores SET senha = ?, must_change_password = 1 WHERE matricula = ?", (gerar_hash_senha(nova), matricula), commit=True)
    log_audit('reset_senha', 'operador', matricula)
    flash(f'🔑 Senha do operador {matricula} redefinida.', 'success')
    return redirect(url_for('supervisor'))

@app.route('/supervisor/operador/excluir/<matricula>', methods=['POST'])
@login_required
@admin_required
def supervisor_operador_excluir(matricula):
    if matricula == session.get('matricula'):
        flash('Você não pode desativar o próprio usuário.', 'danger')
        return redirect(url_for('supervisor_gerenciar'))
    query("UPDATE operadores SET ativo = 0 WHERE matricula = ?", (matricula,), commit=True)
    log_audit('soft_delete', 'operador', matricula)
    flash('🗑️ Operador desativado.', 'info')
    return redirect(url_for('supervisor'))

@app.route('/supervisor/operador/editar/<matricula>', methods=['POST'])
@login_required
def supervisor_operador_editar(matricula):
    nome = request.form.get('nome', '').strip()
    turno = request.form.get('turno', '').strip()
    papel = request.form.get('papel', 'operador').strip()
    if not nome:
        flash('Nome obrigatório', 'danger'); return redirect(url_for('supervisor_gerenciar'))
    if papel not in PAPEIS_VALIDOS:
        flash('Papel inválido.', 'danger'); return redirect(url_for('supervisor_gerenciar'))
    antigo = query("SELECT * FROM operadores WHERE matricula = ?", (matricula,), one=True)
    eh_admin_envolvido = papel == 'admin' or (antigo and antigo['papel'] == 'admin')
    if eh_admin_envolvido and session.get('papel') != 'admin':
        return ('Somente um admin pode conceder ou alterar o papel admin', 403)
    if matricula == session.get('matricula') and papel != (antigo['papel'] if antigo else papel):
        flash('Você não pode alterar o próprio papel.', 'danger'); return redirect(url_for('supervisor_gerenciar'))
    query("UPDATE operadores SET nome = ?, turno = ?, papel = ? WHERE matricula = ?",
          (nome, turno, papel, matricula), commit=True)
    mudancas = []
    if antigo:
        if antigo['nome'] != nome: mudancas.append(f"nome:{antigo['nome']}→{nome}")
        if antigo['turno'] != turno: mudancas.append(f"turno:{antigo['turno']}→{turno}")
        if (antigo['papel'] or '') != papel: mudancas.append(f"papel:{antigo['papel']}→{papel}")
    log_audit('editar', 'operador', matricula, '; '.join(mudancas) or 'sem mudanças')
    flash('✏️ Operador atualizado.', 'success')
    return redirect(url_for('supervisor_gerenciar'))

@app.route('/supervisor/maquina/editar/<codigo>', methods=['POST'])
@login_required
def supervisor_maquina_editar(codigo):
    descricao = request.form.get('descricao', '').strip()
    if not descricao:
        flash('Descrição obrigatória', 'danger'); return redirect(url_for('supervisor_gerenciar'))
    antigo = query("SELECT * FROM maquinas WHERE codigo_maquina = ?", (codigo,), one=True)
    query("UPDATE maquinas SET descricao = ? WHERE codigo_maquina = ?", (descricao, codigo), commit=True)
    mud = f"desc:{antigo['descricao']}→{descricao}" if antigo and antigo['descricao'] != descricao else ''
    log_audit('editar', 'maquina', codigo, mud)
    flash('✏️ Máquina atualizada.', 'success')
    return redirect(url_for('supervisor_gerenciar'))

@app.route('/supervisor/desenho/editar/<numero>', methods=['POST'])
@login_required
def supervisor_desenho_editar(numero):
    nome_peca = request.form.get('nome_peca', '').strip()
    if not nome_peca:
        flash('Nome obrigatório', 'danger'); return redirect(url_for('supervisor_gerenciar'))
    antigo = query("SELECT * FROM desenhos WHERE numero_desenho = ?", (numero,), one=True)
    query("UPDATE desenhos SET nome_peca = ? WHERE numero_desenho = ?", (nome_peca, numero), commit=True)
    mud = f"nome:{antigo['nome_peca']}→{nome_peca}" if antigo and antigo['nome_peca'] != nome_peca else ''
    log_audit('editar', 'desenho', numero, mud)
    flash('✏️ Desenho atualizado.', 'success')
    return redirect(url_for('supervisor_gerenciar'))

@app.route('/supervisor/auditoria')
@login_required
def supervisor_auditoria():
    page = max(1, int(request.args.get('page', 1)))
    per = 50
    total_row = query("SELECT COUNT(*) as c FROM audit_log", one=True)
    total = total_row['c'] if total_row else 0
    total_pages = max(1, (total + per - 1) // per)
    rows = query("SELECT * FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?", (per, (page-1)*per)) or []
    return pagina('auditoria', rows=rows, total=total, page=page, total_pages=total_pages, aba='ger', session=session)

@app.route('/supervisor/op/cancelar/<num_op>', methods=['POST'])
@login_required
def supervisor_op_cancelar(num_op):
    motivo = request.form.get('motivo','').strip()
    if not motivo:
        flash('Justificativa obrigatória.', 'danger'); return redirect(url_for('pcp'))
    query("UPDATE ordens_producao SET status_geral='Cancelada' WHERE num_op = ?", (num_op,), commit=True)
    log_audit('cancelar_op', 'ordem', num_op, motivo)
    flash(f'❌ OP {num_op} cancelada.', 'warning')
    return redirect(url_for('pcp'))

@app.route('/supervisor/op/reabrir/<num_op>', methods=['POST'])
@login_required
def supervisor_op_reabrir(num_op):
    motivo = request.form.get('motivo','').strip()
    if not motivo:
        flash('Justificativa obrigatória.', 'danger'); return redirect(url_for('pcp'))
    query("UPDATE ordens_producao SET status_geral='Em Andamento' WHERE num_op = ? AND status_geral IN ('Concluída','Cancelada')",
          (num_op,), commit=True)
    log_audit('reabrir_op', 'ordem', num_op, motivo)
    flash(f'🔄 OP {num_op} reaberta.', 'success')
    return redirect(url_for('pcp'))


# ============================================
# FASE 4.5 — GERENCIAR (modais) + HISTÓRICO (busca + paginação)
# ============================================


@app.route('/supervisor/gerenciar')
@login_required
def supervisor_gerenciar():
    q = request.args.get('q', '').strip()
    like = f"%{q}%"
    if q:
        operadores = query("SELECT * FROM operadores WHERE ativo=1 AND (matricula LIKE ? OR nome LIKE ?) ORDER BY nome", (like, like)) or []
        maquinas = query("SELECT * FROM maquinas WHERE codigo_maquina LIKE ? OR descricao LIKE ? ORDER BY codigo_maquina", (like, like)) or []
        desenhos = query("SELECT * FROM desenhos WHERE numero_desenho LIKE ? OR nome_peca LIKE ? ORDER BY numero_desenho", (like, like)) or []
    else:
        operadores = query("SELECT * FROM operadores WHERE ativo=1 ORDER BY nome") or []
        maquinas = query("SELECT * FROM maquinas ORDER BY codigo_maquina") or []
        desenhos = query("SELECT * FROM desenhos ORDER BY numero_desenho") or []
    ops_anexo = query("""SELECT o.num_op, a.nome_arquivo FROM ordens_producao o
        LEFT JOIN op_anexos a ON a.num_op = o.num_op
        WHERE o.status_geral NOT IN ('Concluída','Cancelada') ORDER BY o.num_op""") or []
    return pagina('gerenciar', operadores=operadores, maquinas=maquinas, desenhos=desenhos, q=q,
            ops_anexo=ops_anexo, aba='ger', session=session)

@app.route('/supervisor/historico')
@login_required
def supervisor_historico():
    q = request.args.get('q', '').strip()
    date_from = request.args.get('date_from', '')
    date_to = request.args.get('date_to', '')
    status = request.args.get('status', '')
    try: page = max(1, int(request.args.get('page', 1)))
    except Exception: page = 1
    per = 25
    where = ["1=1"]; params = []
    if q:
        where.append("(a.num_op LIKE ? OR a.operador LIKE ? OR a.codigo_maquina LIKE ?)")
        params += [f"%{q}%"]*3
    if date_from: where.append("DATE(a.data_hora_inicio) >= ?"); params.append(date_from)
    if date_to: where.append("DATE(a.data_hora_inicio) <= ?"); params.append(date_to)
    if status: where.append("COALESCE(a.status_aprovacao,'ok') = ?"); params.append(status)
    wsql = " AND ".join(where)
    total_row = query(f"SELECT COUNT(*) as c FROM apontamentos a WHERE {wsql}", tuple(params), one=True)
    total = total_row['c'] if total_row else 0
    total_pages = max(1, (total + per - 1) // per)
    rows = query(f"""SELECT * FROM apontamentos a WHERE {wsql}
        ORDER BY a.data_hora_inicio DESC LIMIT ? OFFSET ?""",
        tuple(params + [per, (page-1)*per])) or []
    from urllib.parse import urlencode
    qs = urlencode({'q':q,'date_from':date_from,'date_to':date_to,'status':status})
    return pagina('historico', rows=rows, total=total, page=page, total_pages=total_pages,
            q=q, date_from=date_from, date_to=date_to, status=status, qs=qs, aba='hist', session=session)


# ============================================
# BACKUP AGENDADO + EXPORT EXCEL/PDF
# ============================================
_last_backup_check = [0.0]

@app.before_request
def check_scheduled_backup():
    """Roda backup no início de cada turno se o último tiver > 24h (limite de 1 check / 5 min)."""
    import time as _t
    if request.path.startswith('/static'):
        return
    now = _t.time()
    if now - _last_backup_check[0] < 300:
        return
    _last_backup_check[0] = now
    try:
        backups = listar_backups()
        if backups:
            fname = backups[0] if isinstance(backups[0], str) else backups[0].get('arquivo', '')
            path = os.path.join(BACKUP_DIR, fname)
            if os.path.exists(path):
                age_h = (time.time() - os.path.getmtime(path)) / 3600
                if age_h < 24:
                    return
        criar_backup()
        log_audit('backup_agendado', 'sistema', 'backup', 'auto >24h')
    except Exception as e:
        print(f"[backup agendado] {e}")

def _report_data(kind):
    """Reaproveita a lógica dos relatórios para export."""
    if kind == 'oee':
        return query("""SELECT a.codigo_maquina as maquina,
            SUM(a.qtd_boas) as boas, SUM(a.refugo) as refugo,
            ROUND(AVG(COALESCE(r.tempo_ciclo_minutos,1)*60),1) as ciclo_s
            FROM apontamentos a
            LEFT JOIN roteiros_padrao r ON r.numero_etapa=a.numero_etapa
            WHERE a.qtd_boas IS NOT NULL GROUP BY a.codigo_maquina""") or []
    if kind == 'pareto':
        return query("""SELECT motivo,
            ROUND(SUM((julianday(COALESCE(data_hora_fim,datetime('now')))-julianday(data_hora_inicio))*1440),1) as minutos
            FROM paradas_maquina GROUP BY motivo ORDER BY minutos DESC""") or []
    if kind == 'aging':
        return query("""SELECT o.num_op, o.numero_desenho, o.status_geral, o.meta_total,
            COALESCE(SUM(e.saldo_residual),0) as saldo, o.data_criacao
            FROM ordens_producao o LEFT JOIN op_etapas_execucao e ON o.num_op=e.num_op
            WHERE o.status_geral != 'Concluída' GROUP BY o.num_op""") or []
    if kind == 'produtividade':
        return query("""SELECT a.operador, o.nome, SUM(a.qtd_boas) as boas, SUM(a.refugo) as refugo,
            ROUND(SUM((julianday(a.data_hora_fim)-julianday(a.data_hora_inicio))*24),2) as horas
            FROM apontamentos a LEFT JOIN operadores o ON o.matricula=a.operador
            WHERE a.qtd_boas IS NOT NULL GROUP BY a.operador""") or []
    return []

@app.route('/supervisor/export/<kind>/<fmt>')
@login_required
def supervisor_export(kind, fmt):
    data = _report_data(kind)
    if not data:
        flash('Sem dados para exportar.', 'info'); return redirect(url_for('supervisor_relatorios'))
    headers = list(data[0].keys())
    if fmt == 'xlsx':
        from openpyxl import Workbook
        wb = Workbook(); ws = wb.active; ws.title = kind[:30]
        ws.append(headers)
        for row in data: ws.append([row[h] for h in headers])
        buf = io.BytesIO(); wb.save(buf); buf.seek(0)
        return send_file(buf, as_attachment=True, download_name=f"{kind}.xlsx",
                         mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    if fmt == 'pdf':
        from reportlab.lib.pagesizes import A4
        from reportlab.lib import colors
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph
        from reportlab.lib.styles import getSampleStyleSheet
        buf = io.BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=A4)
        styles = getSampleStyleSheet()
        elems = [Paragraph(f"Relatório {kind.upper()} — ProFab MES/APS", styles['Title'])]
        rows = [headers] + [[str(r[h]) for h in headers] for r in data]
        t = Table(rows)
        t.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#0d1b2a')),
            ('TEXTCOLOR', (0,0), (-1,0), colors.white),
            ('GRID', (0,0), (-1,-1), 0.4, colors.grey),
            ('FONTSIZE', (0,0), (-1,-1), 7),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#f1f5f9')]),
        ]))
        elems.append(t)
        doc.build(elems)
        buf.seek(0)
        return send_file(buf, as_attachment=True, download_name=f"{kind}.pdf", mimetype="application/pdf")
    flash('Formato inválido', 'danger')
    return redirect(url_for('supervisor_relatorios'))


# ============================================
# ANEXOS DE OP + PENDÊNCIAS + MANUAL
# ============================================
EXTENSOES_ANEXO = ('pdf', 'png', 'jpg', 'jpeg', 'webp', 'gif')

@app.route('/supervisor/op/<num_op>/anexo', methods=['POST'])
@login_required
def supervisor_op_anexo(num_op):
    f = request.files.get('arquivo')
    if not f or not f.filename:
        flash('Selecione um arquivo (PDF ou imagem).', 'danger')
        return redirect(url_for('supervisor_gerenciar'))
    ext = f.filename.rsplit('.', 1)[-1].lower() if '.' in f.filename else ''
    if ext not in EXTENSOES_ANEXO:
        flash('❌ Formato não suportado. Use PDF, PNG, JPG, WEBP ou GIF.', 'danger')
        return redirect(url_for('supervisor_gerenciar'))
    data = f.read()
    if len(data) > 20 * 1024 * 1024:
        flash('❌ Arquivo muito grande (máx. 20MB).', 'danger')
        return redirect(url_for('supervisor_gerenciar'))
    if not query("SELECT 1 FROM ordens_producao WHERE num_op = ?", (num_op,), one=True):
        flash('OP não encontrada.', 'danger')
        return redirect(url_for('supervisor_gerenciar'))
    nome_disco = f"{secrets.token_hex(12)}.{ext}"
    try:
        os.makedirs(UPLOAD_DIR, exist_ok=True)
        with open(os.path.join(UPLOAD_DIR, nome_disco), 'wb') as fh:
            fh.write(data)
    except OSError:
        app.logger.exception("Falha ao gravar anexo da OP %s", num_op)
        flash('❌ Falha ao salvar o arquivo no servidor.', 'danger')
        return redirect(url_for('supervisor_gerenciar'))
    antigos = query("SELECT storage_path FROM op_anexos WHERE num_op = ?", (num_op,)) or []
    query("DELETE FROM op_anexos WHERE num_op = ?", (num_op,), commit=True)
    for antigo in antigos:
        try:
            os.remove(os.path.join(UPLOAD_DIR, os.path.basename(antigo['storage_path'] or '')))
        except OSError:
            pass
    query("""INSERT INTO op_anexos (num_op, nome_arquivo, storage_path, content_type, enviado_por)
             VALUES (?, ?, ?, ?, ?)""",
          (num_op, os.path.basename(f.filename), nome_disco, f.content_type or 'application/octet-stream',
           session.get('matricula')), commit=True)
    log_audit('upload_anexo', 'op', num_op, f.filename)
    flash(f'📎 Desenho anexado à OP {num_op}.', 'success')
    return redirect(url_for('supervisor_gerenciar'))

@app.route('/anexo/<num_op>')
@login_required
def ver_anexo(num_op):
    a = query("SELECT * FROM op_anexos WHERE num_op = ? ORDER BY id DESC LIMIT 1", (num_op,), one=True)
    if not a:
        flash('Nenhum desenho anexado a esta OP.', 'info')
        return redirect(url_for('operador'))
    caminho = os.path.join(UPLOAD_DIR, os.path.basename(a['storage_path'] or ''))
    if not os.path.isfile(caminho):
        flash('Arquivo do desenho não encontrado no servidor.', 'danger')
        return redirect(url_for('operador'))
    mt = a['content_type'] or mimetypes.guess_type(a['nome_arquivo'])[0] or 'application/octet-stream'
    return send_file(caminho, mimetype=mt, download_name=a['nome_arquivo'])

@app.route('/pendencias/count')
def pendencias_count():
    if not session.get('matricula'):
        return jsonify({'count': 0}), 401
    r = query("SELECT COUNT(*) as c FROM apontamentos WHERE status_aprovacao = 'pendente' OR auto_fechado = 1", one=True)
    andon = _andon_ativos() if e_supervisor(session.get('papel')) else []
    return jsonify({'count': r['c'] if r else 0, 'andon': andon})


@app.route('/manual')
@login_required
def manual():
    return pagina('manual', max_tent=MAX_TENTATIVAS_LOGIN, bloqueio_min=BLOQUEIO_LOGIN_MINUTOS, sessao_h=SESSAO_HORAS,
            min_stop=get_config('min_stoppage_comment_min', '15'), aba='manual', session=session)


# ============================================
# ACOMPANHAMENTO DE OP POR FASE (PCP)
# ============================================

LIMITE_FASE_PARADA_H = 8
HORAS_PRODUTIVAS_DIA = 16


def _parse_dt(valor):
    for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M', '%Y-%m-%d'):
        try:
            return datetime.strptime(str(valor)[:19], fmt)
        except (ValueError, TypeError):
            continue
    return None


def _analise_op(op):
    """Detecta fases paradas e estima a entrega da OP pelo tempo de ciclo do roteiro."""
    num_op = op['num_op']
    etapas = query("""SELECT e.*, r.tempo_ciclo_minutos FROM op_etapas_execucao e
        LEFT JOIN roteiros_padrao r ON r.numero_desenho = ? AND r.numero_etapa = e.numero_etapa
        WHERE e.num_op = ? ORDER BY e.numero_etapa""", (op['numero_desenho'], num_op)) or []
    ult = {r['numero_etapa']: r for r in (query("""SELECT numero_etapa,
        MAX(COALESCE(data_hora_fim, data_hora_inicio)) as ultima,
        SUM(CASE WHEN qtd_boas IS NULL AND status='Ativo' THEN 1 ELSE 0 END) as ativos
        FROM apontamentos WHERE num_op = ? GROUP BY numero_etapa""", (num_op,)) or [])}
    agora = datetime.now()
    referencia = op['data_criacao']
    primeira_aberta = True
    fases, minutos = [], 0
    for e in etapas:
        u = ult.get(e['numero_etapa'])
        concluida = e['status_execucao'] == 'Concluída'
        ativa = bool(u and u['ativos'])
        dt = _parse_dt((u['ultima'] if u and u['ultima'] else None) or referencia)
        horas = round((agora - dt).total_seconds() / 3600, 1) if dt else None
        candidata = not concluida and not ativa and (bool(u) or primeira_aberta)
        parada = candidata and horas is not None and horas >= LIMITE_FASE_PARADA_H
        if not concluida:
            primeira_aberta = False
            minutos += (e['saldo_residual'] or 0) * (e['tempo_ciclo_minutos'] or 0)
        if u and u['ultima']:
            referencia = u['ultima']
        fases.append({'numero_etapa': e['numero_etapa'], 'descricao_etapa': e['descricao_etapa'] or '',
                      'estado': 'Concluída' if concluida else ('Em produção' if ativa else 'Pendente'),
                      'parada': parada, 'horas_sem': horas})
    dias = minutos / 60 / HORAS_PRODUTIVAS_DIA
    previsao = agora + timedelta(days=dias) if minutos > 0 else None
    prometida = _parse_dt(op['data_prometida']) if 'data_prometida' in op.keys() and op['data_prometida'] else None
    atrasada = bool(prometida and previsao and previsao.date() > prometida.date())
    return {'fases': fases, 'horas_restantes': round(minutos / 60, 1), 'previsao': previsao,
            'paradas': sum(1 for f in fases if f['parada']), 'data_prometida': prometida, 'atrasada': atrasada}


@app.route('/pcp/acompanhar/<num_op>')
@login_required
def pcp_acompanhar(num_op):
    op = query("SELECT * FROM ordens_producao WHERE num_op = ?", (num_op,), one=True)
    if not op:
        flash('OP não encontrada', 'danger')
        return redirect(url_for('pcp'))

    etapas_rows = query("SELECT * FROM op_etapas_execucao WHERE num_op = ? ORDER BY numero_etapa", (num_op,)) or []
    resumo = {r['numero_etapa']: r for r in (query("""
        SELECT numero_etapa, COALESCE(SUM(qtd_boas),0) as produzidas, COALESCE(SUM(refugo),0) as refugo,
               COALESCE(SUM(CASE WHEN status_aprovacao='pendente' THEN 1 ELSE 0 END),0) as pendentes
        FROM apontamentos WHERE num_op = ? GROUP BY numero_etapa""", (num_op,)) or [])}
    ativos = query("""SELECT a.numero_etapa, a.operador, o.nome, a.codigo_maquina
        FROM apontamentos a LEFT JOIN operadores o ON o.matricula = a.operador
        WHERE a.num_op = ? AND a.qtd_boas IS NULL AND a.status = 'Ativo'""", (num_op,)) or []

    fases = []
    for e in etapas_rows:
        r = resumo.get(e['numero_etapa'], {'produzidas': 0, 'refugo': 0, 'pendentes': 0})
        total_fase = (r['produzidas'] or 0) + (r['refugo'] or 0) + (e['saldo_residual'] or 0)
        pct = round((r['produzidas'] or 0) / total_fase * 100, 1) if total_fase else 0
        fases.append({
            'numero_etapa': e['numero_etapa'], 'descricao': e['descricao_etapa'],
            'status': e['status_execucao'], 'saldo': e['saldo_residual'],
            'produzidas': r['produzidas'], 'refugo': r['refugo'], 'pendentes': r['pendentes'],
            'pct': pct, 'total_fase': total_fase,
            'em_producao': any(a['numero_etapa'] == e['numero_etapa'] for a in ativos),
            'ativos': [a for a in ativos if a['numero_etapa'] == e['numero_etapa']],
        })

    analise = _analise_op(op)
    info = {f['numero_etapa']: f for f in analise['fases']}
    for f in fases:
        f['parada'] = info[f['numero_etapa']]['parada']
        f['horas_sem'] = info[f['numero_etapa']]['horas_sem']

    saldo_total = sum(f['saldo'] for f in fases)
    trabalho = (op['meta_total'] or 0) * len(fases)
    progresso_total = round(max(0, min(100, (trabalho - saldo_total) / trabalho * 100)), 1) if trabalho else 0

    historico = query("""SELECT a.*, o.nome as nome_op FROM apontamentos a
        LEFT JOIN operadores o ON o.matricula = a.operador
        WHERE a.num_op = ? ORDER BY a.data_hora_inicio DESC LIMIT 40""", (num_op,)) or []

    return pagina('acompanhar', op=op, fases=fases, historico=historico,
            saldo_total=saldo_total, progresso_total=progresso_total, analise=analise,
            limite_parada=LIMITE_FASE_PARADA_H, horas_dia=HORAS_PRODUTIVAS_DIA, aba='pcp', session=session)


DIAS_UTEIS_SEMANA = 5


def _andon_ativos():
    agora = datetime.now()
    rows = query("""SELECT p.id, p.codigo_maquina, p.motivo, p.data_hora_inicio, p.operador, o.nome
        FROM paradas_maquina p LEFT JOIN operadores o ON o.matricula = p.operador
        WHERE p.status = 'Ativa' ORDER BY p.data_hora_inicio""") or []
    out = []
    for r in rows:
        dt = _parse_dt(r['data_hora_inicio'])
        out.append({'id': r['id'], 'maquina': r['codigo_maquina'], 'motivo': r['motivo'],
                    'operador': r['nome'] or r['operador'],
                    'minutos': int((agora - dt).total_seconds() // 60) if dt else 0})
    return out


def _carga_maquinas():
    rows = query("""SELECT r.codigo_maquina_padrao as maquina, m.descricao,
            SUM(e.saldo_residual * COALESCE(r.tempo_ciclo_minutos, 0)) / 60.0 as horas
        FROM op_etapas_execucao e
        JOIN ordens_producao o ON o.num_op = e.num_op
        JOIN roteiros_padrao r ON r.numero_desenho = o.numero_desenho AND r.numero_etapa = e.numero_etapa
        LEFT JOIN maquinas m ON m.codigo_maquina = r.codigo_maquina_padrao
        WHERE o.status_geral NOT IN ('Concluída', 'Cancelada') AND e.status_execucao != 'Concluída' AND e.saldo_residual > 0
        GROUP BY r.codigo_maquina_padrao ORDER BY horas DESC""") or []
    cap = HORAS_PRODUTIVAS_DIA * DIAS_UTEIS_SEMANA
    return [{'maquina': r['maquina'], 'descricao': r['descricao'] or '', 'horas': round(r['horas'] or 0, 1),
             'pct': round((r['horas'] or 0) / cap * 100, 1)} for r in rows]


def _oee_hoje(cod):
    r = query("""SELECT SUM(a.qtd_boas) as boas, SUM(a.refugo) as refugo,
            SUM((julianday(a.data_hora_fim) - julianday(a.data_hora_inicio)) * 86400) as run_s,
            AVG(COALESCE(rp.tempo_ciclo_minutos, 1) * 60) as ciclo_s
        FROM apontamentos a LEFT JOIN ordens_producao o ON o.num_op = a.num_op
        LEFT JOIN roteiros_padrao rp ON rp.numero_desenho = o.numero_desenho AND rp.numero_etapa = a.numero_etapa
        WHERE a.codigo_maquina = ? AND a.qtd_boas IS NOT NULL AND DATE(a.data_hora_inicio) = DATE('now')""", (cod,), one=True)
    run_s = (r['run_s'] or 0) if r else 0
    if run_s <= 0:
        return None
    par = query("""SELECT SUM((julianday(COALESCE(data_hora_fim, datetime('now'))) - julianday(data_hora_inicio)) * 86400) as s
        FROM paradas_maquina WHERE codigo_maquina = ? AND DATE(data_hora_inicio) = DATE('now')""", (cod,), one=True)
    stop_s = (par['s'] or 0) if par else 0
    boas, refugo = r['boas'] or 0, r['refugo'] or 0
    disp = run_s / (run_s + stop_s)
    perf = min(1.0, (boas + refugo) * (r['ciclo_s'] or 60) / run_s)
    qual = boas / ((boas + refugo) or 1)
    return round(disp * perf * qual * 100, 1)


@app.route('/pcp/tv')
@login_required
def pcp_tv():
    agora = datetime.now()
    andon = {}
    for p in _andon_ativos():
        if p['maquina']:
            andon.setdefault(p['maquina'], p)
    ativos = {}
    for a in query("""SELECT a.*, o.nome FROM apontamentos a LEFT JOIN operadores o ON o.matricula = a.operador
            WHERE a.qtd_boas IS NULL AND a.status = 'Ativo' ORDER BY a.data_hora_inicio""") or []:
        dt = _parse_dt(a['data_hora_inicio'])
        ativos.setdefault(a['codigo_maquina'], {'num_op': a['num_op'], 'numero_etapa': a['numero_etapa'],
            'operador': a['operador'], 'nome': a['nome'], 'minutos': int((agora - dt).total_seconds() // 60) if dt else 0})
    maquinas, cont = [], {'prod': 0, 'par': 0, 'livre': 0}
    for m in query("SELECT * FROM maquinas WHERE status_operacional = 'Ativa' ORDER BY codigo_maquina") or []:
        cod = m['codigo_maquina']
        if cod in andon:
            classe, status = 'par', '🔴 PARADA'
        elif cod in ativos:
            classe, status = 'prod', '🟢 PRODUZINDO'
        else:
            classe, status = 'livre', '⚪ LIVRE'
        cont[classe] += 1
        maquinas.append({'codigo': cod, 'descricao': m['descricao'], 'classe': classe, 'status': status,
                         'parada': andon.get(cod), 'ap': ativos.get(cod), 'oee': _oee_hoje(cod)})
    return render_template('tv.html', maquinas=maquinas, cont=cont, agora=agora)


@app.route('/pcp/data_prometida/<num_op>', methods=['POST'])
@login_required
def pcp_data_prometida(num_op):
    valor = request.form.get('data_prometida') or None
    query("UPDATE ordens_producao SET data_prometida = ? WHERE num_op = ?", (valor, num_op), commit=True)
    log_audit('data_prometida', 'op', num_op, valor or 'removida')
    flash('📅 Data prometida atualizada', 'success')
    return redirect(url_for('pcp_acompanhar', num_op=num_op))


# Inicializa o banco ao importar (gunicorn) ou ao rodar direto.
init_db()

if __name__ == '__main__':
    port = int(os.environ.get('PORT', '3000'))
    print(f"🌐 MES/APS em http://0.0.0.0:{port}")
    app.run(host='0.0.0.0', port=port, debug=DEBUG)
