# Visual Casillas MES (Etapa 2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Dar a todas as telas do MES a aparência do Fábrica PRO com a marca Casillas MES, sem mudar nenhuma função.

**Architecture:** Os templates saem de dentro do `mes_aps.py` e vão para `templates/` (Jinja com `base.html` e `{% extends %}`). A aparência vem de um único `static/css/app.css`, que reaproveita os nomes de classe já usados pelas telas (`card`, `btn-*`, `table`, `badge`, `alert`, `form-group`, `metric`, `grid-2`…). Assim, a troca do CSS já muda todas as telas de uma vez, e cada tarefa depois só limpa as cores fixas no HTML de cada tela. O JS comum (menu, tema, cronômetro, sino e Andon) vai para `static/js/app.js`. Tudo é servido localmente, sem CDN.

**Tech Stack:** Flask 3 (Jinja), CSS puro com variáveis, ícones Lucide em sprite SVG, Chart.js UMD guardado localmente, pytest, Playwright (somente para os prints de conferência).

**Spec:** `docs/superpowers/specs/2026-12-03-visual-fabrica-pro-design.md`

## Global Constraints

- Nenhuma função nova e nenhuma mudança de regra: rotas, consultas SQL, permissões e CSRF ficam iguais.
- Nenhum recurso externo: nenhum `http://` ou `https://` em `templates/` e `static/` (incluindo o Chart.js, que hoje vem do jsdelivr).
- Nome no topo: `Casillas MES`. Logo: C laranja com losango azul (SVG simples em `static/img/logo.svg` até o Igor enviar o oficial).
- Cores: laranja Casillas `#f97316` como destaque, azul do losango `#2563eb`, verde de produção `#16a34a`, vermelho de parada `#dc2626`, barra superior `#0f172a` (slate-900), fundo claro `#f1f5f9` (slate-100) e cartões `#ffffff`.
- Tema claro por padrão; tema escuro por `data-tema="escuro"` em `<html>`, guardado no `localStorage` com a chave `mes-tema`. A TV/Andon é sempre escura.
- Celular primeiro: tudo deve funcionar com 390 px de largura e sem rolagem horizontal da página. Tabelas largas rolam dentro do próprio `.table-wrap`.
- Alvos de toque de no mínimo 44 px. No terminal do operador, os botões principais têm no mínimo 56 px.
- Todos os `data-testid` atuais são mantidos.
- Não mostrar números de exemplo do protótipo (OEE 93% etc.).
- A impressão da OP continua em preto e branco.
- O `Dockerfile` precisa copiar `templates/` e `static/`.

## Review Focus

1. **Papel `pcp` no menu:** o PCP não pode ver links de Operador, Supervisor nem Admin, porque hoje ele é redirecionado de `/operador`. Teste: `test_menu_por_papel` na Task 3.
2. **Sessão sem `papel` (contas legadas):** o menu deve tratar como `operador` e não quebrar. Teste: `test_menu_sem_papel_trata_como_operador` na Task 3.
3. **Tema escuro antes da pintura:** a página não pode piscar em branco ao abrir no tema escuro. O script que lê `mes-tema` fica inline no `<head>`, antes do CSS. Teste: `test_tema_aplicado_no_head` na Task 3.
4. **Nome longo do usuário na barra de 390 px:** não pode empurrar o ☰ para fora da tela. O nome é cortado com reticências. Confere-se no print `supervisor.png` na Task 7.
5. **Mensagem flash com HTML ou aspas:** continua escapada no Jinja. Teste: `test_flash_escapado` na Task 3.

---

### Task 1: Extrair os templates para arquivos, sem mudar o visual

**Files:**
- Create: `templates/base.html`, `templates/_fase.css.html`, `templates/_modal.css.html`, e um arquivo por template em `templates/telas/` (`login.html`, `trocar_senha.html`, `operador.html`, `pcp.html`, `consulta.html`, `backup.html`, `roteiro_gestao.html`, `supervisor.html`, `fila.html`, `saude.html`, `relatorios.html`, `gerenciar.html`, `historico.html`, `manual.html`, `acompanhar.html`, `auditoria.html`), além de `templates/impressao.html` e `templates/tv.html`
- Modify: `mes_aps.py` (remover as constantes `*_TEMPLATE`, `FASE_TEMPLATE_BASE` e `MODAL_CSS`, e trocar `render_template_string` por `render_template`)
- Modify: `Dockerfile` (adicionar `COPY templates/ templates/` e `COPY static/ static/`)
- Test: `tests/test_telas.py`

**Interfaces:**
- Produces: `pagina(tela: str, aba: str, **ctx) -> str` em `mes_aps.py`. Renderiza `templates/telas/<tela>.html`, que faz `{% extends "base.html" %}` e preenche `{% block conteudo %}`. Todas as rotas que hoje fazem `render_template_string(BASE_TEMPLATE, conteudo=render_template_string(X, ...))` passam a chamar `pagina('x', aba=..., ...)`.
- Produces: fixture `logado(mes, papel)` em `tests/conftest.py`, que devolve um test client já logado com a senha trocada. O papel `admin` usa `admin`/`SenhaForte9`. Para os outros papéis, a fixture cria o usuário via SQL com `must_change_password=0`.

- [ ] **Step 1: Write the failing test**

```python
TELAS_GET = ["/operador", "/pcp", "/supervisor", "/supervisor/consulta", "/supervisor/backup",
             "/supervisor/fila", "/supervisor/saude", "/supervisor/relatorios", "/supervisor/gerenciar",
             "/supervisor/historico", "/supervisor/auditoria", "/supervisor/roteiro/gerenciar",
             "/manual", "/pcp/tv", "/trocar-senha"]

@pytest.mark.parametrize("rota", TELAS_GET)
def test_tela_abre_para_admin(mes, rota):
    c = logado(mes, "admin")
    r = c.get(rota)
    assert r.status_code == 200
    assert "Traceback" not in r.get_data(as_text=True)

def test_nenhum_template_embutido(mes):
    src = open(mes.__file__, encoding="utf-8").read()
    assert "render_template_string" not in src
    assert "_TEMPLATE = \"\"\"" not in src
```

Inclua também `/pcp/imprimir/<num_op>` e `/pcp/acompanhar/<num_op>`, usando a primeira OP dos dados de demonstração.

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_telas.py -v`
Expected: `test_nenhum_template_embutido` FAIL. As rotas devem PASSAR já agora, o que serve de rede de segurança antes da extração.

- [ ] **Step 3: Extrair com um script descartável**

Escreva um script em `/tmp` (não versionado) que importe `mes_aps`, grave cada constante como arquivo e converta `{{ conteudo|safe }}` em `{% block conteudo %}{% endblock %}`. `FASE_TEMPLATE_BASE` e `MODAL_CSS` viram `{% include "_fase.css.html" %}` e `{% include "_modal.css.html" %}`. O HTML montado em variável na rota `/supervisor/auditoria` (por volta da linha 3176) vira `telas/auditoria.html`. Depois, troque as chamadas no `mes_aps.py` à mão.

- [ ] **Step 4: Run all tests**

Run: `pytest -q`
Expected: todos PASSAM, inclusive os 9 testes de `test_seguranca.py`. Confira à mão que `/operador` tem a mesma aparência de antes.

- [ ] **Step 5: Commit**

```bash
git add templates mes_aps.py Dockerfile tests
git commit -m "refactor: templates em arquivos (sem mudança visual)"
```

### Task 2: Recursos locais (CSS, ícones, logo, Chart.js, JS comum)

**Files:**
- Create: `static/css/app.css`, `static/img/icons.svg`, `static/img/logo.svg`, `static/js/app.js`, `static/vendor/chart.umd.min.js`
- Modify: `templates/base.html`, `templates/telas/relatorios.html` (trocar o `<script src="https://cdn...chart.js">`)
- Test: `tests/test_telas.py`

**Interfaces:**
- Produces, no CSS: as variáveis `--bg`, `--card`, `--borda`, `--texto`, `--texto-suave`, `--destaque` (laranja), `--azul`, `--ok`, `--perigo`, `--aviso` e `--topo`, com valores trocados em `[data-tema="escuro"]`. O CSS também precisa definir, nesse estilo novo, todas as classes da lista do Step 3.
- Produces, no sprite: os símbolos `i-menu`, `i-bell`, `i-moon`, `i-sun`, `i-logout`, `i-play`, `i-square`, `i-pause`, `i-alert`, `i-factory`, `i-clipboard`, `i-monitor`, `i-search`, `i-check`, `i-chart`, `i-heart`, `i-settings`, `i-history`, `i-book`, `i-database`, `i-wrench`, `i-git-branch`, `i-user`, `i-x`, copiados dos SVG do `lucide-static` (licença ISC; manter o aviso no topo do arquivo). Uso: `<svg class="ic"><use href="/static/img/icons.svg#i-menu"/></svg>`.
- Produces, no JS (`static/js/app.js`): as funções `alternarTema()`, `abrirMenu()`, `fecharMenu()`, `updateChronos()` e `updateBadgeFila()`, movidas do `BASE_TEMPLATE` atual com o mesmo comportamento. `isSup` passa a ser lido de `document.body.dataset.sup === "1"`.

- [ ] **Step 1: Write the failing test**

```python
def test_sem_recurso_externo():
    for raiz in ("templates", "static/css", "static/js"):
        for caminho in pathlib.Path(ROOT, raiz).rglob("*.*"):
            txt = caminho.read_text(encoding="utf-8")
            assert "https://" not in txt and "http://" not in txt, caminho

@pytest.mark.parametrize("arq", ["css/app.css", "js/app.js", "img/icons.svg", "img/logo.svg", "vendor/chart.umd.min.js"])
def test_static_servido(mes, arq):
    assert mes.app.test_client().get(f"/static/{arq}").status_code == 200
```

`static/vendor/` fica fora do teste de "https://", porque o arquivo minificado traz URLs dentro de comentários.

- [ ] **Step 2: Run it to verify it fails**

Run: `pytest tests/test_telas.py -k "externo or static" -v`
Expected: FAIL (os arquivos não existem e há link de CDN).

- [ ] **Step 3: Criar os arquivos**

`app.css` deve cobrir: `card`, `btn` e as variantes `btn-success`/`btn-primary`/`btn-secondary`/`btn-info`/`btn-warning`/`btn-danger`/`btn-sm`, `table`, `table.rep` e `.table-wrap`, `badge` (`b-ok`/`b-pend`/`b-late` e `badge-success`/`danger`/`warning`/`info`), `alert-*`, `form-group`, `grid-2`, `grid-3`, `metric` (`.v` e `.l`, `ok`/`warn`/`danger`), `metric-card`, `row-flex`, `filter-row`, `bar`, `progress-bar`, `modal-bg`/`modal-box`/`modal-close`, `list-row`, `text-muted`, `pagination` e `@media print`. Também deve trazer as classes novas do layout: `.topo`, `.menu-lateral`, `.menu-grupo`, `.conteudo`, `.stats` (grade de 2 colunas abaixo de 768 px e de 4 colunas acima) e `.ic`.

Chart.js: `npm pack chart.js@4` e copie `dist/chart.umd.min.js`. Logo: um SVG com um "C" geométrico laranja e um losango azul ao lado.

- [ ] **Step 4: Run tests**

Run: `pytest -q`
Expected: todos PASSAM.

- [ ] **Step 5: Commit**

```bash
git add static templates tests
git commit -m "feat: CSS Casillas, ícones e Chart.js locais"
```

### Task 3: Novo `base.html` (barra superior, menu lateral, tema)

**Files:**
- Modify: `templates/base.html`
- Delete conteúdo: `templates/_fase.css.html` e `templates/_modal.css.html` ficam vazios e são removidos dos includes, porque as regras já estão no `app.css`
- Test: `tests/test_base.py`

**Interfaces:**
- Consumes: `pagina()` (Task 1), as classes e o sprite da Task 2.
- Produces: em `base.html`, `{% block conteudo %}`, `{% block titulo %}` e `{% block acoes_topo %}` (botões de ação no topo da página, opcional). O `<body>` recebe `data-sup="1"` para supervisor e admin.
- Grupos do menu (rótulo → itens visíveis por papel):
  - **Chão de fábrica:** Terminal do operador `/operador` (todos, exceto `pcp`), Painel TV `/pcp/tv` (pcp, supervisor e admin)
  - **PCP:** Ordens de produção `/pcp` (pcp, supervisor e admin), Consultar OP `/supervisor/consulta` (supervisor e admin)
  - **Engenharia:** Roteiros `/supervisor/roteiro/gerenciar`, Cadastros `/supervisor/gerenciar` (supervisor e admin)
  - **Supervisão:** Painel do supervisor `/supervisor`, Fila de validação `/supervisor/fila` (com `badge-fila`), Relatórios `/supervisor/relatorios`, Saúde `/supervisor/saude` (supervisor e admin)
  - **Sistema:** Histórico `/supervisor/historico`, Auditoria `/supervisor/auditoria` (supervisor e admin), Backup `/supervisor/backup` (somente admin), Manual `/manual` (todos)

- [ ] **Step 1: Write the failing tests**

```python
def test_menu_por_papel(mes):
    html = logado(mes, "pcp").get("/pcp").get_data(as_text=True)
    assert 'href="/pcp"' in html and 'href="/operador"' not in html and 'href="/supervisor"' not in html
    html = logado(mes, "operador").get("/operador").get_data(as_text=True)
    assert 'href="/pcp"' not in html and 'href="/manual"' in html
    html = logado(mes, "supervisor").get("/supervisor").get_data(as_text=True)
    assert 'href="/supervisor/backup"' not in html
    assert 'href="/supervisor/backup"' in logado(mes, "admin").get("/supervisor").get_data(as_text=True)

def test_menu_sem_papel_trata_como_operador(mes):  # conta legada com papel NULL
    ...  # cria usuário com papel NULL; GET /operador == 200 e sem 'href="/pcp"'

def test_marca_e_testids(mes):
    html = logado(mes, "admin").get("/supervisor").get_data(as_text=True)
    assert "Casillas MES" in html and "/static/img/logo.svg" in html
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
```

- [ ] **Step 2: Run to verify they fail**

Run: `pytest tests/test_base.py -v`
Expected: FAIL em `test_marca_e_testids` (não há "Casillas MES"), `test_menu_por_papel` (o menu atual não esconde Backup do supervisor) e `test_tema_aplicado_no_head`.

- [ ] **Step 3: Reescrever `base.html`**

Estrutura: `.topo`, fixa, com ☰, logo, o texto "Casillas MES", o sino (que leva a `/supervisor/fila` e mostra a contagem), 🌙/☀, avatar com a inicial e, ao tocar, o nome, o `#matrícula`, o papel e o botão Sair. Abaixo, o `.menu-lateral`: em telas com menos de 1024 px, ele abre por cima com fundo escurecido; acima disso, fica fixo com 260 px. Depois vem o `.conteudo` com o banner Andon, os flashes e o bloco. O nome do usuário recebe `max-width` e `text-overflow: ellipsis`.

- [ ] **Step 4: Run tests**

Run: `pytest -q`
Expected: todos PASSAM.

- [ ] **Step 5: Commit**

```bash
git commit -am "feat: layout Casillas MES com menu por papel e tema"
```

### Task 4: Login e troca de senha

**Files:**
- Modify: `templates/telas/login.html`, `templates/telas/trocar_senha.html`
- Test: `tests/test_telas.py`

**Interfaces:**
- Consumes: `base.html` com `{% block layout %}`. O login usa `layout="simples"`: sem menu, cartão centralizado, logo grande, "Casillas MES" e embaixo "Gestão da produção".

- [ ] **Step 1: Teste** `test_telas_sem_cor_antiga[tela]`, parametrizado com as telas já migradas (aqui `login` e `trocar_senha`). Ele lê o arquivo do template e verifica que não aparece nenhuma das cores antigas: `#0d1b2a`, `#111927`, `#1a2a3a`, `#0a0e17`, `#4fc3f7`, `#78909c`, `#1a3a4a`, `#1a237e`. Cada tarefa seguinte acrescenta as suas telas a essa lista.
- [ ] **Step 2: Run** `pytest tests/test_telas.py -k cor_antiga -v`. Expected: FAIL.
- [ ] **Step 3: Refazer as duas telas** usando apenas as classes do `app.css`, sem `style=` com cor.
- [ ] **Step 4: Run** `pytest -q`. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "feat: login e troca de senha no visual Casillas"`

### Task 5: Terminal do operador

**Files:**
- Modify: `templates/telas/operador.html`
- Test: `tests/test_telas.py`

- [ ] **Step 1: Testes**: acrescentar `operador` ao `test_telas_sem_cor_antiga`. Escrever também `test_operador_acao_principal`: com uma atividade ativa nos dados de teste (criada pelo POST `/operador/iniciar`), o HTML contém `class="btn btn-success btn-grande"` no Iniciar e o formulário de fechar com `btn-grande`.
- [ ] **Step 2: Run** e ver FAIL.
- [ ] **Step 3: Refazer**: no topo, três números em `.stats` (Ativas, Peças boas hoje, Refugo/qualidade); o cartão "Iniciar produção" com seletores grandes; as atividades ativas em cartões com cronômetro grande e botões Fechar e Parada em `.btn-grande` (56 px); e o desenho da OP. Adicione `.btn-grande` ao `app.css`.
- [ ] **Step 4: Run** `pytest -q`. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "feat: terminal do operador no visual Casillas"`

### Task 6: Painel do supervisor

**Files:**
- Modify: `templates/telas/supervisor.html`
- Test: `tests/test_telas.py`

- [ ] **Step 1: Teste**: acrescentar `supervisor` ao `test_telas_sem_cor_antiga`.
- [ ] **Step 2: Run** e ver FAIL.
- [ ] **Step 3: Refazer**: os quatro números (Operadores, Máquinas, OPs ativas, Apontamentos hoje) em `.stats`. Os formulários de cadastro ficam em cartões recolhíveis com `<details>`, para o celular não exigir rolagem enorme. Botões de atalho no `{% block acoes_topo %}`: Nova OP (`/pcp`), Consultar OP e Fila.
- [ ] **Step 4: Run** `pytest -q`. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "feat: painel do supervisor no visual Casillas"`

### Task 7: Prints de conferência e PARADA para aprovação

**Files:**
- Create: `tools/prints.py` (Playwright: sobe o app com dados de demonstração em uma pasta temporária, faz login como admin, troca a senha e salva PNGs de 390×844, em escala 2, em `prints/`, nos dois temas)
- Modify: `.gitignore` (adicionar `prints/`)

- [ ] **Step 1:** `python tools/prints.py` gera `login`, `operador`, `supervisor` e `menu-aberto`, cada um em `-claro` e `-escuro`.
- [ ] **Step 2:** Olhar cada PNG: sem rolagem horizontal, nome do usuário cortado e não vazando, menu cobrindo a tela.
- [ ] **Step 3:** Commit e push do branch `etapa-2-visual`. Enviar ao Igor uma imagem que junte os prints claros.
- [ ] **Step 4: PARAR.** Só seguir para a Task 8 depois que o Igor aprovar ou pedir ajustes. Os ajustes viram novas tarefas antes da 8.

### Task 8: Telas de PCP e consulta

**Files:** `templates/telas/pcp.html`, `consulta.html`, `acompanhar.html`, `roteiro_gestao.html`

- [ ] **Step 1:** Acrescentar as quatro telas ao `test_telas_sem_cor_antiga`. Run: FAIL.
- [ ] **Step 2:** Refazer as telas. Tabelas dentro de `.table-wrap`. Modais com `modal-box`.
- [ ] **Step 3:** Run `pytest -q`: PASS. Rodar `tools/prints.py` com essas telas acrescentadas e conferir.
- [ ] **Step 4:** Commit `feat: telas de PCP no visual Casillas`.

### Task 9: Telas de supervisão e sistema

**Files:** `templates/telas/fila.html`, `saude.html`, `relatorios.html`, `gerenciar.html`, `historico.html`, `auditoria.html`, `backup.html`, `manual.html`

- [ ] **Step 1:** Acrescentar as oito telas ao `test_telas_sem_cor_antiga`. Run: FAIL.
- [ ] **Step 2:** Refazer as telas. Os gráficos de Relatórios leem as cores das variáveis CSS (`getComputedStyle`), para funcionar nos dois temas.
- [ ] **Step 3:** Run `pytest -q`: PASS. Conferir os prints.
- [ ] **Step 4:** Commit `feat: telas de supervisão no visual Casillas`.

### Task 10: TV/Andon e impressão da OP

**Files:** `templates/tv.html`, `templates/impressao.html`

- [ ] **Step 1: Testes:** `test_tv_escura_com_marca` (o HTML de `/pcp/tv` contém "Casillas MES" e `/static/css/app.css`, e o `<html>` tem `data-tema="escuro"` fixo). `test_impressao_preto_e_branco` (`impressao.html` não contém `#f97316` nem `#2563eb`).
- [ ] **Step 2:** Run e ver FAIL.
- [ ] **Step 3:** A TV recebe o logo e os cartões de máquina no novo estilo, com verde produzindo e vermelho parada piscando, mantendo o `refresh` de 30 s. A impressão recebe o logo em preto e cabeçalho limpo.
- [ ] **Step 4:** Run `pytest -q`: PASS. Prints finais de todas as telas.
- [ ] **Step 5:** Commit e push. Abrir o PR `etapa-2-visual` → `main` e atualizar o documento do projeto ("Etapa 2 — FEITA").
