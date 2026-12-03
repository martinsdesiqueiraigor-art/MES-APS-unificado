# Como continuar a Etapa 2 sem o Claude (Termux + outra IA)

Estado em 03/12/2026: branch `etapa-2-visual`, tarefas 1 a 7 do plano feitas, 46 testes passando.
Faltam as tarefas 8, 9 e 10 de `docs/superpowers/plans/2026-12-03-visual-casillas-mes.md`.

## Rodar no Termux
```bash
pkg update && pkg install git python clang rust libffi openssl
git clone -b etapa-2-visual https://github.com/martinsdesiqueiraigor-art/MES-APS-unificado
cd MES-APS-unificado
pip install -r requirements.txt -r requirements-dev.txt
MES_DATA_DIR=$HOME/mesdata MES_ADMIN_PASSWORD='Teste@2026' MES_DEMO_DATA=true python mes_aps.py
```
Abra http://127.0.0.1:3000 no navegador do celular. Login: admin / Teste@2026.
Se um pacote falhar ao instalar, mande o erro para a IA. O `bcrypt` pode demorar por precisar compilar.
Testes: `python -m pytest -q` (devem passar todos). Os prints automáticos (`tools/prints.py`) precisam de Playwright e não rodam no Termux: confira no navegador.

## Regras para qualquer IA que continue
1. Só muda o visual. Não alterar rotas, SQL, permissões nem CSRF.
2. Modelo a seguir: `templates/telas/supervisor.html` e `operador.html` (usam `stats`, `card`, `details`, `ic()` de `_macros.html`, botões `btn-*`, `table-wrap`). Classes em `static/css/app.css`.
3. Sem cores fixas em `style=` e sem recurso externo (nada de http/https nos templates).
4. TDD: acrescente a tela à lista `TELAS_MIGRADAS` em `tests/test_telas.py`, veja o teste falhar, refaça a tela, rode `python -m pytest -q`.
5. Mantenha todos os `data-testid` existentes.
6. Um commit por tarefa. Não unir à `main` sem o Igor aprovar.

## Prompt para colar na IA
> Leia `docs/superpowers/specs/2026-12-03-visual-fabrica-pro-design.md`, `docs/superpowers/plans/2026-12-03-visual-casillas-mes.md` e `docs/CONTINUAR.md`. Execute a Tarefa 8 do plano seguindo as regras do CONTINUAR.md, usando `templates/telas/supervisor.html` como modelo. Rode os testes antes e depois e me mostre o resultado.
