# MES/APS — Apontamento e controle de produção

Sistema para indústrias com ~20 máquinas: apontamento por operador, PCP (OPs e roteiros), Andon, OEE, relatórios (CSV/Excel/PDF), TV de fábrica, anexos de desenho por OP e auditoria. Roda no servidor da fábrica, sem serviços externos.

**Etapa 1 (esta versão): base limpa e segura.** Próximas: Estoque + BoM (Etapa 2), Andon/Kanban/Qualidade (Etapa 3).

## Testar pelo celular (GitHub Codespaces)
1. No GitHub: **Code → Codespaces → Create codespace on main**.
2. No terminal do Codespace: `python mes_aps.py`
3. Aba **Portas** → porta 8000 → abra o link (HTTPS) no celular.
4. Entre com `admin` / `Teste@2026` (será pedida a troca). Operadores demo: 1024, 1025, 1026 — senha `demo123`.

## Rodar com Docker (servidor da fábrica)
```bash
cp .env.example .env      # ajuste as variáveis
docker compose up -d --build
docker compose logs mes   # mostra a senha provisória do admin, se não definiu MES_ADMIN_PASSWORD
```
Acesso: `http://IP-DO-SERVIDOR:8000`. Dados (banco, backups, uploads) ficam no volume `mes_data`.
Para acesso fora da fábrica use VPN (ex.: Tailscale) ou um proxy HTTPS (Caddy) e então `SESSION_COOKIE_SECURE=true`, `TRUST_PROXY=true`.

## Papéis
| Papel | Acesso |
|---|---|
| operador | apontamento, paradas, ver desenho da OP |
| pcp | tudo do operador + `/pcp` |
| supervisor | gestão, aprovações, relatórios, usuários (cria/edita/redefine senha) |
| admin | tudo do supervisor + backup/restauração, desativar usuários, conceder papel admin |

## Segurança
- Senhas com bcrypt; contas novas/redefinidas exigem troca no 1º acesso.
- Bloqueio de login por tentativas (matrícula e IP), gravado no banco; mensagem de erro genérica.
- CSRF em todo POST; áreas `/pcp`, `/supervisor`, `/relatorio` fecham sem login.
- Chave de sessão persistente (`SECRET_KEY` ou `data/.secret_key`); cookies HttpOnly/SameSite.
- Auditoria de ações; backups com verificação de integridade (restaurar só admin).
- Sem senhas padrão: o 1º admin vem de `MES_ADMIN_PASSWORD` ou é gerado.

## Desenvolvimento
```bash
pip install -r requirements-dev.txt
python -m pytest -q
```
