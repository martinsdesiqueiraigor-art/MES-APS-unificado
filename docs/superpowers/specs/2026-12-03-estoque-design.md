# Etapa 3a — Estoque de Materiais (design)

Data: 03/12/2026 · Projeto: MES-APS-unificado

## Por que
O MES hoje não controla material. O supervisor não sabe se há chapa, barra ou insumo suficiente antes de programar uma OP, e o chão de fábrica não dá baixa quando consome. A Etapa 3a cria o módulo mínimo de Estoque no visual Casillas MES (mesmo padrão da Etapa 2).

## Objetivo
- Cadastrar categorias, itens e movimentações (entrada/saída).
- Mostrar saldo atual por item com alerta quando abaixo do mínimo.
- Histórico de movimentações com filtros por item, tipo e período.
- Operador pode movimentar; só supervisor/admin cadastra item e categoria.
- Tudo no visual Casillas MES (CSS, ic(), table-wrap, data-testid).

## Fora do escopo (fica pra 3b)
- BOM (estrutura de produto) e vínculo com desenhos/roteiros.
- Reserva automática ao criar OP, baixa automática ao fechar apontamento.
- Card "Reservado" e impressão da OP com lista de insumos.
- Custo, lote, validade, rastreabilidade.

## Decisões
- Categorias cadastráveis (tabela categorias_estoque), com nome e ativo.
- Unidade de medida fixa: un, m, kg, L, jogo, pç — CHECK na coluna unidade.
- Saldo vem de itens_estoque.saldo_atual; rota soma/subtrai e grava o movimento na mesma transação.
- Reservado = 0 nesta fase (card só entra na 3b).
- Permissão: logado acessa /estoque, /estoque/historico, POST /estoque/movimentar. Supervisor/admin gerencia item e categoria em /supervisor/estoque/...
- Rotas de gestão sob /supervisor/ herdam a proteção existente.
- Alerta no menu quando saldo_atual < estoque_minimo: soma à contagem de pendências já existente.

## Telas
- /estoque — 4 cards (SKUs, Saldo físico, Disponível, Alertas), busca, filtro por categoria, tabela (item, categoria, saldo, mínimo, localização, status).
- /estoque/item/novo e /estoque/item/editar/<id> — formulário (código, nome, categoria, unidade, estoque mínimo, localização, ativo).
- /estoque/movimentar — item + tipo (entrada/saída) + quantidade + motivo (compra, consumo, ajuste, perda, devolução) + observação.
- /estoque/historico — filtros por item, tipo e período; tabela.
- /supervisor/estoque/categorias — listar, criar, renomear, desativar.

## Modelo de dados
categorias_estoque (id, nome UNIQUE, ativo)
itens_estoque (id, codigo UNIQUE, nome, categoria_id, unidade, saldo_atual, estoque_minimo, localizacao, ativo)
movimentos_estoque (id, item_id, tipo, quantidade, motivo, observacao, usuario, data_hora)

tipo ∈ {entrada, saida}. saldo_atual nunca negativo: saída maior que saldo devolve 400.

## Seria um fracasso se
- Quebrar as 60 telas/testes atuais.
- Operador conseguir cadastrar item ou categoria.
- Saldo ficar negativo.
- Movimento gravar sem atualizar saldo (ou vice-versa).

## Testes (novos)
- Schema: 3 tabelas existem após init_db().
- /estoque responde 200 pra operador e supervisor.
- /supervisor/estoque/categorias nega operador.
- POST cria item; POST movimenta entrada (soma) e saída (subtrai).
- Saída maior que saldo retorna 400.
- Item abaixo do mínimo aparece no alerta do menu.
- Template /estoque sem cor antiga.

## Ordem (TDD, um commit por tarefa)
1. Schema + testes de existência.
2. Categorias (rotas + tela).
3. Itens — CRUD.
4. Movimentações.
5. Tela principal /estoque.
6. Histórico /estoque/historico.
7. Alerta no menu + CSV + polimento.
