# Etapa 2 — Visual no estilo do Fábrica PRO (design)

Data: 03/12/2026 · Projeto: MES-APS-unificado

## Por que
O Igor não gostou do visual atual: tema azul-escuro, cabeçalho que ocupa meia tela no celular, barra com 10 abas que não cabe, um número por caixa e emojis no lugar de ícones. Para vender o sistema, ele precisa ter cara de produto. A referência é o protótipo Fábrica PRO (React), que ele mesmo desenhou. O visual passa a ser a nova Etapa 2, antes de estoque, para que as telas novas já nasçam no estilo certo.

## Objetivo
- Todas as telas do MES com a aparência do Fábrica PRO: barra superior escura, menu lateral ☰ agrupado por área, fundo claro, cartões brancos arredondados, números lado a lado e ícones de verdade.
- Funcionar bem no celular, que é como o supervisor e o Igor usam o sistema.

## Fora do escopo
- Nenhuma função nova (estoque, Kanban e qualidade ficam para as próximas etapas).
- Não trocar o Flask por React.
- Não copiar números de exemplo do protótipo (ex.: OEE 93%). Só aparece o que o sistema calcula de verdade.

## Seria um fracasso se
- Alguma função atual parar de funcionar (login, apontamento, PCP, backup etc.).
- Depender de internet para carregar fontes, ícones ou CSS, porque o servidor fica na rede da fábrica.
- Ficar bonito no PC mas ruim no celular.

## Caminhos considerados
1. **Visual do Fábrica PRO no Flask atual** — ESCOLHIDO pelo Igor. Só as telas mudam e a lógica, já testada, fica igual.
2. React como tela e Flask como servidor: idêntico ao protótipo, mas a instalação fica mais pesada e o trabalho é muito maior.
3. Manter o tema escuro e só organizar: rápido, mas não resolve a reclamação.

## Marca
- O MES faz parte da plataforma Casillas (decisão do Igor).
- Nome no topo: **Casillas MES**, seguindo o padrão do "Casillas Code" (proposta do Claude, aguardando confirmação).
- Logo: C laranja com losango azul, a logo oficial do Casillas. O arquivo da logo será usado se o Igor enviar; até lá, entra uma versão simples em SVG.
- Cores: laranja Casillas como destaque, combinando com o laranja do protótipo, e o azul do losango nos detalhes. Barra superior escura.
- Conta única e licença da plataforma: ficam para a Etapa 6 e não entram aqui.

## Como fica (decisões)
Todas as decisões abaixo são propostas técnicas do Claude.
- **Arquivos menores:** os templates saem de dentro do `mes_aps.py` e vão para `templates/*.html` (Jinja, com `base.html` e herança). O CSS e o JS vão para `static/`. Isso adianta parte do que estava previsto para a etapa de visual.
- **CSS próprio, sem etapa de build:** um `static/app.css` escrito à mão que imita as cores e espaçamentos do Tailwind usados no Fábrica PRO (slate, laranja como destaque, verde para ações de produção). Não usa o Tailwind via CDN.
- **Ícones:** os SVG do Lucide (o mesmo conjunto do protótipo) ficam guardados localmente em `static/icons.svg`.
- **Estrutura de toda tela:**
  - barra superior escura com ☰, logo e nome "Casillas MES", sino de pendências (contador da fila e paradas) e avatar com nome, papel e botão Sair;
  - menu lateral com os grupos do protótipo (Chão de fábrica, PCP, Engenharia, Qualidade/Estoque, Sistema), mostrando só o que o papel do usuário pode acessar;
  - no celular o menu abre por cima; no PC fica fixo à esquerda.
- **Tema:** claro por padrão, com botão 🌙 para escuro, guardado no navegador. A TV/Andon continua escura, porque é vista de longe no chão de fábrica.
- **Cartões de números:** dois por linha no celular e quatro no PC, com rótulo, número grande e uma linha de detalhe.
- **Operador:** botões grandes, fáceis de tocar com luva, e a ação principal (Iniciar/Fechar) sempre visível.
- **Impressão da OP:** continua em preto e branco, como hoje.
- **Testes:** os `data-testid` atuais e os testes de `tests/` continuam passando. Será acrescentado um teste que abre cada tela logada e confere que ela carrega sem erro.

## Ordem de entrega
1. Base (barra superior, menu, tema, CSS e ícones) + Login + Operador + Supervisor. **Parada para o Igor ver os prints no celular e aprovar.**
2. As demais telas: PCP, Consulta, Fila, Saúde, Relatórios, Gerenciar, Histórico, Roteiros, Backup, Acompanhar, Manual, Trocar senha.
3. TV/Andon (escura) e ajuste da impressão.

## Deixado para quem for construir
- Os tons exatos, desde que fiquem próximos do protótipo.
- Como dividir o JS entre os arquivos.
