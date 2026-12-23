# Reconciliação de governança — runbook (22/12/2026)

Origem: cruzamento inventário do orquestrador × auditoria do clone.
Estes itens são **estado local do Kali** — não se corrigem pelo repositório.
Este runbook é o passo exato para o orquestrador/Vitor executarem lá.
Nada aqui apaga finding nem fecha revisão sem o Vitor.

## R1. Escopo: fonte única de verdade
Problema: `.cyberlab/scope.json` ativo com `allowExternalTargets: true`
(Meta Muse) × `user.md` "scope.json ausente / allowExternal false" ×
`sessao-atual.json` "NAO ATIVO AINDA".

Passo:
1. Vitor decide: escopo Meta Muse **ativo ou desligado**? Registra a decisão.
2. Ajusta `scope.json` para refletir a decisão (é o arquivo que o guard lê).
3. Reescreve `user.md`/`sessao-atual.json` a partir do arquivo — memória é
   derivada, nunca fonte. Apaga afirmação que não der para derivar.
4. Confere com `reconcileScopeState` (`cyberlab/policy/scope-reconcile.ts`):
   zero warnings antes de qualquer frente externa nova.

## R2. Findings unreviewed (3; 2 high)
Inclui o bypass de scope guard que o playbook diz remediado e o banco
mantém aberto — documento e banco precisam concordar.
Passo, um a um: confirmar ou refutar com controle negativo; se confirmado
e corrigido, fechar com referência ao commit da correção; se aberto, virar
correção nomeada. Alinhar `docs/PLAYBOOK_KALI_NATIVO.md` no mesmo ato.

## R5. `cyberlab exec` fora do ApprovalManager
Decisão registrada: execução no terminal do operador é o humano aprovando
com as próprias mãos (escopo+redação+evidência continuam valendo).
Condição: nenhum agente/script pode invocar esse caminho herdando a isenção
— agente usa `cyberlab_execute`, que pede permissão e passa pelo PolicyEngine.
Se um dia um agente alcançar o CLI, esta decisão cai e ticket passa a ser
exigido também ali.

## Higiene local registrada
- Symlinks quebrados `strace`/`ltrace` → `/tmp/opencode/...`: consertar ou remover.
- Inventário draft de 04/12 substituído pelo catálogo vivo
  (`cyberlab/tools/inventory.ts`); draft antigo sai da vault ou ganha marca
  "histórico, não usar".
- Ponte CDI sem segredo configurado: ou configura e usa, ou registra como
  código dormente com superfície — não deixar ambíguo.
