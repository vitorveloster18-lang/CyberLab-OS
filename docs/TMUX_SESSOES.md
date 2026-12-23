# Sessões tmux interativas sob guarda

Módulo: `cyberlab/tools/tmux-session.ts` (`GuardedTmuxSession`), seguindo a
skill `skills/interactive-sessions/` já commitada.

## O que já está garantido no módulo
- Comando só é digitado após `guard(command)` aprovar.
- Sem prompt detectado, nada é digitado (input às cegas proibido).
- Sessão nomeada `cyberlab-*`, fechamento registrado, transcrição devolvida
  para custódia como evidência.

## O que falta ligar (rodada no Kali, com suíte executável)
1. Ligar `guard` ao scope guard real: extrair alvos do comando e chamar
   `ScopeController.verifyTargets` (mesmo caminho de `guard/native-run.ts`).
   Comando sem alvo verificável contra ferramenta de rede = recusado.
2. Expor no CLI/plugin (ex.: `cyberlab session open|send|capture|close` ou
   ferramenta do plugin), com aprovação pela matriz risco×ator×modo para
   ação sensível — a mesma de `cyberlab_execute`.
3. Gravar transcrição + log da sessão no EvidenceStore ao fechar.
4. Teste de integração com tmux real em lab local antes de uso em frente.

Até lá: módulo isolado + testes unitários com runner falso. Não afirmar
sessão interativa como capacidade exercitada.
