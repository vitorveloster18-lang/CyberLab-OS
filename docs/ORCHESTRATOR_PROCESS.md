# Processo investigativo — Fase 1

Implementação original de conceitos de planejamento e memória; sem incorporar código do ARTEX.

- Plano: restrições separadas de entregáveis verificáveis em `decisions` e `nextSteps`.
- Cobertura: `coverage` na memória MCP, com superfície, classe de risco e resultado. `no_issue_found` não é declaração de segurança. O MCP exige evidência para `reported`/`no_issue_found` e motivo para `ruled_out`/`not_applicable`; não verifica automaticamente a existência ou suficiência da evidência referenciada.
- Hipóteses: campos opcionais `closeReason`, `newEvidence`, `reopenReason`. Disciplina orientada pelo prompt, sem bloqueio automático de transições, para preservar compatibilidade com investigações anteriores.
- Deduplicação: chave semântica em `decisions` (ativo, operação, rota, parâmetro e causa). Não há hash automático nem alteração do armazenamento de findings.
- Baixo ruído: priorizar informação nova, baseline e teste mínimo autorizado; interromper repetição, documentar bloqueios e pedir autorização antes de ampliar atividade. Não é stealth/evasão.

A memória persiste coverage no JSON e no espelho Markdown da investigação. Memórias antigas sem coverage são lidas com lista vazia. Arrays enviados ao update **substituem** os atuais: leia antes e preserve o histórico necessário.

Essas orientações não são novos controles de autorização. O guard de escopo e o pipeline de evidências continuam responsáveis pelos controles existentes. A eficácia comportamental do prompt precisa ser avaliada em laboratório: requisições por hipótese, testes repetidos, falsos positivos, evidências suficientes e cobertura não avaliada explicitada. Testes de persistência não demonstram qualidade de pentest autônomo.
