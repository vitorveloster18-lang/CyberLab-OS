# Versionamento das skills locais (84) — mecanismo

As 84 skills vivem só no Kali (`.opencode/skills/`), sem teste nem uso
registrado. Os arquivos não estão no repositório; este documento + o
validador (`cyberlab/registry/skill-manifest.ts`) são o mecanismo para o
orquestrador versionar em lote sem dar autoridade a skill não testada.

## Passo para o orquestrador (no Kali)
1. Gerar `skills-manifest.json` na raiz do repo com uma entrada por skill:
   `id`, `path`, `state: "rascunho"`, `batch` temático
   (hunt-web, hunt-auth, cloud, ad-identidade, metodologia-report),
   `grantsExecutionPrivileges: false`.
2. Validar com `validateSkillManifest` — manifesto inválido não commita.
3. Commitar em lotes por tema, mensagem `docs(skills): lote <tema> (rascunho)`.
   Rascunho versionado não se perde se a máquina cair — e não vira verdade.
4. Promoção de estado só com prova: `revisada` após leitura crítica
   registrada; `validada` só com `exercisedIn` apontando tarefa/lab onde a
   skill foi exercitada. Só `validada` pode ser citada como capacidade
   (`citableAsCapability`).
5. Nunca versionar segredo/estado junto: scope, evidência e vault de
   investigação continuam locais e ignorados.
