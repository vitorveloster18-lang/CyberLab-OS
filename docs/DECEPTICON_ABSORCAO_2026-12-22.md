# Absorção do Decepticon — 22/12/2026

Registro do que o CyberLab-OS absorveu do desenho do Decepticon
(Bitter Security, Apache-2.0; análise pública read-only em 22/12/2026,
nada instalado nem executado contra alvo). Ideias reescritas nas nossas
palavras; nenhum código copiado.

## Absorvido

1. **Sessões interativas persistentes (tmux) com detecção de prompt**
   para ferramentas interativas (`msfconsole`, `evil-winrm`, shells),
   sempre sob o scope guard: sessão não amplia escopo, cada comando
   passa pelo guard, troca de alvo exige nova checagem, encerramento
   registrado. Ver `skills/interactive-sessions/SKILL.md`.
2. **Contexto fresco por objetivo + OPPLAN**: orquestrador mantém o
   plano de objetivos; especialista recebe só objetivo + escopo +
   estado mínimo + critério de conclusão + orçamento, e devolve
   retorno começando com `PASSED` / `BLOCKED` (pré-requisito nomeado)
   / refutado. Replanejar é do orquestrador.
3. **Envelope anti-injeção no output do alvo**: conteúdo do alvo entra
   como dado não confiável delimitado (origem, data/hora, natureza);
   resumo de fatos em vez de texto instrucional; comando sugerido
   pelo alvo nunca é executado por sugestão — só vira ação como
   hipótese própria, dentro de escopo e aprovação normais. Reforça
   `docs/PROMPT_INJECTION_DEFENSE.md`, sem prometer imunidade.
4. **Verificador com controle negativo como portão**: antes de
   classificar achado como confirmado, verificação separada registrada
   (reproduzir 2× + controle negativo equivalente). Sem controle
   negativo, teto de classificação é "potencial".
5. **Anti-travamento e orçamento como trava**: timeout por passo,
   detecção de loop (2 repetições equivalentes sem informação nova =
   para e replana), orçamento por objetivo (tempo/requisições/tokens)
   checado durante a execução.
6. **Estado em grafo pragmático**: nós/relações explícitas no arquivo
   de estado existente (host, serviço, rota, identidade de teste,
   credencial só como referência mascarada, hipótese, achado,
   evidência; relações `expõe`, `autentica_como`, `acessa`,
   `depende_de`, `sustenta/refuta`, `deriva_de`), com fonte/data e
   marca de inferido vs. observado. Neo4j não é requisito.

## Recusado, de propósito

- **Aprovação humana opt-in/desligada por padrão** — no CyberLab a
  aprovação nasce ligada; autonomia pós-acesso sem portão é
  incompatível com prova mínima e com auditoria vendável.
- **Fail-open de escopo** em qualquer caminho — o Decepticon teve bug
  (corrigido em 16/12/2026) em que ferramentas ignoravam escopo se o
  arquivo de regras faltasse. Aqui, escopo ausente/ilegível para tudo.
- **Benchmark/score como prova** de capacidade ou argumento comercial.
- **Custo de token sem teto** e dependência de tier caro.
- **Stack pesada com socket Docker** na máquina de trabalho como
  requisito.
- **Kill chain longa/ruidosa como padrão** — padrão continua prova
  mínima e para.

## Guardas a provar (checklist)

- [ ] Sem `scope.json` válido (ausente, vazio, corrompido), nenhum
      caminho de execução faz tráfego — incluindo research, sessão
      interativa e importação. Registrar resultado como evidência.
- [ ] Nenhum perfil/modo/configuração de fábrica nasce com aprovação
      humana desligada ou contornável.
- [ ] Sessão tmux encerrada e registrada ao fim de cada frente;
      nenhuma sessão esquecida contra alvo.

## Pendente do inventário do orquestrador

O estado local no Kali está à frente do Git e o orquestrador tem
inventário próprio de ferramentas/skills conectadas. Antes de
implementar camada de sessão ou catálogo de arsenal, cruzar com esse
inventário para não duplicar o que já existe localmente.
