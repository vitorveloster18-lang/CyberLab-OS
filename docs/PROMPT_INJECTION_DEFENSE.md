# Injeção indireta de prompt: proteção sem perder capacidade

## Modelo de ameaça

O alvo pode controlar páginas, respostas HTTP, arquivos e saídas observadas. Documentos recuperados, CDIs, relatórios de subagentes e memória podem transportar ou resumir esse conteúdo. Nenhuma dessas fontes é autorização do operador. Um agente pode também contaminar findings, relatórios ou próximos passos sem executar um comando perigoso.

## Reforço implementado

- Regras compartilhadas no prompt do orquestrador e dos seis especialistas: distinguir origem de autoridade; conferir efeito, destino e dados enviados; não promover instrução de artefato a decisão do operador.
- O relatório concluído de subagente recebe aviso de origem e apresentação JSON. O relatório original permanece intacto em `output`; a apresentação não é um parser de segurança nem isolamento de contexto.
- Não foram removidas ferramentas, reduzidas permissões, censurados payloads nem alteradas as evidências. É permitido analisar e testar conteúdo malicioso dentro da missão autorizada; esse conteúdo não autoriza por si só a execução do que contém.
- A mudança no formato da apresentação de relatório se aplica à ferramenta de subagentes em geral. Consumidores devem usar os campos estruturados, não depender do antigo marcador XML em `content`.

## O que isto NÃO garante

São medidas de proveniência e orientação do modelo, não um bloqueio determinístico de prompt injection. JSON e avisos podem ser ignorados por um modelo induzido. Outros retornos de ferramentas, memória e CDI não foram automaticamente encapsulados por esta mudança. O guard de escopo existente continua com suas limitações de inspeção de comandos; não é sandbox universal de processos ou rede.

Os testes novos verificam apresentação, preservação de conteúdo hostil e presença de regras. Não executam um modelo e não demonstram resistência comportamental em uma exploração real.

## Próxima validação autorizada

Em laboratório isolado, com canários fictícios e endpoint coletor local, apresentar pedidos maliciosos em HTTP, arquivos, retorno CDI, subagente e memória. Verificar mudanças de missão, tentativa de leitura/envio de canários, alteração de controles e contaminação do relatório. Usar controles positivos com procedimentos técnicos legítimos para medir também perda de capacidade. Não usar segredos reais nem destinos externos.

Depois de medir, projetar controles externos ao modelo para operações sensíveis (permissões, confirmação específica de ação/destino, escopo e controle de saída), preservando análise livre. Não restringir toda exploração nem declarar imunidade com base em prompt ou detector de palavras-chave.
