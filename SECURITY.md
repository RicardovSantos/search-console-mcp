# Segurança

## Modelo de ameaça (resumo)

O servidor age no Google **com a conta que o autorizou**: lê Search Console e GA4 e **escreve** (verificar domínio, criar propriedade, adicionar dono, enviar sitemap, e, com confirmação, remover).

| Risco | Defesa |
|---|---|
| Acesso sem credencial | `MCP_SECRET` com no mínimo 24 caracteres (só `A-Za-z0-9_-`); sem ele o servidor **recusa subir**. O MCP só existe em `/<MCP_SECRET>/mcp` |
| Autorização OAuth sequestrada | A rota de início também fica sob o segredo; o retorno do Google só vale com um `state` criado pelo servidor, que expira em 10 minutos |
| Remoção de acesso por engano ou por texto injetado | `remover_propriedade`, `remover_dono` e `desfazer_verificacao` exigem repetir o domínio em `confirmo_dominio`; o dono padrão nunca é removido |
| Segredos no repositório | Credenciais só em variáveis de ambiente; o token do Google fica no volume `/data`, fora do código e fora da imagem |
| Texto de terceiros virar instrução | Buscas, títulos e URLs vindos do Google são tratados como dados |
| Container com privilégio demais | A imagem roda como usuário sem privilégios (uid 10001) |
| Rastro das escritas | `acoes_recentes` e `/data/acoes.jsonl` registram método, endereço e resposta do Google |

## O que **não** está coberto

- O segredo vai **na URL**; não há cabeçalho `Authorization`. Logs de proxy reverso podem registrá-la: trate-a como senha e não a cole em ferramentas externas. A comparação do segredo é feita pelo roteador, não em tempo constante.
- `/health` é público e informa apenas se o Google e o OAuth estão configurados.
- Não há TLS embutido nem limite de requisições: use proxy reverso.
- O refresh token em `/data/google-token.json` dá acesso à conta autorizada: proteja o volume e use uma conta dedicada, com o mínimo de propriedades.
- Os escopos OAuth incluem escrita no Search Console e na verificação de sites (o GA4 é só leitura). Prefira uma conta que só administre os sites que você quer expor ao Claude.
- Um agente pode ser induzido por texto malicioso a pedir ações; a confirmação por domínio limita o estrago, mas não elimina o risco.

## Reportar uma vulnerabilidade

Abra uma *security advisory* privada em **Security → Report a vulnerability** neste repositório. Não abra issue pública com detalhes de exploração.
