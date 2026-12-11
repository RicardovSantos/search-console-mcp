<p align="center"><img src="docs/images/banner.svg" alt="search-console-mcp" width="100%"></p>

<p align="center">
  <a href="https://github.com/RicardovSantos/search-console-mcp/actions/workflows/ci.yml"><img src="https://github.com/RicardovSantos/search-console-mcp/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.12-3776ab" alt="Python 3.12">
  <img src="https://img.shields.io/badge/licen%C3%A7a-MIT-green" alt="MIT">
</p>

Servidor [MCP](https://modelcontextprotocol.io) que dá ao Claude (ou a qualquer cliente MCP) acesso ao **Google Search Console**, ao **Google Analytics 4** e à **Site Verification API**. Python, FastMCP, streamable-http, Docker.

<p align="center"><img src="docs/images/fluxo-google.svg" alt="Do pedido aos dados do Google" width="90%"></p>

## Por que eu fiz este MCP

| Problema | Solução |
|---|---|
| Cadastrar cada site novo era um ritual manual: verificar o domínio, criar a propriedade, enviar o sitemap e ainda olhar o GA4 em outro lugar. | OAuth com a conta da empresa: um comando verifica o domínio, cria a propriedade e envia o sitemap, e os relatórios do Search Console e do GA4 vêm juntos. |

## O que faz

- **Lê** cliques, impressões, CTR, posição, buscas e páginas (Search Console); visitas, usuários, origem do tráfego, páginas, eventos e tempo real (GA4); status de indexação por URL.
- **Escreve**: verifica a posse do domínio, cria a propriedade `sc-domain:`, adiciona o dono padrão como proprietário, envia e remove sitemaps.
- **`configurar_site`** faz o cadastro completo de um site novo, em ordem (veja "Site novo").

## O que não faz (limite do Google)

- **"Solicitar indexação"** não tem API pública. O MCP envia o sitemap e confere o status; o botão continua manual no Search Console.
- **Pesquisa de palavra-chave nova e volume de busca** não existem no Search Console, que só mostra as buscas que já trazem o site.

## Ferramentas

| Área | Ferramentas |
|---|---|
| Sistema | `status_do_servico`, `acoes_recentes` |
| Search Console: leitura | `listar_propriedades`, `desempenho`, `comparar_periodos`, `principais_buscas`, `principais_paginas`, `oportunidades`, `desempenho_por_dia`, `desempenho_por_dispositivo_e_pais`, `panorama_sites` |
| Indexação | `inspecionar_url`, `inspecionar_varias`, `listar_sitemaps`, `enviar_sitemap`, `remover_sitemap` |
| Propriedades | `adicionar_propriedade`, `remover_propriedade`* |
| Verificação | `obter_codigo_verificacao`, `verificar_dominio`, `listar_verificados`, `adicionar_dono`, `remover_dono`*, `desfazer_verificacao`* |
| Fluxo completo | `configurar_site` |
| GA4 | `ga4_listar_propriedades`, `ga4_visitas`, `ga4_visitas_por_dia`, `ga4_origem_trafego`, `ga4_paginas`, `ga4_tempo_real`, `ga4_eventos`, `ga4_relatorio`, `ga4_campos` |
| Combinado | `resumo_site` |

\* tiram acesso, por isso exigem repetir o domínio em `confirmo_dominio`. `remover_dono` nunca remove o dono padrão.

O site pode ser indicado só pelo domínio (`exemplo.com.br`): o MCP acha a propriedade certa (`sc-domain:`, `https://`, `www`) e, no GA4, a propriedade pelo fluxo web ou pelo ID `G-...`.

## Site novo: fluxo

1. `configurar_site("cliente.com.br")` devolve o **TXT** a publicar se o domínio não estiver verificado.
2. Publique o TXT no DNS do domínio.
3. `configurar_site` de novo: verifica, põe o dono padrão como proprietário, cria `sc-domain:`, envia `https://dominio/sitemap.xml` e inspeciona a home.
4. Entre no Search Console com a conta do dono padrão e clique em **Solicitar indexação** nas páginas principais.

## Por que OAuth e não conta de serviço

Algumas organizações do Google Cloud bloqueiam a criação de chaves de conta de serviço (`iam.disableServiceAccountKeyCreation`). Por isso o MCP entra no Google **como a conta que autorizou**, por OAuth, sem baixar chave. Tudo que ele cria (propriedades, verificações) já nasce nessa conta. O código ainda aceita conta de serviço (`GOOGLE_SA_FILE` ou `GOOGLE_SA_JSON`) se a sua política permitir.

## Configuração no Google (uma vez)

1. No [Google Cloud Console](https://console.cloud.google.com), crie ou escolha um projeto.
2. Ative: Google Search Console API, Google Analytics Data API, Google Analytics Admin API e Site Verification API.
3. Tela de permissão OAuth (Google Auth Platform): público **Externo**. Em *Público-alvo*, **publique o app**; sem isso a autorização vence em 7 dias.
4. *Clientes → Criar cliente → Aplicativo da Web*, com o URI de redirecionamento `<PUBLIC_URL>/oauth/callback`. Guarde o ID e a chave secreta do cliente.
5. Se o GA4 do site estiver em outra conta Google, adicione a conta autorizada como **Leitor** nele.

## Rodando

```bash
git clone https://github.com/RicardovSantos/search-console-mcp
cd search-console-mcp
cp .env.example .env        # preencha (tabela abaixo)
docker compose up --build   # ou: pip install -r requirements.txt && uvicorn server:app
```

1. **Autorizar (uma vez):** abra `<PUBLIC_URL>/<MCP_SECRET>/oauth/start` no navegador, entre com a conta dona e aceite. Se aparecer "app não verificado", toque em *Avançado → Acessar*. A página responde "Conectado".
2. **Conectar no Claude:** *Configurações → Conectores → Adicionar conector personalizado* com `<PUBLIC_URL>/<MCP_SECRET>/mcp`. **A URL é a senha.**
3. **Testar:** `status_do_servico` mostra a conta e as propriedades.

Em produção, coloque um proxy reverso com HTTPS na frente: o Google exige HTTPS no redirecionamento (exceto `localhost`).

### Variáveis de ambiente

| Variável | Obrigatória | Onde obter / para quê |
|---|---|---|
| `MCP_SECRET` | **sim** | Segredo da URL, mínimo 24 caracteres (`A-Za-z0-9_-`). Gere com `openssl rand -hex 24`. Sem ele o servidor não sobe |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | **sim** | Cliente OAuth do passo 4 acima. Guarde no painel de segredos, **nunca** no repositório |
| `PUBLIC_URL` | **sim** | Endereço público do serviço; precisa bater com o redirecionamento OAuth |
| `DONO_PADRAO` | recomendada | E-mail da conta que autoriza e vira dono padrão dos sites verificados. Sem ela, nenhum dono é adicionado automaticamente |
| `GOOGLE_TOKEN_FILE` | não | Padrão `/data/google-token.json` (monte `/data` como volume) |
| `ACOES_LOG` | não | Padrão `/data/acoes.jsonl` |
| `GOOGLE_SA_FILE` / `GOOGLE_SA_JSON` | não | Alternativa com conta de serviço |
| `PORT` | não | Padrão `8000` |

## Desligar em emergência

Pare o serviço ou revogue o acesso em [myaccount.google.com/permissions](https://myaccount.google.com/permissions). Para trocar de conta, apague `/data/google-token.json` e autorize de novo.

## Testes

```bash
pip install -r requirements.txt
python -m unittest discover -s tests
```

Os testes usam respostas simuladas do Google: não precisam de rede nem de credencial. O CI roda testes e varredura de segredos (gitleaks) a cada push.

## Segurança e limitações

Veja [SECURITY.md](SECURITY.md).

## Licença

[MIT](LICENSE) · Ricardo Santos
