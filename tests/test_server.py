import asyncio
import json
import os
import sys
import tempfile
import unittest
from datetime import date
from urllib.parse import parse_qs, urlparse

os.environ.update(
    MCP_SECRET="a" * 32,
    GOOGLE_SA_FILE="/nao/existe.json",
    DONO_PADRAO="dono@exemplo.com",
    ACOES_LOG="/tmp/acoes-teste-gsc.jsonl",
    GOOGLE_TOKEN_FILE="/tmp/nao-existe-token-gsc.json",
    PUBLIC_URL="https://mcp.teste",
)
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import server  # noqa: E402


def rodar(coro):
    return asyncio.run(coro)


class FalsoGoogle:
    """Substitui server._google; respostas por (metodo, trecho da url)."""

    def __init__(self, respostas):
        self.respostas = respostas
        self.chamadas = []

    async def __call__(self, metodo, url, corpo=None, params=None):
        self.chamadas.append((metodo, url, corpo, params))
        for (m, trecho), r in self.respostas.items():
            if m == metodo and trecho in url:
                if isinstance(r, Exception):
                    raise r
                return r(corpo) if callable(r) else r
        return {}


class Base(unittest.TestCase):
    def setUp(self):
        self.original = server._google
        self.email_original = server.email_robo
        server.email_robo = lambda: "robo@proj.iam.gserviceaccount.com"
        server._cache_ga4.update(quando=0.0, mapa={})

    def tearDown(self):
        server._google = self.original
        server.email_robo = self.email_original

    def usar(self, respostas):
        g = FalsoGoogle(respostas)
        server._google = g
        return g


class TestUtilitarios(Base):
    def test_dominio_limpo(self):
        self.assertEqual(server._dominio_limpo("https://www.Exemplo.com.br/x?y"), "exemplo.com.br")
        self.assertEqual(server._dominio_limpo("sc-domain:exemplo.com.br"), "exemplo.com.br")
        with self.assertRaises(server.ErroGoogle):
            server._dominio_limpo("semponto")

    def test_intervalo_e_anterior(self):
        ini, fim = server._intervalo("7d", None, None, atraso_dias=3)
        self.assertEqual((date.fromisoformat(fim) - date.fromisoformat(ini)).days, 6)
        self.assertEqual(server._periodo_anterior("2026-09-08", "2026-09-14"), ("2026-09-01", "2026-09-07"))
        with self.assertRaises(server.ErroGoogle):
            server._intervalo("semana", None, None, 3)
        with self.assertRaises(server.ErroGoogle):
            server._intervalo(None, "2026-09-10", None, 3)

    def test_variacao(self):
        self.assertEqual(server._variacao(150, 100), "+50%")
        self.assertEqual(server._variacao(5, 0), "novo")

    def test_filtros(self):
        f = server._montar_filtros(contem_busca="site", dispositivo="mobile",
                                   filtros_extra=[{"dimensao": "page", "operador": "nao_contem", "valor": "/blog"}])
        self.assertEqual(f[1], {"dimension": "device", "operator": "equals", "expression": "MOBILE"})
        self.assertEqual(f[2]["operator"], "notContains")
        with self.assertRaises(server.ErroGoogle):
            server._montar_filtros(filtros_extra=[{"dimensao": "xx", "valor": "a"}])


class TestSearchConsole(Base):
    SITES = {"siteEntry": [
        {"siteUrl": "sc-domain:exemplo.com.br", "permissionLevel": "siteOwner"},
        {"siteUrl": "https://cliente.com.br/", "permissionLevel": "siteFullUser"},
    ]}

    def test_resolver_site_prefere_dominio(self):
        self.usar({("GET", "/sites"): self.SITES})
        self.assertEqual(rodar(server._resolver_site("exemplo.com.br")), "sc-domain:exemplo.com.br")
        self.assertEqual(rodar(server._resolver_site("www.cliente.com.br")), "https://cliente.com.br/")
        with self.assertRaises(server.ErroGoogle):
            rodar(server._resolver_site("outro.com.br"))

    def test_principais_buscas_formata(self):
        g = self.usar({
            ("GET", "/sites"): self.SITES,
            ("POST", "searchAnalytics"): {"rows": [
                {"keys": ["criar site"], "clicks": 12, "impressions": 300, "ctr": 0.04, "position": 7.26}
            ]},
        })
        out = json.loads(rodar(server.principais_buscas("exemplo.com.br", periodo="7d")))
        self.assertEqual(out["buscas"][0], {"query": "criar site", "cliques": 12, "impressoes": 300,
                                            "ctr": "4.0%", "posicao": 7.3})
        url = [c for c in g.chamadas if c[0] == "POST"][0][1]
        self.assertIn("sc-domain%3Aexemplo.com.br", url)

    def test_comparar_periodos(self):
        respostas = iter([
            {"rows": [{"clicks": 20, "impressions": 1000, "ctr": 0.02, "position": 8.0}]},
            {"rows": [{"clicks": 10, "impressions": 800, "ctr": 0.0125, "position": 10.0}]},
        ])
        self.usar({("GET", "/sites"): self.SITES, ("POST", "searchAnalytics"): lambda c: next(respostas)})
        out = json.loads(rodar(server.comparar_periodos("exemplo.com.br")))
        self.assertEqual(out["variacao"]["cliques"], "+100%")
        self.assertTrue(out["variacao"]["posicao"].startswith("+2.0"))

    def test_enviar_sitemap_padrao(self):
        g = self.usar({("GET", "/sites"): self.SITES})
        out = rodar(server.enviar_sitemap("exemplo.com.br"))
        self.assertIn("https://exemplo.com.br/sitemap.xml", out)
        put = [c for c in g.chamadas if c[0] == "PUT"][0][1]
        self.assertTrue(put.endswith("/sitemaps/https%3A%2F%2Fexemplo.com.br%2Fsitemap.xml"))

    def test_remover_propriedade_exige_confirmacao(self):
        g = self.usar({("GET", "/sites"): self.SITES})
        out = rodar(server.remover_propriedade("exemplo.com.br", confirmo_dominio="outro.com.br"))
        self.assertIn("Não removi", out)
        self.assertFalse([c for c in g.chamadas if c[0] == "DELETE"])

    def test_inspecionar_url(self):
        self.usar({
            ("GET", "/sites"): self.SITES,
            ("POST", "urlInspection"): {"inspectionResult": {"indexStatusResult": {
                "verdict": "PASS", "coverageState": "Enviada e indexada"}}},
        })
        out = json.loads(rodar(server.inspecionar_url("https://exemplo.com.br/sobre")))
        self.assertEqual(out["veredito"], "PASS")


class TestVerificacao(Base):
    def test_configurar_site_pede_txt(self):
        self.usar({
            ("GET", "webResource/"): server.ErroGoogle("Google respondeu 404: not found"),
            ("POST", "/webResource"): server.ErroGoogle("Google respondeu 400: verification failed"),
            ("POST", "/token"): {"method": "DNS_TXT", "token": "google-site-verification=abc"},
        })
        out = json.loads(rodar(server.configurar_site("novocliente.com.br")))
        self.assertEqual(out["status"], "aguardando_txt")
        self.assertEqual(out["registro_txt"]["conteudo"], "google-site-verification=abc")

    def test_configurar_site_completo_adiciona_dono(self):
        recurso = {"id": "dns://novo.com.br", "site": {"type": "INET_DOMAIN", "identifier": "novo.com.br"},
                   "owners": ["robo@proj.iam.gserviceaccount.com"]}
        g = self.usar({
            ("PUT", "webResource/"): lambda c: c,
            ("GET", "webResource/"): recurso,
            ("GET", "/sitemaps"): {},
            ("GET", "/sites"): {"siteEntry": []},
            ("POST", "urlInspection"): {"inspectionResult": {"indexStatusResult": {"verdict": "NEUTRAL"}}},
        })

        class FalsoCli:
            def __init__(self, *a, **k): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *a): return False
            async def get(self, url, headers=None):
                class R:
                    status_code = 200
                    text = "<urlset></urlset>"
                return R()

        original = server.httpx.AsyncClient
        server.httpx.AsyncClient = FalsoCli
        try:
            out = json.loads(rodar(server.configurar_site("novo.com.br")))
        finally:
            server.httpx.AsyncClient = original
        self.assertEqual(out["status"], "pronto")
        put_dono = [c for c in g.chamadas if c[0] == "PUT" and "webResource" in c[1]][0]
        self.assertIn("dono@exemplo.com", put_dono[2]["owners"])
        self.assertTrue(any(c[0] == "PUT" and c[1].endswith("/sites/sc-domain%3Anovo.com.br") for c in g.chamadas))
        self.assertTrue(any("sitemaps/https%3A%2F%2Fnovo.com.br%2Fsitemap.xml" in c[1] for c in g.chamadas))

    def test_remover_dono_protege_padrao(self):
        g = self.usar({})
        out = rodar(server.remover_dono("exemplo.com.br", "dono@exemplo.com", "exemplo.com.br"))
        self.assertIn("dono padrão", out)
        self.assertFalse(g.chamadas)


class TestGA4(Base):
    def setUp(self):
        super().setUp()
        self.respostas = {
            ("GET", "accountSummaries"): {"accountSummaries": [{"displayName": "Exemplo", "propertySummaries": [
                {"property": "properties/111", "displayName": "Site Exemplo"}]}]},
            ("GET", "dataStreams"): {"dataStreams": [{"webStreamData": {
                "defaultUri": "https://exemplo.com.br", "measurementId": "G-XXXXXXXXXX"}}]},
        }

    def test_resolver_por_dominio_e_id_medicao(self):
        self.usar(self.respostas)
        self.assertEqual(rodar(server._resolver_ga4("www.exemplo.com.br")), "properties/111")
        self.assertEqual(rodar(server._resolver_ga4("G-XXXXXXXXXX")), "properties/111")
        self.assertEqual(rodar(server._resolver_ga4("222")), "properties/222")

    def test_visitas_organicas(self):
        relatorios = iter([
            {"metricHeaders": [{"name": "activeUsers"}, {"name": "sessions"}],
             "rows": [{"metricValues": [{"value": "40"}, {"value": "55"}]}]},
            {"metricHeaders": [{"name": "activeUsers"}, {"name": "sessions"}],
             "rows": [{"metricValues": [{"value": "20"}, {"value": "30"}]}]},
        ])
        g = self.usar({**self.respostas, ("POST", ":runReport"): lambda c: next(relatorios)})
        out = json.loads(rodar(server.ga4_visitas("exemplo.com.br", so_organico=True)))
        self.assertEqual(out["atual"]["activeUsers"], 40)
        self.assertEqual(out["variacao"]["activeUsers"], "+100%")
        corpo = [c for c in g.chamadas if ":runReport" in c[1]][0][2]
        self.assertEqual(corpo["dimensionFilter"]["filter"]["stringFilter"]["value"], "Organic Search")


class FalsoCliOAuth:
    """Troca de código por token e consulta do e-mail, sem rede."""

    resposta_token = {"refresh_token": "rt-123", "access_token": "at-123", "scope": "x"}

    def __init__(self, *a, **k):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def post(self, url, data=None, **k):
        resposta = self.resposta_token

        class R:
            status_code = 200
            content = b"x"

            def json(self):
                return resposta

        return R()

    async def get(self, url, headers=None):
        class R:
            status_code = 200

            def json(self):
                return {"email": "dono@exemplo.com"}

        return R()


class TestOAuth(unittest.TestCase):
    def setUp(self):
        from starlette.testclient import TestClient

        self.dir = tempfile.mkdtemp()
        self.antes = (server.CLIENT_ID, server.CLIENT_SECRET, server.TOKEN_ARQUIVO)
        server.CLIENT_ID, server.CLIENT_SECRET = "cid.apps.googleusercontent.com", "segredo-cliente"
        server.TOKEN_ARQUIVO = os.path.join(self.dir, "google-token.json")
        server._estados.clear()
        server._credenciais = None
        self.cli = TestClient(server.app)
        self.original_cli = server.httpx.AsyncClient

    def tearDown(self):
        server.CLIENT_ID, server.CLIENT_SECRET, server.TOKEN_ARQUIVO = self.antes
        server._credenciais = None
        server.httpx.AsyncClient = self.original_cli

    def test_inicio_redireciona_para_o_google(self):
        r = self.cli.get(f"/{'a' * 32}/oauth/start", follow_redirects=False)
        self.assertEqual(r.status_code, 307)
        url = urlparse(r.headers["location"])
        q = parse_qs(url.query)
        self.assertEqual(url.netloc, "accounts.google.com")
        self.assertEqual(q["access_type"], ["offline"])
        self.assertEqual(q["prompt"], ["consent"])
        self.assertEqual(q["redirect_uri"], ["https://mcp.teste/oauth/callback"])
        self.assertEqual(q["login_hint"], ["dono@exemplo.com"])
        self.assertIn("https://www.googleapis.com/auth/webmasters", q["scope"][0])
        self.assertIn(q["state"][0], server._estados)

    def test_inicio_exige_o_segredo(self):
        self.assertEqual(self.cli.get(f"/{'b' * 32}/oauth/start", follow_redirects=False).status_code, 404)

    def test_inicio_sem_cliente_configurado(self):
        server.CLIENT_ID = ""
        self.assertEqual(self.cli.get(f"/{'a' * 32}/oauth/start", follow_redirects=False).status_code, 400)

    def test_retorno_recusa_state_desconhecido(self):
        r = self.cli.get("/oauth/callback?state=forjado&code=abc")
        self.assertEqual(r.status_code, 400)
        self.assertFalse(os.path.exists(server.TOKEN_ARQUIVO))

    def test_retorno_guarda_o_token_e_passa_a_usar_oauth(self):
        server._estados["valido"] = server.time.time()
        server.httpx.AsyncClient = FalsoCliOAuth
        r = self.cli.get("/oauth/callback?state=valido&code=abc")
        self.assertEqual(r.status_code, 200)
        self.assertIn("dono@exemplo.com", r.text)
        salvo = json.load(open(server.TOKEN_ARQUIVO))
        self.assertEqual(salvo["refresh_token"], "rt-123")
        self.assertEqual(oct(os.stat(server.TOKEN_ARQUIVO).st_mode & 0o777), "0o600")
        cred = server._credencial()
        self.assertEqual(cred.refresh_token, "rt-123")
        self.assertEqual(server.email_robo(), "dono@exemplo.com")
        self.assertNotIn("valido", server._estados)  # o state só vale uma vez

    def test_retorno_sem_refresh_token(self):
        server._estados["valido"] = server.time.time()
        FalsoCliOAuth.resposta_token = {"access_token": "at"}
        server.httpx.AsyncClient = FalsoCliOAuth
        try:
            r = self.cli.get("/oauth/callback?state=valido&code=abc")
        finally:
            FalsoCliOAuth.resposta_token = {"refresh_token": "rt-123", "access_token": "at-123", "scope": "x"}
        self.assertEqual(r.status_code, 400)
        self.assertFalse(os.path.exists(server.TOKEN_ARQUIVO))

    def test_sem_autorizacao_explica_como_autorizar(self):
        with self.assertRaises(server.ErroGoogle) as ctx:
            server._credencial()
        self.assertIn("/oauth/start", str(ctx.exception))
        self.assertIn("dono@exemplo.com", str(ctx.exception))

    def test_token_sem_cliente_configurado(self):
        server._salvar_token({"refresh_token": "rt", "email": "x@y.com"})
        server.CLIENT_SECRET = ""
        with self.assertRaises(server.ErroGoogle) as ctx:
            server._credencial()
        self.assertIn("GOOGLE_CLIENT_ID", str(ctx.exception))


class TestApp(unittest.TestCase):
    def test_ferramentas_registradas(self):
        nomes = {t.name for t in rodar(server.mcp.list_tools())}
        for n in ("configurar_site", "resumo_site", "ga4_visitas", "inspecionar_url", "enviar_sitemap"):
            self.assertIn(n, nomes)
        self.assertGreaterEqual(len(nomes), 30)


if __name__ == "__main__":
    unittest.main()
