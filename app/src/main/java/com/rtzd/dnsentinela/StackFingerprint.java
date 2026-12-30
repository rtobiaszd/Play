package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Fingerprint multi-stack (v0.5.0) — não é só WordPress.
 *
 * Detecta linguagem/framework a partir de sinais PÚBLICOS que qualquer
 * visitante recebe: headers, nomes de cookie (nunca o valor) e marcas
 * típicas no HTML da página inicial. Para cada stack detectada (ou, se
 * nenhuma for detectada, para o conjunto amplo), fornece as rotas
 * típicas que um atacante enumeraria: painéis, debug/health/actuator/
 * swagger expostos e arquivos sensíveis típicos daquela tecnologia.
 *
 * A enumeração é ampla, mas a prova continua mínima e sem dano: só o
 * status HTTP de HEAD/GET sem ler corpo. Sem brute force de senha,
 * sem credential stuffing, sem payload, sem exploração.
 *
 * CVEs correlacionados só quando há versão pública para casar, sempre
 * com confiança declarada (banner pode mentir; pode haver backport).
 */
public class StackFingerprint {

    public static class Hit {
        public final String stack;      // ex.: "Next.js (React)"
        public final String evidence;   // sinal público observado
        public final String version;    // pode ser null
        public final String confidence; // ALTA / MÉDIA
        Hit(String s, String e, String v, String c) {
            stack = s; evidence = e; version = v; confidence = c;
        }
    }

    public enum Kind { SENSITIVE, DEBUG, PANEL, DOCS, HEALTH }

    public static class RouteSpec {
        public final String path; public final String label;
        public final Kind kind; public final String stack;
        RouteSpec(String p, String l, Kind k, String s) {
            path = p; label = l; kind = k; stack = s;
        }
    }

    // ---------------------------------------------------------- detecção
    public static List<Hit> detect(Map<String, String> headers, String body,
                                   List<String> cookieNames) {
        Map<String, Hit> hits = new LinkedHashMap<>();
        String server = lower(headers.get("server"));
        String powered = lower(headers.get("x-powered-by"));
        String html = body == null ? "" : body;
        String low = html.toLowerCase(Locale.ROOT);
        String cookies = cookieNames == null ? "" : String.join(" ", cookieNames).toLowerCase(Locale.ROOT);

        // ---- servidores / runtimes por header
        if (server.contains("nginx")) add(hits, "nginx", "header Server: " + headers.get("server"),
                versionAfter(server, "nginx/"), "ALTA");
        if (server.contains("apache")) add(hits, "Apache httpd", "header Server: " + headers.get("server"),
                versionAfter(server, "apache/"), "ALTA");
        if (server.contains("tomcat") || server.contains("coyote")) add(hits, "Apache Tomcat (Java)",
                "header Server: " + headers.get("server"), versionAfter(server, "tomcat/"), "ALTA");
        if (server.contains("jetty")) add(hits, "Jetty (Java)", "header Server: " + headers.get("server"),
                versionAfter(server, "jetty("), "ALTA");
        if (server.contains("gunicorn")) add(hits, "Gunicorn (Python)", "header Server: " + headers.get("server"),
                versionAfter(server, "gunicorn/"), "ALTA");
        if (server.contains("uvicorn")) add(hits, "Uvicorn (Python/ASGI)", "header Server: " + headers.get("server"),
                versionAfter(server, "uvicorn/"), "ALTA");
        if (server.contains("werkzeug")) add(hits, "Werkzeug/Flask (Python)", "header Server: " + headers.get("server"),
                versionAfter(server, "werkzeug/"), "ALTA");
        if (server.contains("kestrel")) add(hits, "Kestrel (.NET)", "header Server: " + headers.get("server"),
                null, "ALTA");
        if (server.contains("microsoft-iis")) add(hits, "Microsoft IIS (.NET)", "header Server: " + headers.get("server"),
                versionAfter(server, "microsoft-iis/"), "ALTA");
        if (server.contains("caddy")) add(hits, "Caddy", "header Server: " + headers.get("server"), null, "ALTA");
        if (server.contains("openresty")) add(hits, "OpenResty (nginx/Lua)", "header Server: " + headers.get("server"),
                versionAfter(server, "openresty/"), "ALTA");

        if (powered.contains("express")) add(hits, "Node.js + Express", "header X-Powered-By: Express", null, "ALTA");
        if (powered.contains("php")) add(hits, "PHP", "header X-Powered-By: " + headers.get("x-powered-by"),
                versionAfter(powered, "php/"), "ALTA");
        if (powered.contains("asp.net") || headers.containsKey("x-aspnet-version")
                || headers.containsKey("x-aspnetmvc-version"))
            add(hits, "ASP.NET (.NET)", "header ASP.NET"
                    + (headers.get("x-aspnet-version") != null ? " " + headers.get("x-aspnet-version") : ""),
                    headers.get("x-aspnet-version"), "ALTA");
        if (headers.containsKey("x-django-version") || headers.containsKey("x-frame-options")
                && cookies.contains("csrftoken")) { /* tratado abaixo pelos cookies */ }

        // ---- cookies (só o nome)
        if (cookies.contains("laravel_session") || cookies.contains("xsrf-token") && low.contains("laravel"))
            add(hits, "Laravel (PHP)", "cookie laravel_session", null, "ALTA");
        if (cookies.contains("phpsessid")) add(hits, "PHP (sessão nativa)", "cookie PHPSESSID", null, "MÉDIA");
        if (cookies.contains("connect.sid")) add(hits, "Node.js (Express/NestJS)", "cookie connect.sid", null, "MÉDIA");
        if (cookies.contains("jsessionid")) add(hits, "Java (servlet/Spring)", "cookie JSESSIONID", null, "MÉDIA");
        if (cookies.contains("asp.net_sessionid") || cookies.contains(".aspnetcore."))
            add(hits, "ASP.NET (.NET)", "cookie de sessão ASP.NET", null, "ALTA");
        if (cookies.contains("csrftoken") && (cookies.contains("sessionid") || low.contains("csrfmiddlewaretoken")))
            add(hits, "Django (Python)", "cookies csrftoken/sessionid", null, "ALTA");
        if (cookies.contains("_rails") || low.contains("csrf-param"))
            add(hits, "Ruby on Rails", "sinais CSRF/cookie do Rails", null, "MÉDIA");

        // ---- marcas no HTML público
        if (low.contains("__next_data__") || low.contains("/_next/static/"))
            add(hits, "Next.js (React)", "marcas __NEXT_DATA__/_next no HTML", null, "ALTA");
        else if (low.contains("data-reactroot") || low.contains("react.production")
                || low.contains("react-dom") || low.contains("id=\"root\"") && low.contains("/static/js/main."))
            add(hits, "React", "marcas React no HTML", reactVersion(low), "MÉDIA");
        if (low.contains("__nuxt__") || low.contains("/_nuxt/"))
            add(hits, "Nuxt (Vue.js)", "marcas __NUXT__/_nuxt no HTML", null, "ALTA");
        else if (low.contains("data-v-") || low.contains("vue.runtime") || low.contains("vue.global"))
            add(hits, "Vue.js", "marcas Vue no HTML", null, "MÉDIA");
        Matcher ng = Pattern.compile("ng-version=\"([0-9.]+)\"").matcher(html);
        if (ng.find()) add(hits, "Angular", "ng-version no HTML", ng.group(1), "ALTA");
        if (low.contains("__sveltekit") || low.contains("/_app/immutable/"))
            add(hits, "SvelteKit", "marcas SvelteKit no HTML", null, "ALTA");
        if (low.contains("data-astro-") || low.contains("/_astro/"))
            add(hits, "Astro", "marcas Astro no HTML", null, "MÉDIA");
        if (low.contains("_framework/blazor")) add(hits, "Blazor (.NET)", "_framework/blazor no HTML", null, "ALTA");
        if (low.contains("wp-content/") || low.contains("wp-includes/"))
            add(hits, "WordPress (PHP)", "wp-content/wp-includes no HTML", wordpressVersion(html), "ALTA");
        if (low.contains("/livewire/") || low.contains("wire:id"))
            add(hits, "Laravel Livewire (PHP)", "marcas Livewire no HTML", null, "ALTA");
        if (low.contains("csrfmiddlewaretoken") || low.contains("/static/admin/"))
            add(hits, "Django (Python)", "csrfmiddlewaretoken/admin estático no HTML", null, "ALTA");
        if (low.contains("turbo") && low.contains("csrf-token") || low.contains("/assets/application-"))
            add(hits, "Ruby on Rails", "assets/Turbo do Rails no HTML", null, "MÉDIA");
        if (low.contains("swagger-ui") || low.contains("swaggerui"))
            add(hits, "Swagger/OpenAPI", "Swagger UI referenciado na página", null, "MÉDIA");
        Matcher gen = Pattern.compile("(?i)name=[\"']generator[\"']\\s+content=[\"']([^\"']+)").matcher(html);
        if (gen.find()) add(hits, "Gerador: " + gen.group(1).trim(), "meta generator no HTML", null, "ALTA");
        Matcher jq = Pattern.compile("jquery[-/]([0-9]+\\.[0-9]+\\.[0-9]+)").matcher(low);
        if (jq.find()) add(hits, "jQuery", "arquivo jQuery no HTML", jq.group(1), "ALTA");

        return new ArrayList<>(hits.values());
    }

    private static void add(Map<String, Hit> hits, String stack, String evidence,
                            String version, String confidence) {
        if (!hits.containsKey(stack)) hits.put(stack, new Hit(stack, evidence, version, confidence));
    }

    private static String lower(String s) { return s == null ? "" : s.toLowerCase(Locale.ROOT); }

    private static String versionAfter(String text, String prefix) {
        int i = text.indexOf(prefix);
        if (i < 0) return null;
        Matcher m = Pattern.compile("[0-9]+(?:\\.[0-9]+){1,3}").matcher(text.substring(i + prefix.length()));
        return m.find() ? m.group() : null;
    }

    private static String reactVersion(String low) {
        Matcher m = Pattern.compile("react(?:-dom)?[@/]([0-9]+\\.[0-9]+\\.[0-9]+)").matcher(low);
        return m.find() ? m.group(1) : null;
    }

    private static String wordpressVersion(String html) {
        Matcher m = Pattern.compile("(?i)WordPress\\s+([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)").matcher(html);
        return m.find() ? m.group(1) : null;
    }

    // ---------------------------------------------------------- CVEs por tecnologia
    /** Retorna linhas "CVE|impacto|correção" para versões públicas conhecidas. */
    public static List<String[]> cveHints(List<Hit> hits) {
        List<String[]> out = new ArrayList<>();
        for (Hit h : hits) {
            String s = h.stack.toLowerCase(Locale.ROOT);
            String v = h.version;
            if (s.contains("tomcat") && v != null && ghostcat(v))
                out.add(new String[]{"CVE-2020-1938 (Ghostcat) — Tomcat " + v,
                        "Tomcat nessa faixa tem a falha Ghostcat no conector AJP (porta 8009), que pode vazar arquivos da aplicação e, em alguns cenários, virar execução de código.",
                        "Atualize o Tomcat para 9.0.31+/8.5.51+ (ideal: versão atual) e desative o AJP se não usar, ou exija secret no conector."});
            if (s.equals("jquery") && v != null && compare(v, "3.5.0") < 0)
                out.add(new String[]{"CVE-2020-11022/11023 — jQuery " + v,
                        "jQuery anterior a 3.5.0 tem falhas de XSS ao processar HTML não confiável — script injetado roda no navegador do visitante.",
                        "Atualize o jQuery para 3.7+ (ou remova, se o framework atual não precisa dele) e teste as telas que usam .html()."});
            if (s.contains("microsoft iis") && v != null && compare(v, "10.0") < 0)
                out.add(new String[]{"IIS " + v + " em Windows sem suporte",
                        "IIS anterior ao 10 roda em Windows Server fora de suporte: sem correções de segurança do sistema nem do servidor web.",
                        "Migre para Windows Server suportado (IIS 10) ou para um servidor web mantido; enquanto isso, isole a máquina da internet."});
            if (s.contains("next.js"))
                out.add(new String[]{"Next.js — confira o patch do CVE-2025-29927",
                        "Versões do Next.js anteriores a 14.2.25 / 15.2.3 (e faixas equivalentes) permitiam bypass de middleware com um header forjado, pulando autenticação feita só no middleware. A versão exata não é pública aqui — confiança BAIXA até confirmar no projeto.",
                        "Confira a versão no package.json do servidor e atualize para a corrigida da sua linha; não dependa só do middleware para autenticação."});
            if (s.contains("angular") && v != null && compare(v, "15.0") < 0)
                out.add(new String[]{"Angular " + v + " fora de suporte",
                        "Angular anterior ao 15 não recebe mais correções de segurança do framework.",
                        "Planeje a atualização do Angular para uma versão suportada e rode npm audit nas dependências."});
            if (s.contains("wordpress") && v != null && compare(v, "6.0") < 0)
                out.add(new String[]{"WordPress " + v + " antigo",
                        "WordPress anterior ao 6.x acumula CVEs corrigidos nas versões seguintes e é alvo de robôs que testam falhas conhecidas em massa.",
                        "Atualize núcleo, temas e plugins (com backup antes) e ative atualização automática."});
            if (s.contains("nginx") && v != null && compare(v, "1.20") < 0)
                out.add(new String[]{"nginx " + v + " antigo",
                        "nginx anterior a 1.20 está fora das linhas mantidas e acumula CVEs já corrigidos.",
                        "Atualize o nginx para uma linha estável atual e esconda a versão (server_tokens off)."});
        }
        return out;
    }

    private static boolean ghostcat(String v) {
        return (compare(v, "9.0.0") >= 0 && compare(v, "9.0.31") < 0)
                || (compare(v, "8.5.0") >= 0 && compare(v, "8.5.51") < 0)
                || (compare(v, "7.0.0") >= 0 && compare(v, "7.0.100") < 0);
    }

    /** Compara versões numéricas pontuadas: -1, 0 ou 1. */
    public static int compare(String a, String b) {
        String[] pa = a.split("\\."), pb = b.split("\\.");
        int n = Math.max(pa.length, pb.length);
        for (int i = 0; i < n; i++) {
            int x = i < pa.length ? num(pa[i]) : 0;
            int y = i < pb.length ? num(pb[i]) : 0;
            if (x != y) return x < y ? -1 : 1;
        }
        return 0;
    }

    private static int num(String s) {
        try { return Integer.parseInt(s.replaceAll("[^0-9].*$", "")); }
        catch (Exception e) { return 0; }
    }

    // ---------------------------------------------------------- rotas por stack
    /**
     * Rotas típicas a enumerar. Sempre inclui os arquivos sensíveis
     * genéricos; adiciona as da(s) stack(s) detectada(s); se nada foi
     * detectado, enumera o conjunto amplo das stacks mais comuns.
     */
    public static List<RouteSpec> routesFor(List<Hit> hits) {
        Map<String, RouteSpec> map = new LinkedHashMap<>();
        // Genéricos (qualquer stack)
        put(map, "/.env", "arquivo de segredos .env", Kind.SENSITIVE, "genérico");
        put(map, "/.git/HEAD", "repositório .git", Kind.SENSITIVE, "genérico");
        put(map, "/.git/config", "configuração do .git", Kind.SENSITIVE, "genérico");
        put(map, "/.svn/entries", "metadados .svn", Kind.SENSITIVE, "genérico");
        put(map, "/.DS_Store", ".DS_Store (mapa de arquivos)", Kind.SENSITIVE, "genérico");
        put(map, "/backup.sql", "backup de banco backup.sql", Kind.SENSITIVE, "genérico");
        put(map, "/backup.zip", "backup backup.zip", Kind.SENSITIVE, "genérico");
        put(map, "/config.php.bak", "backup de config.php", Kind.SENSITIVE, "genérico");
        put(map, "/.env.production", ".env.production", Kind.SENSITIVE, "genérico");
        put(map, "/.env.backup", "backup de .env", Kind.SENSITIVE, "genérico");
        put(map, "/.htpasswd", ".htpasswd (senhas do Apache)", Kind.SENSITIVE, "genérico");
        put(map, "/db.sql", "dump de banco db.sql", Kind.SENSITIVE, "genérico");
        put(map, "/dump.sql", "dump de banco dump.sql", Kind.SENSITIVE, "genérico");
        put(map, "/config.json", "config.json público", Kind.SENSITIVE, "genérico");
        put(map, "/.aws/credentials", "credenciais AWS (.aws/credentials)", Kind.SENSITIVE, "genérico");
        put(map, "/wp-config.php", "wp-config.php (não deve ser servido)", Kind.SENSITIVE, "WordPress");
        put(map, "/admin", "painel /admin genérico", Kind.PANEL, "genérico");
        put(map, "/server-status", "status do Apache (server-status)", Kind.DEBUG, "Apache");
        put(map, "/server-info", "info do Apache (server-info)", Kind.DEBUG, "Apache");
        put(map, "/.well-known/security.txt", "security.txt", Kind.HEALTH, "genérico");

        boolean any = !hits.isEmpty();
        for (Hit h : hits) addStackRoutes(map, h.stack.toLowerCase(Locale.ROOT));
        if (!any) {
            // Sem fingerprint: enumeração ampla das stacks comuns.
            for (String s : new String[]{"node", "python django", "go", "laravel",
                    "spring java", ".net", "rails", "wordpress", "next.js"})
                addStackRoutes(map, s);
        }
        // Documentação/health comuns a várias stacks de API
        put(map, "/swagger-ui.html", "Swagger UI", Kind.DOCS, "API");
        put(map, "/swagger", "Swagger", Kind.DOCS, "API");
        put(map, "/api/docs", "documentação da API (/api/docs)", Kind.DOCS, "API");
        put(map, "/openapi.json", "OpenAPI JSON", Kind.DOCS, "API");
        put(map, "/graphql", "endpoint GraphQL", Kind.DOCS, "API");
        put(map, "/health", "health check", Kind.HEALTH, "API");
        put(map, "/metrics", "métricas Prometheus", Kind.DEBUG, "API");
        return new ArrayList<>(map.values());
    }

    private static void addStackRoutes(Map<String, RouteSpec> map, String s) {
        if (s.contains("node") || s.contains("express") || s.contains("nest")) {
            put(map, "/package.json", "package.json (dependências e versões)", Kind.SENSITIVE, "Node.js");
            put(map, "/package-lock.json", "package-lock.json", Kind.SENSITIVE, "Node.js");
            put(map, "/api-json", "Swagger JSON do NestJS (/api-json)", Kind.DOCS, "NestJS");
            put(map, "/.env.local", ".env.local", Kind.SENSITIVE, "Node.js");
        }
        if (s.contains("next.js") || s.contains("react") || s.contains("vue")
                || s.contains("nuxt") || s.contains("angular") || s.contains("svelte")) {
            put(map, "/asset-manifest.json", "asset-manifest (mapa de bundles)", Kind.HEALTH, "front-end");
            put(map, "/.env.local", ".env.local", Kind.SENSITIVE, "front-end");
            put(map, "/__nextjs_original-stack-frame", "stack frame de dev do Next.js", Kind.DEBUG, "Next.js");
        }
        if (s.contains("django") || s.contains("python") || s.contains("flask")
                || s.contains("gunicorn") || s.contains("uvicorn") || s.contains("werkzeug")) {
            put(map, "/admin/", "admin do Django (/admin/)", Kind.PANEL, "Django");
            put(map, "/__debug__/", "Django Debug Toolbar", Kind.DEBUG, "Django");
            put(map, "/docs", "docs interativas (FastAPI /docs)", Kind.DOCS, "FastAPI");
            put(map, "/redoc", "ReDoc (FastAPI)", Kind.DOCS, "FastAPI");
            put(map, "/settings.py", "settings.py exposto", Kind.SENSITIVE, "Python");
            put(map, "/requirements.txt", "requirements.txt (dependências)", Kind.SENSITIVE, "Python");
        }
        if (s.contains("go")) {
            put(map, "/debug/pprof/", "pprof do Go (perfil/memória)", Kind.DEBUG, "Go");
            put(map, "/debug/vars", "expvar do Go (/debug/vars)", Kind.DEBUG, "Go");
        }
        if (s.contains("laravel") || s.contains("php") || s.contains("wordpress")) {
            put(map, "/telescope", "Laravel Telescope (debug)", Kind.DEBUG, "Laravel");
            put(map, "/horizon", "Laravel Horizon (filas)", Kind.PANEL, "Laravel");
            put(map, "/storage/logs/laravel.log", "log do Laravel", Kind.SENSITIVE, "Laravel");
            put(map, "/composer.json", "composer.json (dependências)", Kind.SENSITIVE, "PHP");
            put(map, "/vendor/composer/installed.json", "dependências instaladas (Composer)", Kind.SENSITIVE, "PHP");
            put(map, "/phpinfo.php", "phpinfo()", Kind.DEBUG, "PHP");
            put(map, "/wp-admin/", "painel do WordPress (/wp-admin)", Kind.PANEL, "WordPress");
            put(map, "/wp-config.php.bak", "backup do wp-config.php", Kind.SENSITIVE, "WordPress");
            put(map, "/phpmyadmin/", "phpMyAdmin", Kind.PANEL, "PHP");
        }
        if (s.contains("java") || s.contains("spring") || s.contains("tomcat") || s.contains("jetty")) {
            put(map, "/actuator", "Spring Actuator", Kind.DEBUG, "Spring");
            put(map, "/actuator/env", "Spring Actuator /env (variáveis)", Kind.DEBUG, "Spring");
            put(map, "/actuator/heapdump", "Spring Actuator /heapdump", Kind.DEBUG, "Spring");
            put(map, "/actuator/mappings", "Spring Actuator /mappings (rotas)", Kind.DEBUG, "Spring");
            put(map, "/v3/api-docs", "OpenAPI do Spring (/v3/api-docs)", Kind.DOCS, "Spring");
            put(map, "/manager/html", "Tomcat Manager", Kind.PANEL, "Tomcat");
            put(map, "/host-manager/html", "Tomcat Host Manager", Kind.PANEL, "Tomcat");
        }
        if (s.contains(".net") || s.contains("asp.net") || s.contains("iis") || s.contains("blazor")) {
            put(map, "/web.config", "web.config (.NET)", Kind.SENSITIVE, ".NET");
            put(map, "/appsettings.json", "appsettings.json (.NET)", Kind.SENSITIVE, ".NET");
            put(map, "/elmah.axd", "ELMAH (logs de erro .NET)", Kind.DEBUG, ".NET");
            put(map, "/trace.axd", "trace.axd (.NET)", Kind.DEBUG, ".NET");
            put(map, "/swagger/index.html", "Swagger UI (.NET)", Kind.DOCS, ".NET");
        }
        if (s.contains("rails") || s.contains("ruby")) {
            put(map, "/rails/info/routes", "rotas do Rails (/rails/info/routes)", Kind.DEBUG, "Rails");
            put(map, "/rails/info/properties", "propriedades do Rails", Kind.DEBUG, "Rails");
            put(map, "/sidekiq", "Sidekiq (filas)", Kind.PANEL, "Rails");
            put(map, "/letter_opener", "Letter Opener (e-mails de dev)", Kind.DEBUG, "Rails");
            put(map, "/Gemfile.lock", "Gemfile.lock (dependências)", Kind.SENSITIVE, "Rails");
        }
        if (s.contains("nginx") || s.contains("apache") || s.contains("caddy")) {
            put(map, "/nginx_status", "stub_status do nginx", Kind.DEBUG, "nginx");
        }
    }

    private static void put(Map<String, RouteSpec> map, String path, String label,
                            Kind kind, String stack) {
        if (!map.containsKey(path)) map.put(path, new RouteSpec(path, label, kind, stack));
    }
}
