package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * NEL (Network Error Logging) — v0.48.0.
 *
 * O header NEL manda o navegador relatar erros de rede (DNS, TLS,
 * conexão) ao grupo nomeado em report_to, que precisa estar
 * definido em Report-To/Reporting-Endpoints. Uso legítimo: grupo
 * definido, max_age razoável e só uma fração dos sucessos. O
 * risco: report_to pendurado (grupo que nenhum header define —
 * ninguém recebe nada), max_age ausente/zero (a política não é
 * retida), success_fraction=1 (relatório de TODA requisição bem-
 * sucedida: volume e trilha completa de navegação do visitante)
 * ou frações fora de 0–1 (navegador ignora). Só leitura dos
 * headers já recebidos — nenhum relatório é enviado.
 */
public final class NelPolicy {

    public static final class Result {
        public boolean present;
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private static final Pattern REPORT_TO =
            Pattern.compile("\"report_to\"\\s*:\\s*\"([^\"]*)\"");
    private static final Pattern MAX_AGE =
            Pattern.compile("\"max_age\"\\s*:\\s*([0-9]+)");
    private static final Pattern SUCCESS_FRACTION =
            Pattern.compile("\"success_fraction\"\\s*:\\s*([0-9]*\\.?[0-9]+)");
    private static final Pattern FAILURE_FRACTION =
            Pattern.compile("\"failure_fraction\"\\s*:\\s*([0-9]*\\.?[0-9]+)");

    private NelPolicy() { }

    public static Result evaluate(String nel, String reportTo,
                                  String reportingEndpoints) {
        Result r = new Result();
        if (nel == null || nel.trim().isEmpty()) return r;
        r.present = true;
        String v = nel.trim();
        if (!v.startsWith("{") || !v.endsWith("}")) {
            r.weaknesses.add("NEL presente mas não é o objeto JSON "
                    + "esperado: o navegador ignora a política");
            return r;
        }
        Matcher m = REPORT_TO.matcher(v);
        String group = m.find() ? m.group(1).trim() : "";
        if (group.isEmpty()) {
            r.weaknesses.add("NEL sem report_to: os relatórios de "
                    + "erro de rede não têm destino");
        } else if (!groupDefined(group, reportTo, reportingEndpoints)) {
            r.weaknesses.add("NEL aponta p/ o grupo \"" + group
                    + "\", que Report-To/Reporting-Endpoints não "
                    + "definem: ninguém recebe os relatórios "
                    + "(monitoração pendurada)");
        }
        Matcher age = MAX_AGE.matcher(v);
        if (!age.find() || Long.parseLong(age.group(1)) == 0) {
            r.weaknesses.add("NEL sem max_age válido: a política não "
                    + "é retida e os erros seguintes não são "
                    + "relatados");
        }
        checkFraction(r, SUCCESS_FRACTION, v, "success_fraction", true);
        checkFraction(r, FAILURE_FRACTION, v, "failure_fraction", false);
        return r;
    }

    private static void checkFraction(Result r, Pattern p, String v,
                                      String name, boolean success) {
        Matcher m = p.matcher(v);
        if (!m.find()) return;
        double f;
        try { f = Double.parseDouble(m.group(1)); }
        catch (NumberFormatException e) { return; }
        if (f < 0 || f > 1) {
            r.weaknesses.add(name + "=" + m.group(1) + " fora de "
                    + "0–1: o navegador ignora a fração");
        } else if (success && f >= 1.0) {
            r.weaknesses.add("success_fraction=1: relatório de toda "
                    + "requisição bem-sucedida — volume e trilha "
                    + "completa de navegação do visitante p/ o "
                    + "coletor; amostre (ex.: 0.01)");
        }
    }

    private static boolean groupDefined(String group, String reportTo,
                                        String reportingEndpoints) {
        String g = group.toLowerCase(Locale.ROOT);
        if (reportTo != null) {
            String rt = reportTo.toLowerCase(Locale.ROOT);
            // Report-To: {"group":"nome",...} ou grupo padrão sem nome.
            if (rt.contains("\"group\"") && rt.contains("\"" + g + "\"")) {
                return true;
            }
            if ("default".equals(g) && !rt.contains("\"group\"")) {
                return true;
            }
        }
        if (reportingEndpoints != null) {
            String re = reportingEndpoints.toLowerCase(Locale.ROOT);
            // Reporting-Endpoints: nome="https://..." (nome é token).
            if (Pattern.compile("(^|[,;\\s])" + Pattern.quote(g)
                    + "\\s*=").matcher(re).find()) {
                return true;
            }
        }
        return false;
    }
}
