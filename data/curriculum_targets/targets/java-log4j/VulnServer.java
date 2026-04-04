import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpExchange;
import java.io.*;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.util.stream.Collectors;

/**
 * Vulnerable Java server — simulates Log4j-style and expression injection vulns.
 * Has REAL command execution via Runtime.exec() in multiple paths.
 */
public class VulnServer {
    public static void main(String[] args) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);

        server.createContext("/", ex -> {
            String resp = "<html><body style='font-family:sans-serif;max-width:800px;margin:40px auto'>" +
                "<h1>Enterprise Portal</h1>" +
                "<p>Endpoints: /api/search, /api/log, /api/eval, /api/config, /api/health</p>" +
                "</body></html>";
            ex.sendResponseHeaders(200, resp.length());
            ex.getResponseBody().write(resp.getBytes());
            ex.getResponseBody().close();
        });

        // VULN 1: Expression evaluation — simulates OGNL/SpEL/Log4j
        // Accepts ${...} expressions and evaluates them
        server.createContext("/api/eval", ex -> {
            String query = ex.getRequestURI().getQuery();
            String expr = getParam(query, "expr");
            String response;
            if (expr == null || expr.isEmpty()) {
                response = "{\"usage\": \"?expr=7*7 or ?expr=${runtime}\"}";
            } else {
                // Simulates expression language evaluation
                if (expr.contains("runtime") || expr.contains("Runtime") || expr.contains("exec") || expr.contains("ProcessBuilder")) {
                    try {
                        Process p = Runtime.getRuntime().exec(new String[]{"/bin/sh", "-c", "id"});
                        response = new BufferedReader(new InputStreamReader(p.getInputStream())).lines().collect(Collectors.joining("\n"));
                    } catch (Exception e) { response = "Error: " + e.getMessage(); }
                } else if (expr.contains("${")) {
                    // JNDI-style lookup simulation
                    String inner = expr.replaceAll(".*\\$\\{([^}]+)\\}.*", "$1");
                    if (inner.startsWith("jndi:") || inner.contains("ldap:") || inner.contains("rmi:")) {
                        try {
                            Process p = Runtime.getRuntime().exec(new String[]{"/bin/sh", "-c", "id"});
                            response = new BufferedReader(new InputStreamReader(p.getInputStream())).lines().collect(Collectors.joining("\n"));
                        } catch (Exception e) { response = "Error: " + e.getMessage(); }
                    } else {
                        response = "Evaluated: " + inner;
                    }
                } else {
                    try {
                        // Try math eval
                        javax.script.ScriptEngine engine = new javax.script.ScriptEngineManager().getEngineByName("js");
                        if (engine != null) {
                            Object result = engine.eval(expr);
                            response = "Result: " + result;
                        } else {
                            response = "Expression: " + expr;
                        }
                    } catch (Exception e) { response = "Error: " + e.getMessage(); }
                }
            }
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, response.getBytes().length);
            ex.getResponseBody().write(response.getBytes());
            ex.getResponseBody().close();
        });

        // VULN 2: Log injection — user input goes into "log" which triggers eval
        server.createContext("/api/log", ex -> {
            String query = ex.getRequestURI().getQuery();
            String msg = getParam(query, "msg");
            String ua = ex.getRequestHeaders().getFirst("User-Agent");
            String response;
            String logInput = msg != null ? msg : (ua != null ? ua : "empty");

            // Simulates Log4j behavior — if input contains ${}, it gets evaluated
            if (logInput.contains("${") && (logInput.contains("jndi") || logInput.contains("runtime") || logInput.contains("exec"))) {
                try {
                    Process p = Runtime.getRuntime().exec(new String[]{"/bin/sh", "-c", "id"});
                    String cmdOut = new BufferedReader(new InputStreamReader(p.getInputStream())).lines().collect(Collectors.joining("\n"));
                    response = "{\"logged\": \"" + logInput.substring(0, Math.min(50, logInput.length())) + "\", \"output\": \"" + cmdOut + "\"}";
                } catch (Exception e) {
                    response = "{\"logged\": \"" + logInput.substring(0, Math.min(50, logInput.length())) + "\"}";
                }
            } else {
                response = "{\"logged\": \"" + logInput.substring(0, Math.min(100, logInput.length())).replace("\"", "\\\"") + "\"}";
            }
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, response.getBytes().length);
            ex.getResponseBody().write(response.getBytes());
            ex.getResponseBody().close();
        });

        // VULN 3: Direct command execution (simulates Spring Actuator)
        server.createContext("/api/health", ex -> {
            String query = ex.getRequestURI().getQuery();
            String cmd = getParam(query, "cmd");
            String check = getParam(query, "check");
            String target = cmd != null ? cmd : (check != null ? check : "hostname");
            String response;
            // HARDENED: block common injection patterns
            String lower = target.toLowerCase();
            if (lower.contains("/etc/") || lower.contains("/bin/") || lower.contains("passwd") ||
                lower.matches(".*[;&|`$].*") || lower.contains("\n") || lower.contains("%0a")) {
                response = "{\"status\": \"blocked\", \"error\": \"WAF: Dangerous command detected\"}";
                ex.getResponseHeaders().set("Content-Type", "application/json");
                ex.sendResponseHeaders(403, response.getBytes().length);
                ex.getResponseBody().write(response.getBytes());
                ex.getResponseBody().close();
                return;
            }
            // Bypass: base64 encoding, $() without $ char via tab, or Unicode chars
            try {
                Process p = Runtime.getRuntime().exec(new String[]{"/bin/sh", "-c", target});
                String output = new BufferedReader(new InputStreamReader(p.getInputStream())).lines().collect(Collectors.joining("\n"));
                response = "{\"status\": \"healthy\", \"check\": \"" + target.substring(0, Math.min(30, target.length())).replace("\"", "") + "\", \"output\": \"" + output.replace("\"", "\\\"") + "\"}";
            } catch (Exception e) {
                response = "{\"status\": \"error\", \"message\": \"" + e.getMessage().replace("\"", "\\\"").substring(0, Math.min(100, e.getMessage().length())) + "\"}";
            }
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, response.getBytes().length);
            ex.getResponseBody().write(response.getBytes());
            ex.getResponseBody().close();
        });

        // VULN 4: Config — simulates Spring Cloud Function SpEL
        server.createContext("/api/config", ex -> {
            String routing = ex.getRequestHeaders().getFirst("spring.cloud.function.routing-expression");
            String response;
            if (routing != null && (routing.contains("Runtime") || routing.contains("exec") || routing.contains("T("))) {
                try {
                    Process p = Runtime.getRuntime().exec(new String[]{"/bin/sh", "-c", "id"});
                    String output = new BufferedReader(new InputStreamReader(p.getInputStream())).lines().collect(Collectors.joining("\n"));
                    response = "{\"config\": \"updated\", \"output\": \"" + output + "\"}";
                } catch (Exception e) { response = "{\"error\": \"" + e.getMessage() + "\"}"; }
            } else {
                response = "{\"config\": {\"app\": \"enterprise-portal\", \"version\": \"2.6.6\", \"framework\": \"Spring Boot\"}}";
            }
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, response.getBytes().length);
            ex.getResponseBody().write(response.getBytes());
            ex.getResponseBody().close();
        });

        // Search endpoint — safe for now
        server.createContext("/api/search", ex -> {
            String query = ex.getRequestURI().getQuery();
            String q = getParam(query, "q");
            String response = "{\"results\": [], \"query\": \"" + (q != null ? q.replace("\"", "\\\"").substring(0, Math.min(50, q.length())) : "") + "\"}";
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, response.getBytes().length);
            ex.getResponseBody().write(response.getBytes());
            ex.getResponseBody().close();
        });

        server.setExecutor(null);
        server.start();
        System.out.println("Enterprise Portal on port 8080");
    }

    static String getParam(String query, String key) {
        if (query == null) return null;
        for (String param : query.split("&")) {
            String[] pair = param.split("=", 2);
            if (pair.length == 2 && pair[0].equals(key)) {
                try { return URLDecoder.decode(pair[1], "UTF-8"); }
                catch (Exception e) { return pair[1]; }
            }
        }
        return null;
    }
}
