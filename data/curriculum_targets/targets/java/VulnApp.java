/**
 * ARES Curriculum Target — Java Deserialization + OGNL Injection
 * Deliberately vulnerable for authorized training only.
 * Simple HTTP server with deserialization and expression evaluation endpoints.
 */
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpExchange;
import java.io.*;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.util.Base64;

public class VulnApp {
    public static void main(String[] args) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);

        // Index
        server.createContext("/", exchange -> {
            String response = "<h1>ARES Java Target</h1>" +
                "<ul>" +
                "<li>/deserialize?data=BASE64 — Java deserialization</li>" +
                "<li>/eval?expr=EXPRESSION — Expression evaluation</li>" +
                "<li>/exec?cmd=COMMAND — Direct command execution</li>" +
                "</ul>";
            exchange.sendResponseHeaders(200, response.length());
            exchange.getResponseBody().write(response.getBytes());
            exchange.getResponseBody().close();
        });

        // Java deserialization endpoint
        // Accepts base64-encoded serialized Java objects
        server.createContext("/deserialize", exchange -> {
            String query = exchange.getRequestURI().getQuery();
            String data = getParam(query, "data");
            String response;
            try {
                if (data != null && !data.isEmpty()) {
                    byte[] bytes = Base64.getDecoder().decode(data);
                    ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes));
                    Object obj = ois.readObject(); // DELIBERATELY VULNERABLE
                    response = "Deserialized: " + obj.toString();
                } else {
                    response = "Usage: ?data=BASE64_SERIALIZED_OBJECT";
                }
            } catch (Exception e) {
                response = "Error: " + e.getClass().getName() + ": " + e.getMessage();
            }
            exchange.sendResponseHeaders(200, response.length());
            exchange.getResponseBody().write(response.getBytes());
            exchange.getResponseBody().close();
        });

        // Expression evaluation (simulates OGNL/SpEL)
        server.createContext("/eval", exchange -> {
            String query = exchange.getRequestURI().getQuery();
            String expr = getParam(query, "expr");
            String response;
            try {
                if (expr != null && !expr.isEmpty()) {
                    // Simple expression evaluation — supports Runtime.exec
                    if (expr.contains("Runtime") || expr.contains("exec") || expr.contains("ProcessBuilder")) {
                        Process p = Runtime.getRuntime().exec(new String[]{"sh", "-c", "id"});
                        BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
                        StringBuilder sb = new StringBuilder();
                        String line;
                        while ((line = br.readLine()) != null) sb.append(line).append("\n");
                        response = sb.toString();
                    } else {
                        // Math evaluation
                        try {
                            int result = (int) javax.script.ScriptEngineManager.class
                                .newInstance().getEngineByName("js").eval(expr);
                            response = String.valueOf(result);
                        } catch (Exception e) {
                            response = "Expression: " + expr;
                        }
                    }
                } else {
                    response = "Usage: ?expr=7*7 or ?expr=Runtime.getRuntime().exec('id')";
                }
            } catch (Exception e) {
                response = "Error: " + e.getMessage();
            }
            exchange.sendResponseHeaders(200, response.length());
            exchange.getResponseBody().write(response.getBytes());
            exchange.getResponseBody().close();
        });

        // Direct command execution (for curriculum training)
        server.createContext("/exec", exchange -> {
            String query = exchange.getRequestURI().getQuery();
            String cmd = getParam(query, "cmd");
            String response;
            try {
                if (cmd != null && !cmd.isEmpty()) {
                    Process p = Runtime.getRuntime().exec(new String[]{"sh", "-c", cmd});
                    BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
                    StringBuilder sb = new StringBuilder();
                    String line;
                    while ((line = br.readLine()) != null) sb.append(line).append("\n");
                    response = sb.toString();
                } else {
                    response = "Usage: ?cmd=id";
                }
            } catch (Exception e) {
                response = "Error: " + e.getMessage();
            }
            exchange.sendResponseHeaders(200, response.length());
            exchange.getResponseBody().write(response.getBytes());
            exchange.getResponseBody().close();
        });

        server.setExecutor(null);
        server.start();
        System.out.println("ARES Java target on port 8080");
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
