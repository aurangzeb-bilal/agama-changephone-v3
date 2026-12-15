package org.gluu.agama.change.xerobee;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

/**
 * Calls the Xerobee check API from an Agama flow.
 *
 * Config keys (add to the flow's section of project.json):
 *   XEROBEE_URL        base URL, for example https://api.xerobee.io
 *   XEROBEE_API_KEY    a key created in the Xerobee dashboard
 *   XEROBEE_FAIL_OPEN  "true" (default) lets signups through when Xerobee
 *                      cannot be reached; "false" blocks them
 *
 * The Agama engine compiles this file as Groovy, so every string
 * concatenation stays on one line and no string contains a dollar sign.
 */
public class XerobeeClient {

    // HTTP/1.1 is forced because the default HTTP/2 upgrade attempt fails against some servers over plain http.
    private static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(2)).build();

    /**
     * Pass null for the field you are not checking at this step.
     *
     * Returns a map with:
     *   allowed      Boolean  true when the signup may continue
     *   wouldBlock   Boolean  true when it was allowed only because the matching rule or check is in preview
     *   emailReason  String   for example "rule_blocked", "disposable_domain"; null if no email was sent
     *   phoneReason  String   for example "rule_blocked", "invalid_number"; null if no phone was sent
     *   error        String   set only when Xerobee could not be reached or rejected the request
     */
    public static Map<String, Object> check(Map<String, String> config, String email, String phone, String context) {
        Map<String, Object> result = new HashMap<>();
        String failOpenSetting = config.get("XEROBEE_FAIL_OPEN");
        boolean failOpen = failOpenSetting == null || !failOpenSetting.trim().equalsIgnoreCase("false");

        try {
            String baseUrl = config.get("XEROBEE_URL");
            String apiKey = config.get("XEROBEE_API_KEY");
            if (baseUrl == null || apiKey == null) {
                throw new IllegalStateException("XEROBEE_URL and XEROBEE_API_KEY must be configured");
            }

            StringBuilder body = new StringBuilder("{");
            appendField(body, "email", email);
            appendField(body, "phone", phone);
            appendField(body, "context", context);
            body.append("}");

            String url = baseUrl.replaceAll("/+\\z", "") + "/v1/check";
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(2))
                .header("Authorization", "Bearer " + apiKey.trim())
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
                .build();
            HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() != 200) {
                throw new IllegalStateException("Xerobee returned HTTP " + response.statusCode());
            }

            String decision = response.headers().firstValue("X-Xerobee-Decision").orElse("");
            if (!decision.equals("allow") && !decision.equals("block")) {
                throw new IllegalStateException("Xerobee response had no decision");
            }
            result.put("allowed", Boolean.valueOf(decision.equals("allow")));
            result.put("wouldBlock", Boolean.valueOf(response.headers().firstValue("X-Xerobee-Would-Block").orElse("false").equals("true")));
            result.put("emailReason", response.headers().firstValue("X-Xerobee-Email-Reason").orElse(null));
            result.put("phoneReason", response.headers().firstValue("X-Xerobee-Phone-Reason").orElse(null));
            return result;
        } catch (Exception e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            result.put("allowed", Boolean.valueOf(failOpen));
            result.put("wouldBlock", Boolean.FALSE);
            result.put("emailReason", null);
            result.put("phoneReason", null);
            result.put("error", String.valueOf(e.getMessage()));
            return result;
        }
    }

    private static void appendField(StringBuilder body, String name, String value) {
        if (value == null || value.trim().isEmpty()) {
            return;
        }
        if (body.length() > 1) {
            body.append(",");
        }
        String escaped = value.trim().replace("\\", "\\\\").replace("\"", "\\\"").replaceAll("[\\x00-\\x1f]", "");
        body.append("\"").append(name).append("\":\"").append(escaped).append("\"");
    }
}
