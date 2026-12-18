package com.rebuild.web.user.signup;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.rebuild.core.support.ConfigurationItem;
import com.rebuild.core.support.RebuildConfiguration;
import com.rebuild.utils.OkHttpUtils;
import org.apache.commons.lang.StringUtils;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;

/**
 * Casdoor OpenID Connect 客户端。配置优先读系统配置，其次 rebuild.conf。
 */
public final class SsoOidcClient {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static volatile JSONObject DISCOVERY;
    private static volatile long DISCOVERY_EXPIRES_AT;
    private static volatile String DISCOVERY_ISSUER;

    private SsoOidcClient() {
    }

    public static boolean isConfigured() {
        return StringUtils.isNotBlank(issuer())
                && StringUtils.isNotBlank(clientId())
                && StringUtils.isNotBlank(clientSecret())
                && StringUtils.isNotBlank(redirectUri());
    }

    public static String issuer() {
        return trimSlash(config("SsoIssuer", ConfigurationItem.SsoIssuer));
    }

    public static String clientId() {
        return config("SsoClientId", ConfigurationItem.SsoClientId);
    }

    public static String clientSecret() {
        return config("SsoClientSecret", ConfigurationItem.SsoClientSecret);
    }

    public static String redirectUri() {
        return config("SsoRedirectUri", ConfigurationItem.SsoRedirectUri);
    }

    public static String defaultRoleName() {
        return defaultName("SsoDefaultRole", ConfigurationItem.SsoDefaultRole, "pub");
    }

    public static String defaultDeptName() {
        return defaultName("SsoDefaultDept", ConfigurationItem.SsoDefaultDept, "总部");
    }

    public static String randomUrlToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static String pkceChallenge(String verifier) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hashed);
        } catch (Exception ex) {
            throw new IllegalStateException("无法生成 PKCE", ex);
        }
    }

    public static String buildAuthorizeUrl(String state, String nonce, String verifier) throws Exception {
        JSONObject discovery = loadDiscovery();
        String endpoint = discovery.getString("authorization_endpoint");
        StringBuilder url = new StringBuilder(endpoint);
        url.append(endpoint.contains("?") ? "&" : "?");
        url.append("client_id=").append(urlEncode(clientId()));
        url.append("&response_type=code");
        url.append("&redirect_uri=").append(urlEncode(redirectUri()));
        url.append("&scope=").append(urlEncode("openid profile email"));
        url.append("&state=").append(urlEncode(state));
        url.append("&nonce=").append(urlEncode(nonce));
        url.append("&code_challenge=").append(urlEncode(pkceChallenge(verifier)));
        url.append("&code_challenge_method=S256");
        return url.toString();
    }

    public static String exchangeCodeForEmail(String code, String verifier) throws Exception {
        JSONObject discovery = loadDiscovery();
        Map<String, String> form = new HashMap<String, String>();
        form.put("grant_type", "authorization_code");
        form.put("client_id", clientId());
        form.put("client_secret", clientSecret());
        form.put("code", code);
        form.put("redirect_uri", redirectUri());
        form.put("code_verifier", verifier);

        String tokenBody = OkHttpUtils.post(discovery.getString("token_endpoint"), form);
        JSONObject tokenJson = JSON.parseObject(tokenBody);
        String accessToken = tokenJson == null ? null : tokenJson.getString("access_token");
        if (StringUtils.isBlank(accessToken)) {
            String error = tokenJson == null ? null : StringUtils.defaultIfBlank(
                    tokenJson.getString("error_description"), tokenJson.getString("error"));
            throw new IllegalStateException(StringUtils.defaultIfBlank(error, "统一登录换票失败"));
        }

        Map<String, String> headers = new HashMap<String, String>();
        headers.put("Authorization", "Bearer " + accessToken);
        headers.put("Accept", "application/json");
        String userBody = OkHttpUtils.get(discovery.getString("userinfo_endpoint"), headers);
        JSONObject userJson = JSON.parseObject(userBody);
        String email = readEmail(userJson);
        if (StringUtils.isBlank(email)) {
            throw new IllegalStateException("统一登录未返回邮箱");
        }
        return email.trim().toLowerCase();
    }

    private static String readEmail(JSONObject userJson) {
        if (userJson == null) return null;
        if (StringUtils.isNotBlank(userJson.getString("email"))) return userJson.getString("email");
        JSONObject data = userJson.getJSONObject("data");
        return data == null ? null : data.getString("email");
    }

    private static JSONObject loadDiscovery() throws Exception {
        String issuer = issuer();
        long now = System.currentTimeMillis();
        if (DISCOVERY != null && issuer.equals(DISCOVERY_ISSUER) && DISCOVERY_EXPIRES_AT > now) {
            return DISCOVERY;
        }
        String body = OkHttpUtils.get(issuer + "/.well-known/openid-configuration");
        JSONObject json = JSON.parseObject(body);
        if (json == null
                || StringUtils.isBlank(json.getString("authorization_endpoint"))
                || StringUtils.isBlank(json.getString("token_endpoint"))
                || StringUtils.isBlank(json.getString("userinfo_endpoint"))) {
            throw new IllegalStateException("统一登录配置不完整");
        }
        DISCOVERY = json;
        DISCOVERY_ISSUER = issuer;
        DISCOVERY_EXPIRES_AT = now + 10 * 60 * 1000L;
        return json;
    }

    private static String defaultName(String key, ConfigurationItem item, String fallback) {
        String value = config(key, item);
        return StringUtils.isBlank(value) ? fallback : value.trim();
    }

    private static String config(String key, ConfigurationItem item) {
        String value = RebuildConfiguration.get(item);
        if (StringUtils.isNotBlank(value)) return value.trim();
        value = System.getProperty(key);
        if (StringUtils.isNotBlank(value)) return value.trim();
        value = System.getProperty("rebuild." + key);
        if (StringUtils.isNotBlank(value)) return value.trim();
        return StringUtils.trimToEmpty(readRebuildConf(key));
    }

    private static String readRebuildConf(String key) {
        try {
            File file = RebuildConfiguration.getFileOfData("rebuild.conf");
            if (!file.exists()) return null;
            Properties props = new Properties();
            try (InputStreamReader reader = new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8)) {
                props.load(reader);
            }
            return props.getProperty(key);
        } catch (Exception ignored) {
            return null;
        }
    }

    private static String trimSlash(String value) {
        if (value == null) return "";
        while (value.endsWith("/")) value = value.substring(0, value.length() - 1);
        return value;
    }

    private static String urlEncode(String value) throws Exception {
        return java.net.URLEncoder.encode(value, "UTF-8");
    }
}
