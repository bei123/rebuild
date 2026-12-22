package com.rebuild.web.user.signup;

import cn.devezhao.commons.web.ServletUtils;
import com.rebuild.api.RespBody;
import com.rebuild.core.Application;
import com.rebuild.core.cache.CacheTemplate;
import com.rebuild.core.privileges.bizz.User;
import com.rebuild.core.privileges.bizz.ZeroEntry;
import com.rebuild.utils.AppUtils;
import com.rebuild.utils.CommonsUtils;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang.StringUtils;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URLEncoder;
import java.util.HashMap;
import java.util.Map;

/**
 * 网页、鸿蒙 App 和 iOS App 的统一登录。密码登录仍走原来的入口。
 */
@Slf4j
@Controller
@RequestMapping("/user/")
public class SsoLoginController extends LoginAction {

    private static final String SK_SSO_STATE = "ssoOidcState";
    private static final String SK_SSO_VERIFIER = "ssoOidcVerifier";
    private static final String SK_SSO_NEXT = "ssoOidcNext";
    private static final String CK_APP_STATE = "SSOAPP:STATE:";
    private static final String CK_APP_CALLBACK = "SSOAPP:CALLBACK:";
    private static final String CK_APP_TICKET = "SSOAPP:TICKET:";
    private static final String APP_CALLBACK = "wmsark://sso/done";
    private static final String IOS_CALLBACK = "wmsios://sso/done";
    private static final String IOS_CLIENT = "RB/Mobile-SwiftUI";

    @GetMapping("sso/start")
    public void start(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (!SsoOidcClient.isConfigured()) {
            redirectLogin(response, "统一登录未配置");
            return;
        }
        if (AppUtils.getRequestUser(request) != null) {
            response.sendRedirect(AppUtils.getContextPath("/dashboard/home"));
            return;
        }

        try {
            String state = SsoOidcClient.randomUrlToken();
            String nonce = SsoOidcClient.randomUrlToken();
            String verifier = SsoOidcClient.randomUrlToken();
            String nexturl = getParameter(request, "nexturl", AppUtils.getContextPath("/dashboard/home"));
            ServletUtils.setSessionAttribute(request, SK_SSO_STATE, state);
            ServletUtils.setSessionAttribute(request, SK_SSO_VERIFIER, verifier);
            ServletUtils.setSessionAttribute(request, SK_SSO_NEXT, nexturl);
            response.sendRedirect(SsoOidcClient.buildAuthorizeUrl(state, nonce, verifier));
        } catch (Exception ex) {
            log.error("发起统一登录失败", ex);
            redirectLogin(response, "无法发起统一登录");
        }
    }

    @GetMapping("sso/app/start")
    public void appStart(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (!SsoOidcClient.isConfigured()) {
            writeJson(response, RespBody.error("统一登录未配置"));
            return;
        }

        try {
            String state = SsoOidcClient.randomUrlToken();
            String nonce = SsoOidcClient.randomUrlToken();
            String verifier = SsoOidcClient.randomUrlToken();
            Application.getCommonsCache().put(CK_APP_STATE + state, verifier, CacheTemplate.TS_MINTE * 10);
            Application.getCommonsCache().put(CK_APP_CALLBACK + state, resolveAppCallback(request), CacheTemplate.TS_MINTE * 10);
            Map<String, Object> data = new HashMap<String, Object>();
            data.put("authorizeUrl", SsoOidcClient.buildAuthorizeUrl(state, nonce, verifier));
            writeJson(response, RespBody.ok(data));
        } catch (Exception ex) {
            log.error("发起 App 统一登录失败", ex);
            writeJson(response, RespBody.error("无法发起统一登录"));
        }
    }

    @GetMapping("sso/callback")
    public void callback(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (!SsoOidcClient.isConfigured()) {
            redirectLogin(response, "统一登录未配置");
            return;
        }

        String state = getParameter(request, "state");
        String cachedVerifier = StringUtils.isBlank(state) ? null : Application.getCommonsCache().get(CK_APP_STATE + state);
        String cachedCallback = StringUtils.isBlank(state) ? null : Application.getCommonsCache().get(CK_APP_CALLBACK + state);
        boolean mobile = StringUtils.isNotBlank(cachedVerifier);
        if (mobile) {
            Application.getCommonsCache().evict(CK_APP_STATE + state);
            Application.getCommonsCache().evict(CK_APP_CALLBACK + state);
        }

        String error = getParameter(request, "error");
        if (StringUtils.isNotBlank(error)) {
            redirectSsoFailure(response, mobile, cachedCallback, StringUtils.defaultIfBlank(getParameter(request, "error_description"), "统一登录被拒绝"));
            return;
        }

        String code = getParameter(request, "code");
        String expectedState = (String) ServletUtils.getSessionAttribute(request, SK_SSO_STATE);
        String verifier = (String) ServletUtils.getSessionAttribute(request, SK_SSO_VERIFIER);
        String nexturl = (String) ServletUtils.getSessionAttribute(request, SK_SSO_NEXT);
        ServletUtils.setSessionAttribute(request, SK_SSO_STATE, null);
        ServletUtils.setSessionAttribute(request, SK_SSO_VERIFIER, null);
        ServletUtils.setSessionAttribute(request, SK_SSO_NEXT, null);
        if (mobile) {
            expectedState = state;
            verifier = cachedVerifier;
        }

        if (StringUtils.isBlank(code) || StringUtils.isBlank(state) || !state.equals(expectedState) || StringUtils.isBlank(verifier)) {
            redirectSsoFailure(response, mobile, cachedCallback, "统一登录状态无效，请重试");
            return;
        }

        try {
            String email = SsoOidcClient.exchangeCodeForEmail(code, verifier);
            User loginUser = SsoUserProvisioner.ensureUser(email);

            if (!loginUser.isActive()
                    || !Application.getPrivilegesManager().allow(loginUser.getId(), ZeroEntry.AllowLogin)) {
                redirectSsoFailure(response, mobile, cachedCallback, "用户未激活或不允许登录");
                return;
            }

            if (mobile) {
                String ticket = SsoOidcClient.randomUrlToken();
                Application.getCommonsCache().put(CK_APP_TICKET + ticket, loginUser.getId().toLiteral(), CacheTemplate.TS_MINTE * 2);
                writeAppReturn(response, cachedCallback, "?ticket=" + URLEncoder.encode(ticket, "UTF-8"));
                return;
            }

            loginSuccessed(request, response, loginUser.getId(), false);
            response.sendRedirect(resolveNextUrl(nexturl));
        } catch (Exception ex) {
            log.error("统一登录回调失败", ex);
            redirectSsoFailure(response, mobile, cachedCallback, StringUtils.defaultIfBlank(ex.getMessage(), "统一登录失败"));
        }
    }

    @GetMapping("sso/app/finish")
    public void appFinish(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String ticket = getParameter(request, "ticket");
        if (StringUtils.isBlank(ticket)) {
            writeJson(response, RespBody.error("统一登录票据无效"));
            return;
        }

        String userLiteral = Application.getCommonsCache().get(CK_APP_TICKET + ticket);
        Application.getCommonsCache().evict(CK_APP_TICKET + ticket);
        if (StringUtils.isBlank(userLiteral)) {
            writeJson(response, RespBody.error("统一登录已过期，请重试"));
            return;
        }

        try {
            User loginUser = Application.getUserStore().getUser(cn.devezhao.persist4j.engine.ID.valueOf(userLiteral));
            if (loginUser == null || !loginUser.isActive()
                    || !Application.getPrivilegesManager().allow(loginUser.getId(), ZeroEntry.AllowLogin)) {
                writeJson(response, RespBody.error("用户未激活或不允许登录"));
                return;
            }

            Map<String, Object> resMap = loginSuccessedH5(request, response, loginUser.getId());
            resMap.put("email", StringUtils.defaultString(loginUser.getEmail()));
            writeJson(response, RespBody.ok(resMap));
        } catch (Exception ex) {
            log.error("App 统一登录换票失败", ex);
            writeJson(response, RespBody.error(StringUtils.defaultIfBlank(ex.getMessage(), "统一登录失败")));
        }
    }

    private String resolveNextUrl(String nexturl) {
        String homeUrl = AppUtils.getContextPath("/dashboard/home");
        if (StringUtils.isBlank(nexturl) || CommonsUtils.isExternalUrl(nexturl)) return homeUrl;
        if ("../dashboard/home".equals(nexturl) || "/dashboard/home".equals(nexturl)) return homeUrl;
        return nexturl;
    }

    private void redirectSsoFailure(HttpServletResponse response, boolean mobile, String callback, String message) throws IOException {
        if (mobile) {
            writeAppReturn(response, callback, "?error=" + URLEncoder.encode(StringUtils.defaultString(message), "UTF-8"));
            return;
        }
        redirectLogin(response, message);
    }

    private String resolveAppCallback(HttpServletRequest request) {
        String app = getParameter(request, "app");
        String client = request.getHeader("X-Client");
        if ("ios".equalsIgnoreCase(app) || IOS_CLIENT.equalsIgnoreCase(client)) return IOS_CALLBACK;
        return APP_CALLBACK;
    }

    private String normalizeAppCallback(String callback) {
        if (IOS_CALLBACK.equals(callback)) return IOS_CALLBACK;
        return APP_CALLBACK;
    }

    private void writeAppReturn(HttpServletResponse response, String callback, String query) throws IOException {
        String safeCallback = normalizeAppCallback(callback);
        String target = safeCallback + query;
        String htmlTarget = target.replace("&", "&amp;").replace("\"", "&quot;").replace("<", "&lt;");
        String jsTarget = target.replace("\\", "\\\\").replace("'", "\\'").replace("\r", "").replace("\n", "");
        String appName = IOS_CALLBACK.equals(safeCallback) ? "WMS" : "wmsARK";
        response.setContentType("text/html;charset=UTF-8");
        response.getWriter().write("<!doctype html><html><head><meta charset=\"utf-8\">"
                + "<meta http-equiv=\"refresh\" content=\"0;url=" + htmlTarget + "\">"
                + "<title>返回应用</title></head><body>"
                + "<p>正在返回应用…</p>"
                + "<p><a href=\"" + htmlTarget + "\">打开 " + appName + "</a></p>"
                + "<script>location.replace('" + jsTarget + "');</script>"
                + "</body></html>");
    }

    private void redirectLogin(HttpServletResponse response, String message) throws IOException {
        String encoded = URLEncoder.encode(StringUtils.defaultString(message), "UTF-8");
        response.sendRedirect(AppUtils.getContextPath("/user/login?ssoError=" + encoded));
    }

    private void writeJson(HttpServletResponse response, RespBody body) throws IOException {
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write(body.toJSONString());
    }
}
