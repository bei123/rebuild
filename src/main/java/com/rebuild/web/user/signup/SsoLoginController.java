package com.rebuild.web.user.signup;

import cn.devezhao.bizz.security.member.NoMemberFoundException;
import cn.devezhao.commons.web.ServletUtils;
import com.rebuild.core.Application;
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

/**
 * 网页统一登录。不改原来的密码登录，鸿蒙 App 继续走 /user/user-login。
 */
@Slf4j
@Controller
@RequestMapping("/user/")
public class SsoLoginController extends LoginAction {

    private static final String SK_SSO_STATE = "ssoOidcState";
    private static final String SK_SSO_VERIFIER = "ssoOidcVerifier";
    private static final String SK_SSO_NEXT = "ssoOidcNext";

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

    @GetMapping("sso/callback")
    public void callback(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (!SsoOidcClient.isConfigured()) {
            redirectLogin(response, "统一登录未配置");
            return;
        }

        String error = getParameter(request, "error");
        if (StringUtils.isNotBlank(error)) {
            redirectLogin(response, StringUtils.defaultIfBlank(getParameter(request, "error_description"), "统一登录被拒绝"));
            return;
        }

        String code = getParameter(request, "code");
        String state = getParameter(request, "state");
        String expectedState = (String) ServletUtils.getSessionAttribute(request, SK_SSO_STATE);
        String verifier = (String) ServletUtils.getSessionAttribute(request, SK_SSO_VERIFIER);
        String nexturl = (String) ServletUtils.getSessionAttribute(request, SK_SSO_NEXT);
        ServletUtils.setSessionAttribute(request, SK_SSO_STATE, null);
        ServletUtils.setSessionAttribute(request, SK_SSO_VERIFIER, null);
        ServletUtils.setSessionAttribute(request, SK_SSO_NEXT, null);

        if (StringUtils.isBlank(code) || StringUtils.isBlank(state) || !state.equals(expectedState) || StringUtils.isBlank(verifier)) {
            redirectLogin(response, "统一登录状态无效，请重试");
            return;
        }

        try {
            String email = SsoOidcClient.exchangeCodeForEmail(code, verifier);
            User loginUser;
            try {
                loginUser = Application.getUserStore().getUserByEmail(email);
            } catch (NoMemberFoundException ex) {
                redirectLogin(response, "该邮箱未绑定 WMS 账号");
                return;
            }

            if (!loginUser.isActive()
                    || !Application.getPrivilegesManager().allow(loginUser.getId(), ZeroEntry.AllowLogin)) {
                redirectLogin(response, "用户未激活或不允许登录");
                return;
            }

            loginSuccessed(request, response, loginUser.getId(), false);
            response.sendRedirect(resolveNextUrl(nexturl));
        } catch (Exception ex) {
            log.error("统一登录回调失败", ex);
            redirectLogin(response, StringUtils.defaultIfBlank(ex.getMessage(), "统一登录失败"));
        }
    }

    private String resolveNextUrl(String nexturl) {
        String homeUrl = AppUtils.getContextPath("/dashboard/home");
        if (StringUtils.isBlank(nexturl) || CommonsUtils.isExternalUrl(nexturl)) return homeUrl;
        if ("../dashboard/home".equals(nexturl) || "/dashboard/home".equals(nexturl)) return homeUrl;
        return nexturl;
    }

    private void redirectLogin(HttpServletResponse response, String message) throws IOException {
        String encoded = URLEncoder.encode(StringUtils.defaultString(message), "UTF-8");
        response.sendRedirect(AppUtils.getContextPath("/user/login?ssoError=" + encoded));
    }
}
