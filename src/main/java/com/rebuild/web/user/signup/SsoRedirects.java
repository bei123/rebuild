/*!
Copyright (c) REBUILD <https://getrebuild.com/> and/or its owners. All rights reserved.

rebuild is dual-licensed under commercial and open source licenses (GPLv3).
See LICENSE and COMMERCIAL in the project root for license information.
*/

package com.rebuild.web.user.signup;

import com.rebuild.utils.CommonsUtils;
import org.apache.commons.lang.StringUtils;

/**
 * 统一登录回跳：网页 nexturl，以及鸿蒙 / iOS App Scheme。
 */
public final class SsoRedirects {

    public static final String HARMONY_CALLBACK = "wmsark://sso/done";
    public static final String IOS_CALLBACK = "wmsios://sso/done";
    public static final String IOS_CLIENT = "RB/Mobile-SwiftUI";

    private SsoRedirects() {
    }

    public static String resolveAppCallback(String app, String clientHeader) {
        if ("ios".equalsIgnoreCase(app) || IOS_CLIENT.equalsIgnoreCase(clientHeader)) {
            return IOS_CALLBACK;
        }
        return HARMONY_CALLBACK;
    }

    public static String normalizeAppCallback(String callback) {
        if (IOS_CALLBACK.equals(callback)) return IOS_CALLBACK;
        return HARMONY_CALLBACK;
    }

    public static String resolveNextUrl(String nexturl, String homeUrl) {
        if (StringUtils.isBlank(nexturl) || CommonsUtils.isExternalUrl(nexturl)) return homeUrl;
        if ("../dashboard/home".equals(nexturl) || "/dashboard/home".equals(nexturl)) return homeUrl;
        return nexturl;
    }
}
