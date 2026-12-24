package com.rebuild.web.user.signup;

import com.rebuild.utils.CommonsUtils;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SsoRedirectsTest {

    @Test
    void appCallbackSelectsIosOrHarmony() {
        assertEquals(SsoRedirects.IOS_CALLBACK, SsoRedirects.resolveAppCallback("ios", null));
        assertEquals(SsoRedirects.IOS_CALLBACK, SsoRedirects.resolveAppCallback("IOS", "other"));
        assertEquals(SsoRedirects.IOS_CALLBACK, SsoRedirects.resolveAppCallback(null, "RB/Mobile-SwiftUI"));
        assertEquals(SsoRedirects.IOS_CALLBACK, SsoRedirects.resolveAppCallback(null, "rb/mobile-swiftui"));
        assertEquals(SsoRedirects.HARMONY_CALLBACK, SsoRedirects.resolveAppCallback(null, null));
        assertEquals(SsoRedirects.HARMONY_CALLBACK, SsoRedirects.resolveAppCallback("harmony", "RB/Mobile-Android"));
        assertEquals(SsoRedirects.HARMONY_CALLBACK, SsoRedirects.resolveAppCallback("android", "RB/Mobile-SwiftUI-fake"));
    }

    @Test
    void cachedCallbackCannotOpenAnUnknownScheme() {
        assertEquals(SsoRedirects.IOS_CALLBACK, SsoRedirects.normalizeAppCallback(SsoRedirects.IOS_CALLBACK));
        assertEquals(SsoRedirects.HARMONY_CALLBACK, SsoRedirects.normalizeAppCallback(SsoRedirects.HARMONY_CALLBACK));
        assertEquals(SsoRedirects.HARMONY_CALLBACK, SsoRedirects.normalizeAppCallback(null));
        assertEquals(SsoRedirects.HARMONY_CALLBACK, SsoRedirects.normalizeAppCallback("https://evil.example/phish"));
        assertEquals(SsoRedirects.HARMONY_CALLBACK, SsoRedirects.normalizeAppCallback("javascript:alert(1)"));
        assertEquals(SsoRedirects.HARMONY_CALLBACK, SsoRedirects.normalizeAppCallback("wmsios://sso/done/../evil"));
        assertEquals(SsoRedirects.HARMONY_CALLBACK, SsoRedirects.normalizeAppCallback("wmsios://sso/done?next=https://evil.example"));
    }

    @Test
    void nextUrlRejectsExternalAndBlankTargets() {
        String home = "/dashboard/home";
        assertEquals(home, SsoRedirects.resolveNextUrl(null, home));
        assertEquals(home, SsoRedirects.resolveNextUrl("  ", home));
        assertEquals(home, SsoRedirects.resolveNextUrl("https://evil.example/steal", home));
        assertEquals(home, SsoRedirects.resolveNextUrl("http://evil.example/steal", home));
        assertEquals(home, SsoRedirects.resolveNextUrl("../dashboard/home", home));
        assertEquals(home, SsoRedirects.resolveNextUrl("/dashboard/home", home));
        assertEquals("/admin/users", SsoRedirects.resolveNextUrl("/admin/users", home));
        assertTrue(CommonsUtils.isExternalUrl("https://evil.example"));
        assertTrue(CommonsUtils.isExternalUrl("http://evil.example"));
        assertFalse(CommonsUtils.isExternalUrl("/dashboard/home"));
    }
}
