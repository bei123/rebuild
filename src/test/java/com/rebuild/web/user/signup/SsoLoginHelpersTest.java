package com.rebuild.web.user.signup;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

/**
 * SSO helpers that do not need a running Rebuild instance.
 */
public class SsoLoginHelpersTest {

    @Test
    void pkceChallengeMatchesRfc7636() {
        Assertions.assertEquals(
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                SsoOidcClient.pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
    }

    @Test
    void loginNameBaseKeepsSafeLocalPartsAndFallsBackWhenTooShort() {
        Assertions.assertEquals("Keeper_01", SsoUserProvisioner.loginNameBase("Keeper_01@example.com"));
        Assertions.assertEquals("ssoab", SsoUserProvisioner.loginNameBase("ab@example.com"));
        // A leading '@' is not treated as the local-part separator, so the domain remains.
        Assertions.assertEquals("examplecom", SsoUserProvisioner.loginNameBase("@@@example.com"));
        Assertions.assertEquals("ssoab", SsoUserProvisioner.loginNameBase("a b@example.com"));
        Assertions.assertEquals("sso张三", SsoUserProvisioner.loginNameBase("张三@example.com"));
    }
}
