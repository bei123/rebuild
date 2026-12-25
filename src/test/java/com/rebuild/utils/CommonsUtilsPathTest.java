/*!
Copyright (c) REBUILD <https://getrebuild.com/> and/or its owners. All rights reserved.

rebuild is dual-licensed under commercial and open source licenses (GPLv3).
See LICENSE and COMMERCIAL in the project root for license information.
*/

package com.rebuild.utils;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 登录跳转和文件下载共用这些路径判断。
 */
class CommonsUtilsPathTest {

    @Test
    void isExternalUrlOnlyAcceptsHttpSchemes() {
        assertFalse(CommonsUtils.isExternalUrl(null));
        assertFalse(CommonsUtils.isExternalUrl(""));
        assertFalse(CommonsUtils.isExternalUrl("/dashboard/home"));
        assertFalse(CommonsUtils.isExternalUrl("//evil.example/x"));
        assertFalse(CommonsUtils.isExternalUrl("javascript:alert(1)"));
        assertFalse(CommonsUtils.isExternalUrl("HTTP://evil.example"));
        assertTrue(CommonsUtils.isExternalUrl("http://evil.example"));
        assertTrue(CommonsUtils.isExternalUrl("https://evil.example/next"));
    }

    @Test
    void checkSafeFilePathRejectsTraversalAndMarkup() {
        assertDoesNotThrow(() -> CommonsUtils.checkSafeFilePath(null));
        assertDoesNotThrow(() -> CommonsUtils.checkSafeFilePath(""));
        assertDoesNotThrow(() -> CommonsUtils.checkSafeFilePath("rb/2026/report.pdf"));
        assertThrows(SecurityException.class, () -> CommonsUtils.checkSafeFilePath("../etc/passwd"));
        assertThrows(SecurityException.class, () -> CommonsUtils.checkSafeFilePath("rb/../../secret"));
        assertThrows(SecurityException.class, () -> CommonsUtils.checkSafeFilePath("rb\\..\\secret"));
        assertThrows(SecurityException.class, () -> CommonsUtils.checkSafeFilePath("rb/<script>"));
    }
}
